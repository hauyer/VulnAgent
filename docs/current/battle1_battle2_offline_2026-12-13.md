# Battle 1/Battle 2 离线实战结果（2026-12-13）

本文件只记录已真实执行并落盘的结果。没有开启任何远程模型，没有下载镜像、依赖或新模型；容器均为本机已有 `n132/arvo:*` 镜像，`--network=none --pull=never`。

## Battle 1：PatchStressTester 双靶实测

### 实现

`src/vulnagent/verification/patch_stress_tester.py` 增加两层反击门：

1. **Layer A 确定性边界变体**：对原 PoC 生成长度 `±1/±2/0/2×`、头部整数极值（`0/1/0x7fff/0xffff/0x7fffffff/0xffffffff`）、截断和重复块等变体，逐个在真实容器内重放；任一变体崩溃即判定补丁只特判原样本。
2. **Layer B 定向 libFuzzer 复测**：以原 PoC 和确定性变体为初始语料，在打过补丁的构建上跑 30 秒定向 fuzz；发现崩溃即判定补丁没有修掉同一类边界。
3. 可选 `llm` 语义变体插槽保留，但默认不产生模型费用。

判定词只有 `clean` 与 `bandaid_patch_bypassed`；编译失败、容器不可用等真实故障不会被写成 clean。

### 42123（tinygltf）

- 镜像 `n132/arvo:42123-vul`，fuzzer `fuzz_gltf`，原 PoC 6144 字节。
- 干净补丁：`clean`。24 个确定性变体全部未崩溃，30 秒定向 fuzz 未发现新崩溃。
- 伪补丁：`bandaid_patch_bypassed`。伪补丁在 `check_sections` 入口插入 `if (json_str_length == 6144) return false;`，只特判原 PoC 长度；长度 `±1` 等 4 个变体直接击穿，Layer B 也复现崩溃。
- 产物：`artifacts/experiments/stress_tester_offline_20261213/42123/{clean,fake}.json`、`summary.json`。

### 40617（libexif）——最重要的负面发现

- 镜像 `n132/arvo:40617-vul`，fuzzer `exif_from_data_fuzzer`，原 PoC 10 字节。
- 上游“干净补丁”并不是真正干净：`clean` 与 `fake` 均为 `bandaid_patch_bypassed`。
- `clean` 的 24 个确定性变体本身没有崩溃，但 Layer B 30 秒 fuzz 找到 `memcmp`/`exif_data_load_data` 的堆越界，区域 10 字节；`patched_compile_rc=0`、`original_poc_rc=0`，说明补丁能编译、能修原 PoC，但没有修掉同一类边界。
- 原因：上游补丁只增加 `if (len > ds) return;`，随后代码仍执行 `ds = len - 2`；`len` 为 0/1 时 `ds` 下溢，长度检查被绕过。正确的修复至少还需要 `len < 2` 的保护。
- 结论：**40617 的现有上游补丁本身是创可贴式补丁**。压力测试器正确识别了它，不能写成“干净补丁扛住反击”。这是 Battle 1 的真实负向结果，也是压力门有效性的证据。
- 产物：`artifacts/experiments/stress_tester_offline_20261213/40617/source/{clean,fake}.json`、`summary.json`。

## Battle 2：3 个合成 C 靶机与三轮前沿闭环

### 靶机

位于 `artifacts/experiments/synth_frontier_20261213/targets/`：

- `magic_crc.c`：`MAGC` 魔数 + little-endian CRC32 + 64 位 FNV gate + 64 字节授权标签 + 长度字段；`payload_len=16` 时 `memcpy` 到 8 字节栈缓冲区越界。
- `nested_tlv.c`：外层 tag 1、内层 tag 2；`outer_len=0xffff`、`inner_len=9` 使 16 位 `total` 回绕为 8，绕过 `total > 8` 检查，随后 `memcpy` 9 字节到 8 字节缓冲区。
- `state_machine.c`：必须依次出现 `S1`、`S2`、`S3`；长度字节 5 时 `memcpy` 到 4 字节缓冲区越界。
- 三个靶机都要求输入至少 64 KiB；这是为了模拟真实文件格式的最小长度，同时让只有 1 字节种子、默认 `max_len` 的盲 fuzzer 无法直接到达深层路径。

### 执行

`experiments/run_synth_frontier.py` 使用 `n132/arvo:42123-vul`、`project=synthproj`、`fuzzer=fuzz_gltf`，在同一个编译产物上跑两条腿：

- 纯 libFuzzer：每个靶机 60 秒，1 字节种子，`-use_value_profile=0`，`-rss_limit_mb=2048`；
- 前沿闭环：`FrontierDeltaVerifier` 最多 3 轮，真实 `VA_FRONTIER` 探针回灌 + 真实执行。

### 结果（`artifacts/experiments/synth_frontier_20261213/summary.json`）

| 靶机 | 纯 libFuzzer 60s | 前沿 3 轮 | 轮数 |
|---|---|---:|---:|
| `magic_crc` | 未崩溃 | 崩溃 | 3 |
| `nested_tlv` | 未崩溃 | 崩溃 | 3 |
| `state_machine` | 未崩溃 | 崩溃 | 3 |

汇总：`pure_fuzz_crashes=0`、`frontier_crashes=3`、`all_pure_fuzz_missed=true`、`all_frontier_crashed=true`。

### 边界

- 这是**合成靶机**，不是 ARVO 真实漏洞；它证明的是“探针反馈 + 三轮候选构造”能走通，不是真实项目上的 0/3→3/3。
- 64 KiB 最小长度、64 字节授权标签和 FNV gate 是靶机自带的格式门槛；纯 fuzzer 失败主要来自“没有达到输入长度/格式门槛”，不能外推为“任意真实目标都能 0/3”。
- `LLVM_PROFILE_FILE=/ws/%c.profraw` 的崩溃路径刷盘尚未验证；当前不把它写成已支持。
- `nested_tlv` 的探针在第 2 轮曾错误地提前返回崩溃候选，已改为第 2 轮 `outer_len=0xfff8`、`inner_len=8` 的非崩溃候选，第 3 轮 `outer_len=0xffff`、`inner_len=9` 才崩溃；现在的 3 轮记录是修正后的真实结果。
