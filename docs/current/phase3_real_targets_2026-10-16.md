# 阶段 3·第二波证据：真实目标 0day 挖掘

日期：2026-10-16。分支 feature/0day-harness。在第一波（dict/grammar+LLM 种子/成本/negative_memory 接入）基础上，对短名单两个必跑目标做真实 docker 长预算 fuzz。

## 1. 代码改动（接入主链，非孤岛）

| 改动 | file:行 | caller→consumer |
|---|---|---|
| miniaudio lifecycle profile（ma_decoder_init_memory→read_pcm_frames→uninit） | `harness_lifecycle.py` `_MINIAUDIO_HARNESS` / LIFECYCLE_PROFILES | HarnessGenerator.generate → build.sh 编译链接 |
| cgltf lifecycle profile（cgltf_parse→cgltf_free） | `harness_lifecycle.py` `_CGLTF_HARNESS` | 同上 |
| C/C++ 链接守卫按语言渲染（C 目标去掉 extern "C"，C++ 目标保留 `#ifdef __cplusplus`） | `build_lifecycle_harness` | 修 C++ 模式 name-mangle 链接失败 + W1 validator 对 C 目标拒绝裸 extern "C" |
| header-only impl 构建（编译一个 `*_IMPLEMENTATION` TU 归档） | `harness_gen.py` `_HEADER_ONLY_IMPL` + `_build_sh` | build.sh 在容器内产 libcgltf.a / libminiaudio.a |
| WAV/RIFF 与 GLB grammar 种子（chunk 长度前缀结构） | `research/seed_synthesis.py` `_wav_seed`/`_glb_seed` | discovery fuzz 前落 corpus（magic RIFF / glTF） |
| 格式探测扩展 | `detect_format`（miniaudio→wav、cgltf→glb） | 决定种子格式与 max_len |

修复的真实 bug（长实跑暴露）：
1. C++ 模式下 `LLVMFuzzerTestOneInput` 被 name-mangle，FuzzerMain 找不到 unmangled 符号 → 加 `extern "C"` 守卫。
2. W1 validator 对 C 目标做朴素子串检查拒绝 `extern "C"` → 按语言条件渲染（C 目标去掉守卫，C++ 目标保留）。
3. miniaudio harness 注释里嵌套 `/* loop */` 在 `/* ... */` 块内提前闭合 C 注释 → 改为 `(loop)`。

## 2. 每目标真实结论

### 2.1 cgltf（run `8070ccb88bfd4610bcbf`）
- 源码身份：`https://github.com/jkuhlmann/cgltf`（master HEAD，容器无网取精确 commit，未编造 hash；source.tar.gz 随 run 落盘）。
- 构建：header-only，`#define CGLTF_IMPLEMENTATION` TU 编译 → libcgltf.a（3.68 MB）→ BUILD_OK，fuzzer 4.4 MB。
- fuzz：4 轮 × 20s = 80s wall；corpus 28 grammar/GLB 种子 → 1318 文件；ft coverage_delta=614。
- 崩溃：**0**。成本账本 stage_calls.model=1（LLM 种子调用入账）、stage_wall.run=80.0。
- 判定：**无崩溃，非 0day**。预算耗尽，termination=budget_exhausted，无假 CONFIRMED。

### 2.2 miniaudio（run `b9dc6a61d16548a8bdd1`）
- 源码身份：`https://github.com/mackron/miniaudio`（master HEAD，精确 commit 未取，未编造）。
- 构建：header-only，`#define MINIAUDIO_IMPLEMENTATION` TU 编译 → libminiaudio.a（19.7 MB）→ BUILD_OK，fuzzer 14.7 MB。
- fuzz：4 轮 × 20s = 80s wall；corpus WAV/grammar 种子 → 819 文件；ft coverage_delta=2633；`target_effectively_tested=true`。
- 崩溃：**0**。成本 stage_calls.model=1、stage_wall.run=80.0。
- 判定：**无崩溃，非 0day**。未触发 CVE-2026-32837（WAV BEXT）——80s 短预算未覆盖到 BEXT 分支，属 under-observation，不声明"已证明无 bug"。

## 3. 疑似 0day / 已知 CVE 复现清单

- **疑似 0day：无。**
- **已知 CVE 复现：无。**
- 两个目标在 80s 真实预算内均未产出崩溃，诚实记录为负结果。miniaudio 的 BEXT/FLAC/MP3 深层解码分支未被 80s 覆盖，需更长预算（分钟级以上）与真实样例语料才谈得上"未发现漏洞"。

## 4. 未跑目标
- **basis_universal / LIEF**：本轮时间预算内未启动。LIEF C++ 构建重（CMake + vendored），basis transcoder 需关 encoder 重新确认开关；留作下一波。如实标注未跑，不编造结果。

## 5. 前沿机制落点
- **M9（覆盖切片→LLM 定向种子）**：miniaudio/cgltf 种子经注入模型生成，同构建 seed gate 判定。
- **M13（crash 后有向调度）**：本轮无崩溃触发，未激活；`directed_fuzzer.py`/`energy_scheduler` 仍孤岛。
- **M14（语料老化）**：跨轮 CorpusStore 调度已用；无显式低频淘汰。

## 6. 剩余限制（如实）
1. 80s/目标是冒烟级预算，不是穷尽 fuzz；miniaudio 三路解码器（WAV/FLAC/MP3）深层分支覆盖不足。
2. 未预置仓库 `tests/`/`extras/` 里的真实 wav/flac/glb 样例作为初始语料（容器无网）；grammar 种子是结构合法但内容单薄的最小样本。
3. 精确 commit hash 未记录（容器无网、host clone 未取 log），证据里只留 source.tar.gz。
4. 未实现 C LLVMFuzzerCustomMutator；结构化变异走 grammar 种子 + libFuzzer 内置变异。
5. basis/LIEF 未跑；长时分钟级实跑与 crash 后 M13 有向调度待下一波。
