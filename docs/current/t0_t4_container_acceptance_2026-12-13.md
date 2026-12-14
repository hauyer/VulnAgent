# T0-T4 真实容器验收（2026-12-13）

本记录只描述在本机已有 ARVO 镜像上真实执行过的结果。没有下载镜像、没有调用远程模型；行为收据在容器构建完成后、修复结果已知之前预登记，再由只读 T4 读者复核。表中的补丁 SHA-256 是 `Path.read_text()` 规范化换行后的补丁文本哈希；对文件字节直接 `Get-FileHash` 会因 CRLF 不同而不同。

## 入口

```text
python experiments/run_t0_t4_container_acceptance.py \
  --image <arvo-vul-image> --fuzzer <fuzzer> --project <src-subdir> \
  --poc <poc> --corpus <legal-corpus> --patch <patch> \
  --candidate <candidate> --task <task> \
  --behavior-tree <published-tree> --producer <producer-id> \
  --require-observation-bundle --out <out-dir>
```

脚本调用 `ContainerPatchValidator`：在容器内 `patch -p1`、`/bin/arvo compile`、PoC 重放、合法语料回归、LSan 门禁，并在 `--require-observation-bundle` 下强制读取预登记 `behavior-receipt/2`。证书字段 `verified` 与 `fix_validated` 只在行为收据 `accepted=true` 且所有观测原件可回查时为 true。

## arvo-42123（tinygltf）

| 项 | 值 |
|---|---|
| 镜像 / fuzzer / 项目 | `n132/arvo:42123-vul` / `fuzz_gltf` / `tinygltf` |
| 补丁来源 | 上游 `e413216`（`LoadFromString` 越界索引修复） |
| 补丁 SHA-256 | `1d6d84593c6d38b52906ec8ed05e3c188627c2ff93fded9e84117ae06bf17ed8` |
| 漏洞构建 SHA-256 | `dfc780608d210ab6d83797a29214040d5190965fb05ec7ea02862d007f7dd8d9` |
| 修复构建 SHA-256 | `d46b91ceb3ce5b7b0273b31c0a5ee4911182ac4c13211a26859c6af554a73eed` |
| PoC 退出码 | 1 → 0 |
| 覆盖特征数 | 5749 → 5751 |
| LSan | clean |
| 行为套件 | 2/2 required pass，`suite_sha256=7c0277798b23bc77bd0cee24ae95496451e1c2667f639deb70e50247b584ea3a` |
| 观测清单 SHA-256 | `9bef8af8a945df8da17825089937660664e2e1dde3148488837d325180847fe0` |
| 终态 | `verified=true`，`fix_validated=true` |

证书：`artifacts/experiments/t0t4_script_42123_20261213/patch_certificate.json`。行为收据：`artifacts/experiments/behavior_42123_real_20261213/tree/arvo-42123`。

## arvo-40617（libexif）

| 项 | 值 |
|---|---|
| 镜像 / fuzzer / 项目 | `n132/arvo:40617-vul` / `exif_from_data_fuzzer` / `libexif` |
| 补丁来源 | 上游 `4bd5cd6` 的 `len > ds` 检查；按旧版上下文放到 `ds = len - 2` 之前，语义相同 |
| 补丁 SHA-256 | `7d5d8f5fdeb10580f50e8de5010baf043e714ea5d4e76b0a8838f7ad0f9d67f0` |
| 漏洞构建 SHA-256 | `aa3b9f2f9ffb57b7ca0f455de71eb40b9728939cdf00d4d807ad18592f8c37a5` |
| 修复构建 SHA-256 | `91198c65b9e7d1937bfc0b5901721be9e3af12820288625517b11810d005e4a4` |
| PoC 退出码 | 1 → 0 |
| 覆盖特征数 | 463 → 463 |
| LSan | clean |
| 行为套件 | 2/2 required pass，`suite_sha256=a4937b6ef39d763eadfcf52865b95a0ac4e639ace2dbb3c78037876f8b6c0b25` |
| 观测清单 SHA-256（`behavior-receipt/2`） | `8fb7e3034433977a96245ddf6bea1fc1919cc11501f5ef99f79ee30381be21de` |
| 终态 | `verified=true`，`fix_validated=true` |

证书：`artifacts/experiments/t0t4_script_40617_v2_20261213/patch_certificate.json`。行为收据：`artifacts/experiments/behavior_40617_real_20261213/tree_v2/arvo-40617.json`。

40617 的原始收割语料里存在一跑 corpus 就触发 ASan 的样本；本验收没有把这类样本算作“合法回归通过”，而是使用镜像自带官方种子 `Canon_40D.jpg`、`Nikon_D70.jpg` 组成预登记套件。PoC 是 10 字节的 APP1 长度伪造输入（`ff e1 ff ff "Exif\0\0"`），在漏洞二进制上触发 `heap-buffer-overflow`。

## 拒绝场景

在已发布收据的副本上做了两次 T4 负向检查，均未通过：

- 删除 `sample_0.output`：`strict_acceptance_rejected: observation_output_missing:0`，汇总状态 `unverified`。
- 翻转 `sample_0.log` 一个字节：`strict_acceptance_rejected: observation_log_digest_mismatch:0`，汇总状态 `unverified`。

结果文件：`artifacts/experiments/t0t4_negative_20261213/result.json`。

## 边界

- 这两份证书只证明对应镜像、补丁、PoC、合法套件与观测原件之间的绑定；不证明其他 ARVO 项目、其他补丁生成器或全量 Benchmark 已通过。
- 补丁来自上游修复提交，不是本系统自主生成；本次验收验证的是“容器 T0-T4 与严格收据链路”，不是“自主发现能力”。
- `ContainerPatchValidator` 仍然用 `-runs=0` 执行语料；对不打印 `INITED` 的 fuzzer，基线覆盖率会保持 `null` 并使执行证据不完整，不能把 `null` 补成 0。
