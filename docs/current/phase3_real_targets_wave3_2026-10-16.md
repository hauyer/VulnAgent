# 阶段 3·第三波证据：再跑 2 个真实开源目标

日期：2026-10-16。分支 feature/0day-harness。在 miniaudio/cgltf 之后，再跑 2 个未跑过的解析器目标，走正式 Discovery 主链。

## 1. 目标选择与构建结果

| 目标 | 仓库 | 版本 | run_id | 构建 | 预算 | corpus | ft Δ | 崩溃 | 判定 |
|---|---|---|---|---|---|---|---|---|---|
| **stb_image** | github.com/nothings/stb | master HEAD（commit 未取，source.tar.gz 落盘） | `e4ca675ec83b4857b16a` | header-only `STB_IMAGE_IMPLEMENTATION` TU → libstb.a 2.5MB，BUILD_OK，fuzzer 3.6MB | 4×60s=240s wall | 75 | 64 | 1 slow-unit（超时慢速输入，非内存崩溃） | 无内存崩溃，非 0day |
| **parson** | github.com/kgabis/parson | master HEAD（commit 未取） | `6fcb8772d9244ea192dd` | 直接编译 parson.c → libparson.a 0.78MB，BUILD_OK，fuzzer 2.5MB | 4×60s=240s wall | 1783 | 782 | 0 | 无崩溃，非 0day |

成本账本两目标均 `stage_calls.model=1`（LLM 种子调用入账）、`stage_wall.run=240.0`，termination=budget_exhausted，无假 CONFIRMED。

## 2. 疑似 0day / 已知 CVE 清单

- **疑似 0day：无。**
- **已知 CVE 复现：无。**
- stb_image 的 `slow-unit-f6a6…` 是 libFuzzer 超时（单输入执行过久）产物，不是 ASan/UBSan 内存错误；栈/退出码不符合内存破坏特征，按 W1/W6 归为"慢速输入"，不算目标漏洞。parson 零崩溃。

## 3. 代码改动（接入主链，非孤岛）

| 改动 | file |
|---|---|
| stb_image lifecycle profile（stbi_load_from_memory→stbi_image_free） | `harness_lifecycle.py` |
| parson lifecycle profile（json_parse_string→json_value_free，NUL 终止） | `harness_lifecycle.py` |
| header-only 构建扩展：支持 guard="" 直接编译 .c（parson）；key "stb" | `harness_gen.py` `_HEADER_ONLY_IMPL` / `_build_sh` |
| lifecycle profile 单测（stb_image/parson 匹配 + 调用序列） | `tests/unit/test_harness_lifecycle.py` |

修复：stb 项目名是 `stb` 而非 `stb_image`，header-only 构建 key 未命中导致第一次跑走 make 空构建失败；已补 key。

## 4. 未跑/放弃目标（如实）

- **basis_universal**：C++ CMake，离线容器内自动构建会编译整个 encoder（重、易拉依赖），长时间无 build 产物后主动停止。未成功 fuzz，不编造结果。
- **LIEF**：C++ CMake 较重，本轮未启动。

## 5. 前沿机制落点
- **M9**：两目标均用 grammar（json/wav/glb 种子）+ LLM 种子（seed_synthesis），同构建 seed gate。
- **M13**：本轮无内存崩溃触发有向调度；`directed_fuzzer.py`/`energy_scheduler` 仍孤岛。

## 6. 剩余限制
1. 精确 commit hash 未取（容器无网），只留 source.tar.gz。
2. 240s/目标是中等预算；stb_image 只 75 corpus、ft Δ=64，覆盖增长慢（图片格式需要真实样例语料才能深入）；容器无网取不到 stb/tests 真实 png/jpg 样例。
3. parson 是成熟 JSON 库，文本解析内存 bug 面小，零崩溃符合预期。
4. basis/LIEF 未跑；长时分钟级实跑与 M13 crash 后调度待下一波。
