# 疑似 0Day 清单（2026-10-16）

## 结论

**截至本报告生成时，系统自主确认的疑似/已证 0Day 数量为 0。**

依据 W9（上游匹配四态）与 AGENTS.md §8（Evidence First）：
- OSV/上游检索“零结果”**不自动**产生 0day 标签；
- 短预算无崩溃是“未发现”，不是“无 bug”；
- 任何疑似 0day 必须有真实崩溃输入、可回查 Evidence、独立复核（W6）与上游匹配
  （版本/位置/根因/补丁四态），且 `novelty_unverified` 不得计入独立高危案例。

## 真实目标运行记录（诚实负结果，共 4 个正式目标）

| 目标 | 身份 | 预算/覆盖 | 崩溃 | 上游匹配 | 判定 |
|---|---|---|---|---|---|
| miniaudio（单头音频解码） | header-only `MINIAUDIO_IMPLEMENTATION`，libminiaudio.a 19.7MB，BUILD_OK | 4×20s=80s，corpus→819，ft Δ=2633，target_effectively_tested=true | 0 | 未触发已知 CVE-2026-32837（WAV BEXT 分支未覆盖，under-observation） | 冒烟级负结果，非 0day |
| cgltf（单头 glTF 解析） | `CGLTF_IMPLEMENTATION`，libcgltf.a 3.68MB，BUILD_OK | 4×20s=80s，corpus 28→1318，ft Δ=614 | 0 | 无 | 冒烟级负结果，非 0day |
| stb_image（单头图像解码，wave3） | `STB_IMAGE_IMPLEMENTATION`，libstb.a 2.5MB，BUILD_OK | 4×60s=240s，corpus 75，ft Δ=64 | 1 `slow-unit`（**libFuzzer 超时慢速输入，非内存崩溃**，栈/退出码不符） | 无 | 无内存崩溃，非 0day |
| parson（JSON C，wave3） | 直接编译 parson.c，libparson.a 0.78MB，BUILD_OK | 4×60s=240s，corpus 1783，ft Δ=782 | 0 | 无 | 无崩溃，非 0day |
| mujs（引擎接线冒烟） | LLM 种子+dict 接线验证 | 30s，ft Δ=712，`Dictionary:10` exit=0 | 0 | 无 | 仅引擎接线冒烟 |

- 放弃/未跑（如实）：basis_universal（离线 C++ CMake 会编译整个 encoder，重且易拉依赖，
  无 build 产物后主动停止，未 fuzz）、LIEF（C++ CMake 较重，未启动）。
- 全部正式目标成本账本 `stage_calls.model=1`、termination=budget_exhausted，无假 CONFIRMED。

证据：`docs/current/phase3_real_targets_2026-10-16.md`、
`docs/current/phase3_real_targets_wave3_2026-10-16.md`、
`docs/current/phase3_engine_evidence_2026-10-16.md`；
run 目录 `artifacts/p3_miniaudio3/`、`artifacts/p3_cgltf2/`、
`artifacts/p3_stb_image2/`、`artifacts/p3_parson/`、`artifacts/p3_mujs_smoke2/`。

## 为什么当前没有 0day（限制）

1. **预算不足**：80s/目标是冒烟级，覆盖反馈刚起步，远不及 OSS-Fuzz 的小时–天级 fuzz。
2. **缺真实样例语料**：容器 `--network none`，未预置 miniaudio 仓库 tests/extras 的
   真实 wav/flac、cgltf 仓库的真实 glTF；grammar 种子结构合法但内容单薄，
   深层解码分支（如 WAV BEXT）未被覆盖。
3. **未实现 C 自定义变异器**（`LLVMFuzzerCustomMutator`）；结构化变异目前走
   grammar/LLM 种子 + libFuzzer 内置变异，对复杂格式的格式保持深度不足。
4. crash 后有向调度（M13 `directed_fuzzer/energy_scheduler`）因无崩溃未被激活。

## 已做的 0day 能力改进（为发现 0day 铺路，均已接入主链）

- 选目标：年轻、维护活跃、攻击面大、未进 OSS-Fuzz 的小型解析器 shortlist
  （`phase3_target_shortlist_2026-10-16.md`）。
- 种子：格式 grammar（WAV/GLB/json）+ LLM 引导种子 + 覆盖增长门禁 + 源码常量边界种子。
- 变异：dict 接线/清洗、`-max_len=`、`-use_value_profile` 自进化。
- Harness：官方生命周期复用、单头 impl 构建分支、`extern "C"` 守卫、W1 有效性门禁。
- 复核/匹配：W6 独立复核 + W9 四态上游匹配，确保一旦出现崩溃能被正确甄别与定新。

## 待办

- wave3 扩到 basis_universal 等更多年轻目标，使用更长预算（60–90s×3–5 轮）；
  若产出崩溃，将按 W6/W9 独立复核后在此表登记，绝不把未崩溃或已知 CVE 冒充 0day。
