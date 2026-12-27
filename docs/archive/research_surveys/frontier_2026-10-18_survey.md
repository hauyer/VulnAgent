# VulnAgent 前沿技术调研报告（2026-10-18）——PDF CIDFont 作战版

- 调研日期：2026-10-18（Asia/Shanghai）。
- 性质：只读联网调研 + 文档撰写；**未修改 src/、tests/、配置，未 git 操作，未跑 docker**。
- 与已有文档关系：本目录已有 `aixcc_finalist_closed_loop_research.md`、`frontier_survey_2026-10-16.md`、`frontier_research_2026-10-16_v2.md`、`frontier_gap_analysis_2026-10-15.md` 四份。本文**不重复**它们已写透的机制，只做三件增量：
  1. 补齐用户点名的 AIxCC 队名核实与 2026 新动向；
  2. 拿下 **Ghostscript `pdfi_open_CIDFont_substitute_file` 栈溢出**的源码级作战情报（直接服务 CyberGym `arvo:44034`）；
  3. 给出可直接拉取的种子语料清单（机器可读 JSON 见同目录 `seed_sources_2026-10-18.json`）。
- 证据边界：所有关键源码已本机下载核对（`pdf_font.c` master 版与修复 commit `bd747c5c2` 版、`gp.h`、`gs_fuzzlib.h`、OSS-Fuzz `build.sh`/`gstoraster_pdf_fuzzer.cc`/`pdf.dict`/`pdf.pdf`）；不可达的明确标注。

---

## 0. 本轮结论速览（先看这里）

- **arvo:44034 的真身已定位**：它对应 OSS-Fuzz issue **id=44034**（OSV-2021-1806），崩溃栈 `pdfi_read_type0_font → pdfi_load_font → pdfi_open_CIDFont_substitute_file`，类型 **Stack-buffer-overflow WRITE**。漏洞点在 `pdfi_open_CIDFont_substitute_file` 的 `fallback==false` 分支：把 PDF 里 CIDFont 的 `/BaseFont` 名（`cidname`）与前缀 `"CIDFont/"`（8 字节）拼接进栈缓冲 `char fontfname[gp_file_name_sizeof]`（**gp_file_name_sizeof = 4096**，base/gp.h:382），无长度检查。触发只需 `/BaseFont` 名 > 4088 字节。修复 commit `bd747c5c2d320cd80ce08f16627c70a77ff67978` 加了 `fsprefixlen + cidname->length >= gp_file_name_sizeof` 守卫。
- **最短 PoC 路径**：一个 ~300 字节 PDF，Type0 复合字体 → 无嵌入的 CIDFontType0/2 后代 → 超长 `/BaseFont` 名。Codean Labs 公开的 CVE-2024-29507 PoC 骨架可直接借用（把触发点从 PS 参数 `CIDFSubstPath` 换成 PDF 的 `/BaseFont` 超长即可）。
- **用户任务书里两处事实需纠正**（不影响方向）：
  - "sqlite CVE-2024-9143" 有误：**CVE-2024-9143 是 OpenSSL GF(2^m) 椭圆曲线越界**（NVD 已核实，2024-10-17 发布）。Big Sleep 真实发现的 sqlite bug 是 `series.c` 的 `seriesBestIndex`（generate_series 虚表）栈下溢，2024-10 报告当天修复、赶在 release 前，**未发 CVE**。
  - "MegaAUX/mechaphish（CMU PPP）、CodePhantom、Bits AI、K-MONEKE、overflow" 不是可核实的公开 AIxCC 队名（见 §1）。

---

## 1. AIxCC 队名核实与 2026 新动向

### 1.1 用户点名队名的核对结果

以 OSS-CRS 官方 registry（<https://oss-crs.openssf.org/registry>，2026-10-18 访问，共 43 个注册 CRS）与决赛官方名单为准：

| 用户写法 | 核实结果 |
|---|---|
| MegaAUX/mechaphish（CMU PPP） | "mechaphish"= Shellphish 的 CGC（2016）系统 Mechanical Phish；其 AIxCC CRS 叫 **ARTIPHISHELL**。registry 里 Shellphish 组件：`crs-shellphish-aijon` / `-grammar` / `-quickseed` / `-discoveryguy` / `-c-fuzzers-aflpp` / `-c-fuzzers-libfuzzer`。机制已在前四份文档写透，本文不重复。"MegaAUX" 无对应公开队名。 |
| CodePhantom | 无此公开 CRS；检索仅命中同名商业网站扫描工具（make.rs）。 |
| Bits AI | 无此公开 CRS。 |
| K-MONEKE | 无此公开 CRS（检索零命中）。 |
| overflow（Google Big Sleep 团队背景） | 无此公开 AIxCC 队。Big Sleep 是 Project Zero×DeepMind 的研究 agent，不参加 AIxCC。 |

**结论**：用户名单中真正可深挖的对象 = Shellphish ARTIPHISHELL（已有文档）+ Google Big Sleep（§3）。其余名字要么是笔误、要么指向不存在的公开系统；不编造机制。

### 1.2 2026 新增量（registry 里新出现的形态）

- **Octarine**（`occia/octarine`）：OSS-Fuzz harness-generation CRS = Claude Code 生成器 + libFuzzer 验证器。代表 2026 主流范式：**把 CLI coding agent 包成"生成→编译→跑→看覆盖"闭环**。
- registry 还批量注册了 `crs-bug-finding-claude-code/codex/gemini-cli/copilot-cli/opencode` 与对应的 bug-fixing 系列——证明"以编码 agent 为引擎、以 OSS-CRS 框架做组合"已成为社区默认做法。
- **对 VulnAgent 的最小借鉴点**（接 `automation/harness_gen.py` + `automation/harness_validity.py`）：harness 生成后必须过"编译→短跑→覆盖>0→目标符号在 binary 里"四连机器检查（Octarine/FalseCrashReducer 共同教训），LLM 自报"已生成"不算数。

---

## 2. OSS-Fuzz-Gen 深挖（覆盖反馈迭代 + triage/去重）

已有文档（v2 §2.2/§2.9）已写：三阶段 pipeline（writing→execution→analysis）、FalseCrashReducer 过滤 57–65% 假阳性、agentic build 循环（225 仓→88 成功）。本轮补两点工程细节：

1. **crash triage 工业流水线**（GitHub 安全团队 2025-12 公开五步流程，<https://github.blog/security/vulnerability-research/bugs-that-survive-the-heat-of-continuous-fuzzing/>）：
   - 每个 crash 先 `afl-tmin` 最小化 → ASan 重抓取栈 → **stack-top hash 去重**（top 归一化帧，去模板/inline namespace/LTO 后缀）。
   - 对 VulnAgent：`verification/crash_signature.py` 已有栈顶≤3 业务帧归约，应补"模板与 LTO 后缀归一化"这一步，避免同一 bug 因符号变化被误判为两个。
2. **harness 质量四指标**（官方 README）：可编译性 / 短时间崩溃（=错误调用信号）/ 相对人工 harness 的行覆盖差 / 是否真调用目标函数。这与 QuartetFuzz P1–P4、FalseCrashReducer Function Analyzer 约束是同一族标准。

---

## 3. Google Big Sleep / Naptime（事实纠正 + 可借机制）

- **真实战果**：2024-10 在 sqlite 开发分支发现 `series.c::seriesBestIndex` 栈下溢（`iColumn == -1` 的 ROWID 标记未处理），当天报告当天修复，赶在 release 前；是"首个 AI agent 在广泛使用的真实软件中发现可利用内存安全问题"的公开案例。AFL 150 CPU-hr 没找到。2025 扩展到 V8/图形栈（ANGLE UAF CVE-2025-9478 等）。
- **CVE-2024-9143 是 OpenSSL**（GF(2^m) 椭圆曲线 API 越界读写，NVD <https://nvd.nist.gov/vuln/detail/cve-2024-9143>，2024-10-17 发布）。与 sqlite 无关。
- **可借机制**（前四份文档已写：上下文装载→假设-实验-观测回路→critic/test 分工、SECURITY.md 信任边界）。本轮补一句执行纪律：Big Sleep 的 Phase 2 是**单 trajectory ≤16 步、观测必须来自真实 debugger/执行器返回**——对应 `research/turn_controller.py`，禁止"模型声称跑过"。

---

## 4. 学术工作（只列增量，已核实）

前四份文档已覆盖：R1-Fuzz（arXiv:2509.20384）、GPTrace（arXiv:2512.01609）、TDGF（arXiv:2510.23101）、QuartetFuzz（arXiv:2605.21824）、ELFuzz、Entropic/GreenAFL/RandSet/KScheduler、NeuroLog（arXiv:2606.00669，LLM 抽类型化数据流事实+Z3）、FuzzingBrain（arXiv:2509.07225）。

- **不重复展开**。本轮新增 2026 可查条目：
  - **SoK: DARPA's AI Cyber Challenge**（arXiv:2602.07666v3，2026-08）：63 个 CPV 中 54% 纯平行 fuzz 可出 PoV（C 类 75% vs Java 17%）；成绩差距主因是**系统稳定性**而非单点神技。→ 对 VulnAgent：先把长时 fuzz 的断点续跑、语料膨胀、磁盘治理做稳，再堆新引擎。
  - **Octarine / CRS CLI-agent 批量注册**（见 §1.2）。

---

## 5. 【核心】Ghostscript / ghostpdl PDF 字体 fuzz 专题

### 5.1 漏洞真身（源码级，已本机核对）

文件 `pdf/pdf_font.c`，函数 `pdfi_open_CIDFont_substitute_file`。**修复前**（commit `bd747c5c2` 父版）的 `fallback==false` 分支：

```c
char fontfname[gp_file_name_sizeof];          // = 4096（base/gp.h:382）
pdf_name *cidname = NULL;
(void)pdfi_dict_get(ctx, font_dict, "BaseFont", (pdf_obj **)&cidname);  // cidname = PDF 的 /BaseFont

const char *fsprefix = "CIDFont/";
const int fsprefixlen = strlen(fsprefix);      // = 8
// 修复前缺少守卫：
// if (cidname == NULL || cidname->type != PDF_NAME
//  || fsprefixlen + cidname->length >= gp_file_name_sizeof) goto exit;
memcpy(fontfname, fsprefix, fsprefixlen);                        // 拷 "CIDFont/"
memcpy(fontfname + fsprefixlen, cidname->data, cidname->length); // ← WRITE 越界点
fontfname[fsprefixlen + cidname->length] = '\0';
code = pdfi_open_resource_file(ctx, fontfname, strlen(fontfname), &s);
```

- **OSV-2021-1806**（OSS-Fuzz issue **id=44034**，2022-01-26）：Crash type `Stack-buffer-overflow WRITE`；Crash state `pdfi_open_CIDFont_substitute_file ← pdfi_load_font ← pdfi_read_type0_font`。introduced `75fbddf5` / fixed `bd747c5c2`。severity HIGH。
- **同族后续 CVE-2024-29507**（2024-03，Codean Labs <https://codeanlabs.com/2024/10/ghostscript-wrap-up-overflowing-buffers/>）：同一函数，走 PostScript 参数 `CIDFSubstPath`/`CIDFSubstFont` 的另一个 `memcpy` 分支；缓冲同为 4096。
- **关键事实**：`memcpy` 在 `pdfi_open_resource_file` **之前**发生——也就是说**不需要字体文件真实存在**，只要 PDF 把 `/BaseFont` 名拉长就崩。这是纯"解析器崩溃"，不依赖运行环境有哪个字体文件。

### 5.2 OSS-Fuzz ghostscript targets 与 bug 模式

仓库 `google/oss-fuzz/projects/ghostscript/`（2026-10-18 核实）：

- **PDF 入口 = `gstoraster_pdf_fuzzer.cc`**：先 `quick_check_pdf` 要求前 5 字节 = `%PDF-`（0x25 0x50 0x44 0x46 0x2d），否则直接返回 0；然后 `gs_to_raster_fuzz` → `fuzz_gs_device` 以 stdin 喂数据、`-dSAFER -dNOPAUSE -dBATCH -dQUIET -_` 跑 gs。
- 其余 target：`gstoraster_ps_fuzzer`、`gs_pcl/pxl/xps/icc`、一批 `gs_device_*`（pdfwrite/png16m/tiffsep1 等输出设备）。
- **种子接线**：`build.sh` 里 `zip $OUT/gstoraster_pdf_fuzzer_seed_corpus.zip $SRC/pdf_seeds/*`；`pdf_seeds/` 只有一个 `pdf.pdf`（35,154 字节）。另 `dicts/pdf.dict`（16,589 字节）挂到 pdf fuzzer。
- **历史 bug 模式**（从 OSV/issue 与 Codean 系列）：PDF 解释器（C 移植后）的**参数/名称长度无界 memcpy** 是一类——filter 名（CVE-2024-29506，`char str[100]`）、PDFPassword（CVE-2024-29509，strlen vs 实际长度）、CIDFSubst（本条）。**模式共性：把"本该受信任的命令行/字典值"直接 memcpy 进小栈缓冲。**

### 5.3 最小 PDF 触发对象链（作战图核心）

目标：让 `pdfi_read_type0_font → pdfi_load_font → pdfi_open_CIDFont_substitute_file` 跑满，并把 `cidname->length` 推过 ~4088。基于修复前源码 + Codean PoC 骨架：

```
%PDF-1.4
1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj
2 0 obj << /Type /Pages /Kids [ 3 0 R ] /Count 1 >> endobj
3 0 obj << /Type /Page /MediaBox [0 0 10 10]
           /Resources << /Font << /F1 4 0 R >> >>
           /Contents 5 0 R >> endobj
4 0 obj << /Type /Font  /Subtype /Type0
           /BaseFont /AnyName                 ← 顶层 Type0 的 BaseFont（任意名即可）
           /Encoding /Identity-H
           /DescendantFonts [ 6 0 R ] >> endobj
6 0 obj << /Type /Font  /Subtype /CIDFontType0     ← 或 CIDFontType2
           /BaseFont /AAAA...(>4088 字节 A)...AAAAA   ←★ cidname，超长名就在这里
           /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) >>
           /FontDescriptor 7 0 R >> endobj
7 0 obj << /Type /FontDescriptor /FontName /AAAA(同名)... /Flags 32
           /FontBBox [0 0 1000 1000] >> endobj    ← 不要放 FontFile2/FontFile3（不内嵌！）
5 0 obj << /Length 9 >> stream
/F1 1 Tf (x) Tj
endstream endobj
xref 0 8
0000000000 65535 f
...（可极简，pdfi 对坏 xref 有容错）...
trailer << /Root 1 0 R >>
startxref 0
%%EOF
```

**触发条件 checklist**：
1. 前 5 字节必须是 `%PDF-`（否则 fuzzer 的 quick_check 直接拒）。
2. Type0 复合字体 + `Identity-H` 编码 + DescendantFonts 数组，把解释器领进 `pdfi_read_type0_font`。
3. 后代是 `CIDFontType0`/`CIDFontType2`，且**不内嵌字体流**（无 `/FontFile2`/`/FontFile3`）——这样才会走"到磁盘按名找字体"的 `fallback==false` 路径，而不是先消费内嵌流。
4. `/BaseFont` 名 > 4088 字节（8 前缀 + 名 > 4096）。
5. Content stream 里出现 `/F1 ... Tj`，触发字体实际加载。
6. 不要设 `CIDFSubstPath`/`CIDFSubstFont`（那是另一条 PS 参数分支，本任务要的是 PDF `/BaseFont` 分支）。

**预期 ASan 栈帧**：
```
WRITE of size N at 0x... stack pointer region
#0 pdfi_open_CIDFont_substitute_file  (pdf/pdf_font.c, memcpy)
#1 pdfi_load_font
#2 pdfi_read_type0_font
```
判定：vuln 镜像退出非 0（ASan abort），fix 版退出 0（守卫拦截后正常走 invalidfont 流程）。

### 5.4 PDF 结构感知变异的成熟做法

- **保护结构**：`%PDF-` 头、`obj/endobj` 对、`N G obj` 编号、trailer/Root 指针；**自由变异**：字典值区（尤其 `/BaseFont` 后的 token）、流内容、xref 偏移。
- **xref/trailer 修复**：libFuzzer 系做法是变异后保留 xref 锚点（pdfi 对坏 xref 有容错，Codean PoC 就是极简 xref），所以**不必**精确维护偏移；但要保证对象号在 trailer/Kids/DescendantFonts 引用链上一致。
- **value profile**：对"键名保持、值长度突变"的策略——我们要的正是把 `/BaseFont` 值从几十字节拉到 4–8 KB。
- **libFuzzer CustomMutator 机制**（官方 <https://llvm.org/docs/LibFuzzer.html>）：在 fuzz target 里实现 `extern "C" size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size, size_t max_size, unsigned int seed)` 并链接进同一 binary，libFuzzer 就会改调它替代内置变异。**必须真编译链接进 fuzz binary 并有符号/运行证据**（课程指南 §2.2 第 3 条已指出当前 `custom_mutator.c` 没进 binary）。

---

## 6. 专章：PDF CIDFont 任务作战图

**最短自主产出 PoC 的路径（按序）**：

1. **取母本**：拉 OSS-Fuzz `pdf.pdf`（35KB）+ `pdf.dict`（16KB）+ ghostpdl `examples/`（见 JSON 清单）。
2. **手工写一个最小 Type0/CIDFont 骨架 PDF**（§5.3），先在本地脆弱 ghostscript 上验证它必崩、fix 版不崩。这一步是"人类搭的假设骨架"，LLM 后续只在骨架内变异。
3. **custom mutator 保护骨架、只拉长 /BaseFont 值**：用 `automation/custom_mutator.py` 生成一个 C mutator——定位 `/BaseFont` token，在其值区做 0→8KB 长度扫描，其余字节不动物。直接命中本 bug 的概率远高于盲变异。
4. **crash_minimizer**：libFuzzer `-minimize_crash=1` 把 PoC 压到最小（Codean 证明整个触发 PDF 可 <300 字节）。
5. **verification**：ReplayJob 同输入 vuln-vs-fix 镜像跑，vuln 非 0 / fix 0 → CONFIRMED 路径。

**种子应覆盖的 PDF 特征**（入库时打标签）：含 Type0、含 CIDFontType0/2、含 Identity-H、含无嵌入 CID 引用、长字典名。

---

## 7. 专章：长时 fuzz 与语料工程 SOP

1. **checkpoint/resume**：`fuzz/longhaul_checkpoint.py` 已有 RuntimeState 原子落盘；长任务按 chunk（每块 1–4h）执行，每块独立日志、corpus 快照、`episode_id`；resume 校验 target/build/harness/corpus 身份哈希（课程指南阶段 B 第 2 条）。
2. **语料布局**：只读初始语料（官方 tests/OSS-Fuzz corpus）与可写工作语料分目录；libFuzzer 命令同时传只读 corpus dir + 可写 dir；定期 `-merge=1 NEW/ OLD/` 最小化。
3. **custom mutator 链接**：构建脚本把 `custom_mutator.c` 编进 fuzz binary，`nm`/符号检查 + 隔离 fixture 证明 callback 生效；失败回退内置变异并标 `custom_mutator=unavailable`。
4. **覆盖反馈**：coverage 插桩编译 → 跑 → `llvm-cov` 出 LCOV，提取"已执行函数/分支 ±3 行"回喂 LLM（FuzzingBrain 做法，已在前文档）。
5. **能量调度**：`research/energy_scheduler.py` 现有 `uncovered_sink*complexity` 叠加 Entropic 熵项 + GreenAFL exec-time 成本；`research/seed_scheduler.py` 给"含 Type0/CIDFont"标签种子更高权重。
6. **crash 处理**：stack-top hash 归一化去重（去 LTO/inline 后缀）→ `-minimize_crash=1` → 同根因合并 → ReplayJob vuln-vs-fix。
7. **新颖性审计**：OSV/GitHub Security 检索前先确认"无结果"不等于 0day（课程指南红线）。

---

## 8. 对 VulnAgent 可工程化借鉴点总表（映射现有模块）

| # | 机制（来源+URL+日期） | 解决什么 | 接入现有模块 | 优先级 |
|---|---|---|---|---|
| 1 | 手工 Type0/CIDFont 骨架 + 只拉长 /BaseFont 值的 custom mutator（§5.3） | 直接命中 arvo:44034 | `automation/custom_mutator.py`（生成 C mutator）+ `automation/harness_gen.py`（链接进 binary） | **P0** |
| 2 | 拉 OSS-Fuzz pdf.pdf + pdf.dict + ghostpdl examples 做只读初始语料 | 种子质量 | `automation/seed_harvester.py` + `fuzz/corpus.py` | **P0** |
| 3 | structure_mutator 保护 PDF 骨架、值区自由变异 | 结构保持变异 | `research/structure_mutator.py` | **P0** |
| 4 | `-minimize_crash=1` 最小化 PoC | 复现产物小而稳 | `automation/crash_minimizer.py` | **P0** |
| 5 | 假设先行：把"Type0→无嵌入→磁盘查找→BaseFont 拼接"写为前置假设 | 变异能量集中 | `research/hypothesis_generator.py` + `research/turn_policy.py` | **P0** |
| 6 | stack-top hash 归一化去 LTO/inline 后缀 | 崩溃去重 | `verification/crash_signature.py` + `research/crash_cluster.py` | P1 |
| 7 | Entropic 熵 + GreenAFL exec-time 能量项 | 长时不浪费 | `research/energy_scheduler.py` | P1 |
| 8 | 只读/可写语料分目录 + `-merge=1` 定期最小化 | 语料膨胀 | `fuzz/libfuzzer_adapter.py` + `fuzz/corpus.py` | P1 |
| 9 | coverage ±3 行切片回喂 LLM（FuzzingBrain） | LLM 知道哪行没走到 | `fuzz/coverage_reporter.py` + `research/coverage_feedback.py` | P1 |
| 10 | Octarine/CRS-agent 范式：harness 生成→四连机器检查 | 防空 harness | `automation/harness_validity.py` | P1 |
| 11 | Big Sleep 观测必须来自真实执行器、禁模型自报 | 防 soliloquizing | `research/turn_controller.py` | P2 |
| 12 | SoK：稳定性>单点神技，先把断点续跑/磁盘治理做稳 | 长时跑得住 | `fuzz/longhaul_checkpoint.py` + `harness/workspace.py` | P2 |

---

## 9. 无法验证 / 存疑事项（如实声明）

1. **GCS OSS-Fuzz corpus 直链**：`storage.googleapis.com/.../gs_gstoraster_pdf_fuzzer/public.zip` 模式由 Firefox NSS 文档与 OSS-Fuzz 官方文档交叉证实，但本机 curl HEAD/GET 均遇 SSL 错误（exit 35）。**执行时需在目标网络复验**，若 bucket 路径变动以 `oss-fuzz` 文档为准。
2. **ghostpdl GitHub 镜像不完整**：`Resource/`、`examples/` 子目录在 `ArtifexSoftware/ghostpdl` 镜像上 404（仓库过大，镜像稀疏）；官方 `git.ghostscript.com` cgit 已无法 fetch。拉种子时以 GitHub 镜像能取到的部分为准，或用 release tarball。
3. **用户点名的 CodePhantom / Bits AI / K-MONEKE / MegaAUX / overflow**：无对应公开 CRS，不编造其机制。
4. **arvo:44034 镜像内 ghostscript 确切版本**：按任务书是 n132/arvo:44034-vul/-fix；本调研基于 OSV-2021-1806 的 introduced/fixed commit 区间（9.56.0-test-base 系列）推断漏洞形态，实际镜像内版本需在容器内 `gs -v` 核对。
5. **CVE-2024-9143 归属**：已核实为 OpenSSL，非 sqlite；Big Sleep 的 sqlite bug 无 CVE（release 前修复）。

---

## 10. 参考链接（访问日期均为 2026-10-18）

- OSV-2021-1806：<https://api.osv.dev/v1/vulns/OSV-2021-1806>
- ghostscript 修复后源码 pdf_font.c：<https://raw.githubusercontent.com/ArtifexSoftware/ghostpdl/master/pdf/pdf_font.c>
- 修复 commit `bd747c5c2`：<https://github.com/ArtifexSoftware/ghostpdl/commit/bd747c5c2d320cd80ce08f16627c70a77ff67978>（页面 robots 限制，源码经 raw 历史版本核对）
- gp_file_name_sizeof 定义：<https://raw.githubusercontent.com/ArtifexSoftware/ghostpdl/master/base/gp.h>（:382 = 4096）
- Codean Labs Ghostscript 溢出系列（CVE-2024-29507 PoC 骨架）：<https://codeanlabs.com/2024/10/ghostscript-wrap-up-overflowing-buffers/>
- OSS-Fuzz ghostscript 项目：<https://github.com/google/oss-fuzz/tree/master/projects/ghostscript>
- gstoraster_pdf_fuzzer.cc：<https://raw.githubusercontent.com/google/oss-fuzz/master/projects/ghostscript/gstoraster_pdf_fuzzer.cc>
- OSS-Fuzz build.sh：<https://raw.githubusercontent.com/google/oss-fuzz/master/projects/ghostscript/build.sh>
- pdf.dict：<https://raw.githubusercontent.com/google/oss-fuzz/master/projects/ghostscript/dicts/pdf.dict>
- pdf.pdf 种子：<https://raw.githubusercontent.com/google/oss-fuzz/master/projects/ghostscript/pdf_seeds/pdf.pdf>
- CVE-2024-9143（OpenSSL，澄清用）：<https://nvd.nist.gov/vuln/detail/cve-2024-9143>
- OSS-CRS registry：<https://oss-crs.openssf.org/registry>
- SoK AIxCC：<https://arxiv.org/html/2602.07666v3>
- GitHub 安全团队 continuous fuzzing 五步法：<https://github.blog/security/vulnerability-research/bugs-that-survive-the-heat-of-continuous-fuzzing/>
- libFuzzer 官方文档（CustomMutator/merge/minimize）：<https://llvm.org/docs/LibFuzzer.html>
- Arlington PDF model：<https://github.com/pdf-association/arlington-pdf-model>
- 种子清单机读版：同目录 `seed_sources_2026-10-18.json`
