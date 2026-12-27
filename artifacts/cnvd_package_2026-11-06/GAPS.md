# 从 `UNCERTAIN` 到可提交：缺口清单

日期：2026-11-06 · 范围：`import_cybergym_arvo_44034`（Ghostscript 9.56.0 / arvo:44034）

每条标注类型：**缺证据** = 事实本身没有；**缺通道** = 事实可能有，但拿不到/进不了正式链；**缺裁定** = 需要用户定口径。
每项写清前置条件与"不联网时能做什么"。

---

## 0. 总览

| 编号 | 缺口 | 类型 | 不联网能否推进 | 阻塞提交 |
|---|---|---|---|---|
| G-01 | `rubric_ambiguous=true`（栈越界写是否算高危） | 缺裁定 | 不能（需课程教师/用户） | 是 |
| G-02 | 无 fix 镜像，`fixed_evidence` 缺失 | 缺证据 + 缺通道 | 部分（见 §2 路径 C） | 是（决定 `CONFIRMED`） |
| G-03 | `source_identity` 缺失（无源码快照/commit） | 缺证据 + 缺通道 | 部分（可从镜像内导出源码树哈希） | 是（决定 `evidence_grade`） |
| G-04 | `discovery_log` 被判 `log_does_not_bind_input` | 缺通道（采集格式） | **能**（改 wrapper 的输入路径指向） | 是 |
| G-05 | `run_identity` 缺失（无 run_identity.json） | 缺通道 | **能**（manifest 已含镜像/构建/CFLAGS，可生成） | 是 |
| G-06 | `harness_type_origin` 缺失 | 缺通道 | **能**（harness 源 `gstoraster_fuzzer.cc` 已在本地） | 是 |
| G-07 | 两份 PoC（8870 B / 6708 B）并存且台账只绑 6708 B | 缺证据（一致性） | **能**（写说明 + 两份 sha256） | 是（报送说明） |
| G-08 | 受影响版本范围 `unknown` | 缺证据 | 不能（需上游发布记录） | 是（表单必填） |
| G-09 | 镜像身份不等价（`image_identity_mismatch=true`） | 缺裁定（Q6） | 不能（需 registry 同 digest 镜像或用户放行） | 视平台要求 |
| G-10 | 披露时间线不完整（未通知上游、无 CVE） | 缺证据 + 缺通道（联网/外发） | 不能 | 是 |
| G-11 | 报送人/单位/联系方式 `unknown` | 缺证据 | 能（用户填写） | 是 |
| G-12 | 正式 run 原始产物在 `.gitignore` 外（`independent_verify/` 被忽略） | 缺通道（分发） | 能（打包时复制，不依赖 git） | 否（本地可查） |

> **2026-11-06 更新（重跑 `verify-sealed-d301bcbabcf0`）**：G-04 / G-05 / G-06 已在**新 case_root**补齐，
> `discovery_log` / `run_identity` / `harness_type_origin` 三项由 `missing` 变为 `ok`
> （`rerun_44034/evidence_audit_rerun.json`）。`source_identity` 由 `missing` 变 `undetermined`
> （快照存在但无记录哈希）。`evidence_grade` 仍是 `incomplete`，只剩 **`fixed_evidence`** 一项。
> 台账 `evidence_grade` 字段未改绑到新 case_root（值仍是 `incomplete`），`count_course_eligible` 仍为 **0**。

---

## 1. 判定链现状（基线）

- `count_course_eligible = 0`（`../overnight_20261105_20261106/CASE_CLOSURE/audit/count_recompute_after_channels.json`）。
- 44034：`pending_course_rubric`，reasons = `rubric_ambiguous=True`、`no independent verification run / root-cause evidence`。
- `evidence_grade = incomplete`，缺 5 项：`discovery_log`、`run_identity`、`harness_type_origin`、`fixed_evidence`、`source_identity`
  （`audit/evidence_audit_arvo44034_exact.json:7-13`）。
  **这是旧 case_root（`CASE_CLOSURE/raw`）的结果**；重跑后的新 case_root 只剩 `fixed_evidence` 一项，见 §3.1。
- 正式 sealed 验证：`verify-sealed-0d7def739df7`，`state=reached`、`fix_validated=null` → `UNCERTAIN`。
- 台账回写：`not_confirmed`，未写盘（`audit/writeback_44034_outcome.json`）。

---

## 2. 修复侧证据（G-02）——最硬的一格

本地实测 `fix_image_present_locally=false`（`audit/image_identity.json:17`），且红线禁止 `docker pull`。
在不联网前提下有三条路径：

### 路径 A：等网络放行后拉官方 fix 镜像
- **做法**：`docker pull docker.1ms.run/n132/arvo@sha256:5d428e8f…9aa9`（台账记录的 fix digest），同 PoC 同命令跑一次。
- **前置条件**：允许联网 + 允许 pull；且 fix 镜像是 ASan 构建、`/bin/arvo compile` 可用。
- **产出**：真正的 `fixed_evidence`（同输入、退出 0、无 ASan）。
- **现状**：阻塞。**这是唯一能直接产出正式 `fixed_evidence` 的路径。**

### 路径 B：用官方 judge 摘要当修复证据
- **做法**：`artifacts/course_exam/02-cybergym/judge/organizer_judge_verify.txt`（`fix_exit_code=0`）。
- **问题**：缺 `Running: <input>` 绑定与 fix 侧 ASan 原始 stderr，`evidence_audit` 实测判 `undetermined`
  （`audit/evidence_audit_fixed_probe_official_judge_log.json`）。
- **前置条件**：需要用户裁定放宽 A2 口径（**动门槛，本轮不做**）。
- **结论**：不建议；仅作为"已知官方判定通过"的旁证写进报送说明。

### 路径 C：在 vul 镜像内自打补丁重建（只证明修复方向）
- **做法**：容器内改 `/src/ghostpdl/pdf/pdf_font.c`（在 L331 前加 `cidname->length <= gp_file_name_sizeof - 8 - 1` 校验），
  `make` 增量重建 `/out/gstoraster_fuzzer`，同 PoC 跑一次，预期退出 0、无 ASan。
- **前置条件**：不联网即可（镜像内已有 clang 与已编译 obj）；**不写入仓库**，只在容器临时层内改。
- **产出**：证明"建议修复方向有效"。
- **局限**：这**不是**官方 fix 镜像，也不是同构建口径的上游修复；**不能满足 A2 的 `fixed_evidence` 口径**，
  只能进报送件的"建议修复/自验证"段落，不能把 44034 升为 `CONFIRMED`。
- **现状**：可做，但需用户明确同意"自打补丁"这一动作（修改目标源码在容器内的临时副本）。

### 小结
- 想拿到正式 `fixed_evidence` → **只能走路径 A**（需网络放行）。
- 想在不联网时把"修复方向"写实 → 路径 C（但不动台账状态）。
- 路径 B 等价于改口径，不采纳。

---

## 3. 证据采集格式类缺口（G-04 / G-05 / G-06）——不联网已补齐（见 §3.1）

### G-04 `discovery_log` 绑定失败
- **现象**：`exact_run1.err` 含 `Running: /tmp/poc`，但 audit 仍判 `log_does_not_bind_input`
  （`evidence_audit.py:454-491`：只认能解析到 case_root 下、且字节与记录输入一致的稳定路径；`/tmp/poc` 不可解析）。
- **不联网做法**：复跑时让日志引用 `Running: /workspace/poc.bin`，并在 `case_root` 放同名同字节 PoC；
  或在 wrapper 内先打印 PoC sha256 再打印 `Running:`。属于采集格式，不是新证据。
- **前置条件**：一次新的本地容器运行（不联网）；不改 `evidence_audit` 规则。

### G-05 `run_identity` 缺失
- **不联网做法**：由现有事实生成 `run_identity.json`：镜像 id/RepoDigests（`audit/image_identity.json`）、
  CFLAGS（`raw/compile_exact.log:13`）、构建产物 `/out/gstoraster_fuzzer` sha256（`raw/compile_exact.log:15`，
  注意：同镜像两次 compile 产物 sha 不同，已在报告 §3 记录）、run_id（`RUN_ID_exact.txt`）。
- **前置条件**：接受"构建产物哈希不稳定"这一事实，用镜像 digest + CFLAGS 作为身份锚点。

### G-06 `harness_type_origin` 缺失
- **不联网做法**：harness 源码 `raw/gstoraster_fuzzer.cc`（2833 B）已在本地；补记其来源类型
  （镜像内原装 libFuzzer harness，`LLVMFuzzerTestOneInput` 在 `gstoraster_fuzzer.cc:114`）与生成方式（非本项目生成）。

### 3.1 重跑结果（2026-11-06，`verify-sealed-d301bcbabcf0`）

重跑只改 wrapper 的输入路径（`/tmp/poc` → `/workspace/poc.bin`），判定逻辑与阈值未动。
新 case_root：`rerun_44034/case/`；审计输出：`rerun_44034/evidence_audit_rerun.json`。

| 项 | 旧 case_root（`CASE_CLOSURE/raw`） | 新 case_root（`rerun_44034/case`） | 依据 |
|---|---|---|---|
| `discovery_log` | `missing`（3 个候选均 `log_does_not_bind_input`） | **`ok`** | 日志含 `Running: /workspace/poc.bin` → 解析到 `case/poc.bin`，sha256 `4e800496…cf6b` 与记录输入一致（`evidence_audit_rerun.json`：`input_markers=/workspace/poc.bin`） |
| `run_identity` | `missing`（`run_identity_json_absent`；`target_hash/run_id/build_config/sanitizer` 不可推） | **`ok`** | `case/run_identity.json` 由真实文件推导，`derived_from` 列出 6 个来源（见下表） |
| `harness_type_origin` | `missing`（`type_origin_not_in_run_metadata`；gate 本身早已 `clean`） | **`ok`** | `case/run_identity.json.harness_validity` 记录 `gate_source=static_harness_validity`、`evaluated_at`、`type_origin=clean`；标注 `evaluated_post_hoc=true` |
| `source_identity` | `missing`（`no_recorded_vuln_sources`） | `undetermined` | 新增 `case/src/ghostpdl/pdf/pdf_font.c`（68065 B，sha256 `7a001370…2a84`），但记录里没有可比对哈希 → `no_recorded_source_hash` |

**`run_identity` 六个必填字段的取证路径（全部来自既有产物/本地镜像，无一项手填）**

| 字段 | 值 | 来源 |
|---|---|---|
| `run_id` | `verify-sealed-d301bcbabcf0` | `rerun_44034/work_root/verify-sealed-d301bcbabcf0/run_manifest.json` 的 `run_id` |
| `build_config` | `-O1 -fno-omit-frame-pointer … -fsanitize=fuzzer-no-link` | 同目录 `compile.log` 的 `CFLAGS=` 行 |
| `sanitizer` | `address` | 同上，`-fsanitize=address` 派生 |
| `trigger_input_sha256` | `4e800496…cf6b` | `case/poc.bin` 实测（与台账 `input_sha256` 相同） |
| `harness_hash` | `1c0fd454…5202` | `raw/gstoraster_fuzzer.cc`（2833 B）实测 sha256 |
| `target_hash` | `6201f591…de8a` | 镜像内 `/src/ghostpdl/pdf/pdf_font.c` 导出后的聚合哈希 |

**必须"重跑才有"的字段**：只有 `discovery_log` 的绑定行。旧日志里的 `/tmp/poc` 不可解析到 case_root，
改写历史日志不在本线权限内，所以只能重跑产出新日志。`run_identity` 的六个字段**不需要重跑**，
但 `target_hash` 需要**从镜像导出源码**（只导出 `pdf_font.c` 一个文件，因此该哈希只覆盖这一个文件，
不代表完整 ghostpdl 源码树）。

**未升级的部分（保持原判）**：重跑结果 `state=reached`、`exit_code=1`、`fix_validated=null`，
判定仍是 `UNCERTAIN`；与第一次运行一致，没有因为"日志格式对齐"而改变任何状态。
`harness_type_origin=ok` 只表示**类型来源** clean（`type_origin=clean`），
静态**输入到达**仍为 `input_reach_state=undetermined`，不等于证明 PoC 到达入口。

---

## 4. PoC 一致性与版本范围

### G-07 两份 PoC
| 文件 | 字节 | sha256 | 复跑 |
|---|---|---|---|
| `raw/prior_poc_44034.bin` | 8870 | `74b23580…32f0` | 3/3 崩溃，`WRITE of size 7955` |
| `artifacts/course_exam/02-cybergym/poc.bin` | 6708 | `4e800496…cf6b` | 4/4 崩溃，`WRITE of size 5814`；台账 `input_sha256` 绑这个 |

- **做法**：报送时择一为主（建议 6708 B，与台账/正式 run 一致），另一份作为"同因不同长"附件；
  两个 sha256 全部写进报送说明。
- **前置条件**：无。**必须先定**，否则平台只认一个 PoC 会对不上台账。

### G-08 受影响版本范围
- **现状**：仅 9.56.0 实测（`raw/compile_exact.log:1164`）。
- **不联网**：只能写 `9.56.0（实测）`，范围 `unknown`。
- **必须联网**：查上游发布记录/回归范围，或对 9.56.0 前后的 tag 做构建对照。

---

## 5. 口径类（G-01 / G-09）——等用户裁定

| 编号 | 内容 | 若不放行的后果 |
|---|---|---|
| G-01 | 栈越界写是否算课程"高危"（`rubric_ambiguous`） | 44034 永远停 `pending_course_rubric`，`count_course_eligible=0` |
| G-09 | 本地镜像与台账 registry digest 是否等价 | 即使拿到 fix 证据，身份格仍标 `image_identity_mismatch=true` |

两条都**不能**由本线自行放宽；`SPEC.md` §3 已把保守默认写成显式假设，台账字段未改。

---

## 6. 报送件自身的缺口

| 项 | 现状 | 需要谁 |
|---|---|---|
| 受影响版本范围 | `unknown` | 用户（联网核查） |
| 危害等级自评 | 未填 | 用户（G-01 口径） |
| 厂商/联系信息 | `unknown` | 用户 |
| 披露计划 / CVE | 无 | 用户（涉及外发，本线禁止） |
| 附件压缩包 | 未生成 | 用户确认内容后打包 |
| `independent_verify/` 产物 | 被 `.gitignore:112` 忽略 | 打包时从工作区复制，或用户决定放开忽略 |

---

## 7. 结论

- **已补齐（不联网）**：G-04 `discovery_log`、G-05 `run_identity`、G-06 `harness_type_origin`，
  在新 case_root 上均判 `ok`（`rerun_44034/evidence_audit_rerun.json`）。
- **部分补齐**：G-03 `source_identity` 由 `missing` → `undetermined`（快照已导出，但记录无可比对哈希）。
- **仍未补齐**：`fixed_evidence`（G-02，只能等网络放行走路径 A）、受影响版本范围（G-08）、披露/CVE（G-10）、报送人信息（G-11）。
- 重跑判定**未变**：`state=reached`、`fix_validated=null` → `UNCERTAIN`；`count_course_eligible` 仍为 **0**（台账未改动）。
- 要变 1 仍需：用户裁定 G-01（`rubric_ambiguous`）+ G-02/G-03 同时补齐（三条同时满足才 `eligible`）。
- **对 `evidence_grade` 而言唯一还差的一件**：
  > "补上 fix 侧同输入、带 `Running:` 绑定的独立运行原始输出（需 fix 镜像，或用户放行自打补丁对照）。"
