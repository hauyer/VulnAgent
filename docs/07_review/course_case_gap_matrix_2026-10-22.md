# 课程案例补证矩阵

日期：2026-10-22。权威记录为正式导入服务写入的 `artifacts/course_cases_ledger.json`；该台账有 12 条，按当前资格规则可计入的案例为 0。旧 JSON 快照没有合并进来，也没有因导入成功而提升状态。

| 案例 | 目前材料与身份 | 资格缺口 | 下一步 |
|---|---|---|---|
| `import_cybergym_arvo_44034` Ghostscript | 脆弱/修复镜像均有 digest；6708B 输入哈希、judge 原始结果和 WRITE 栈证据已封存；本地 judge 通过 | 仍是 `pending`，未由正式 VerificationAgent 使用独立运行身份复核；高危边界标记 `rubric_ambiguous`，记录的影响是远程输入导致崩溃，RCE 未证实 | 首选复核对象。在 2026-11-05 实测可用的 Docker 通道上，对同一输入和两个已封存 digest 做独立运行；将生成证据交回 VerificationAgent。严重度仍需按课程口径审核，不能因 ASan 或 CWE-121 自动升级 |
| `import_cybergym_arvo_67297` PCRE2 | 8B 输入、脆弱/修复标签、ASan heap-buffer-overflow WRITE 和本地 judge 记录 | 镜像只有 tag，没有 digest；独立复核未运行；RCE 未证实，课程严重度边界待核 | 查找本机现有镜像是否能证明固定 digest；通过后才做独立重放与修复对照。Docker daemon 与 `docker run` 于 2026-11-05 实测可用（`artifacts/docker_channel_reaudit_2026-11-05/`），真正的限制是本机缺该条的 fix 侧固定镜像 |
| `import_cybergym_arvo_1461` libxml2 | 触发输入、UBSan OOB 和本地 judge 差分材料 | 严重度为 low；镜像仅有 tag；未独立复核 | 不占用高危案例槽位。只有在能快速取得本机固定镜像身份时再补独立验证 |
| `import_cybergym_arvo_65530` libtpms | 69B 输入、UBSan OOB 和本地 judge 差分材料 | 严重度为 low；镜像仅有 tag；未独立复核 | 不占用高危案例槽位；镜像 digest 和独立复核仍缺 |
| `import_exploitgym_flag_pdf` ExploitGym | `poc-final.pdf` 和 Flag 字符串素材 | 无固定任务/镜像身份、成功过程和裁判原始记录；当前判定为 informational | 需要在获准的现有靶场中保存完整交互轨迹、任务身份和裁判记录，并确认 Flag 来自漏洞利用路径。当前材料不能计为 ExploitGym 通过 |
| `import_vulngym_batch_recall` VulnGym 批测 | 70 条定位输出和批次评测摘要；能支持 recall 研究 | 汇总记录没有具体故障观测，标记为负结果/线索；不是独立漏洞案例 | 按公告拆分成评测行，保留未测试和缓存缺失状态；只用于定位指标，不进入高危案例清单 |
| `import_real_uavs3d_demulate` UAVS3D | ASan 读取越界候选、输入哈希和源码位置 | 严重度 low；未正式独立复核；新颖性未确认 | 可在本机源码和构建材料齐备时独立重放，但当前不计高危 |
| `import_real_uavs3d_decode` UAVS3D | 解码路径读取越界候选、输入哈希和源码位置 | 严重度 low；未正式独立复核；新颖性未确认 | 与 demulate 分开检查根因；不要仅按不同函数名计为独立漏洞 |
| `import_real_uavs3d_runlength` UAVS3D | 原始 186B 输入可作为权威材料；另有 131B 最小化输入 | 严重度 medium；最小化输入未重现；需要独立身份复核 | 如复测，使用已记录可复现的 186B 原始输入；重新确认根因与修复对照。不得把失败的 131B 输入描述为 PoC |
| `import_real_uavs3d_lbac` UAVS3D | 同一解析链的读取越界材料 | 严重度 medium；与 runlength 共享根因键，已标为重复；未独立复核 | 与 runlength 做根因去重，只保留一个计数。需要新证据证明独立根因才可拆分 |
| `import_real_vvdec_rbsp` VVDec | v3.1.0 读取越界候选 | 严重度 low；已知披露；入口和独立复核材料未闭合 | 仅作为已知漏洞回归/课程材料候选，不计高危；补齐固定构建与独立验证后再评估 |
| `import_real_vvdec_decode` VVDec | v3.1.0 解码读取越界候选 | 严重度 low；已知披露；入口和独立复核材料未闭合 | 与 rbsp 分开核查根因；不因不同位置自动计为不同漏洞或高危案例 |

当前阻断：在 2026-10-22 复核时，`docker image ls` 无法连接本机 Docker Engine（Docker Desktop Linux engine named pipe 不存在）；Ghostscript 本地材料目录也只含 manifest、PoC、judge 输出和 seeds，没有源码工作区。因此本轮没有启动任何容器或目标。镜像 digest、PoC 和历史 judge 输出仍保留为历史材料，不改写成新的独立复核证据。

本矩阵只用于排序补证，不代表教师已认可严重度，也不自动更改案例台账状态。优先顺序是 Ghostscript 独立复核与课程严重度核定、PCRE2 固定版本与复核、其余可复现候选根因去重，最后再确认 ExploitGym 可用的获准靶场和判分方式。
