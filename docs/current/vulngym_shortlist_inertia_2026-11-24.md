# VulnGym 候选覆盖 vs 12 槽排序：惰性结论（2026-11-24）

条件：离线 53 条（有本地真值文件），不跑模型，评分默认 `same_scope_taint_bonus=3`，
候选池 cap `per_file≤4`、`per_bucket≤2`、12 槽不变。所有数字来自
`offline_route_selection.json` / `route_selection_full.log`（同目录）。

## 0. 结论先行

**候选生成侧的覆盖补齐，在 12 槽 shortlist 下是惰性的。** 补齐后真值对确实进了候选池，
但排名远低于入选线，L2 不变。瓶颈不在"候选没生成"，而在"排序/选择前沿"。

两条实证排名（全池、含 route 补齐后）：

| entry | 真值 | 覆盖对得分 | 全池排名 |
|---|---|---|---|
| `entry-00063` | routes/account.route.ts:9 → services/account.service.ts:112 | 6 | **469 / 653** |
| `entry-00270` | routes/login-method.route.ts:8 → controllers/login-method.controller.ts:86 | 8 | **54 / 474** |

同池顶部被 `same_scope` 的 11 分对占满（`same_scope` 基础 2 + shared 2 + taint 3 + 邻近 3），
跨文件链（5–8 分）系统性排在其后。

## 1. 两条 `parser_miss` 的真实根因（符号解析，不是缺语法）

- `entry-00063`（Flowise `account.route.ts`）：路由→controller 能解析，但 handler
  `register` 是薄包装（service:268），真值在**跨两层同文件私有方法**里：
  `register → saveRegisterAccount(231) → createRegisterAccount(107)`，真值 112 落在后者。
- `entry-00270`（Flowise `login-method.route.ts`）：controller handler `read`(64) 的函数 span
  本来覆盖真值 86；但旧逻辑只要解析到任意下游 service（这里是 `AzureSSO.getCallbackURL`）
  就**丢掉 route→controller 的 span 对**，于是覆盖对没进池。

## 2. 通用修复（无仓库/项目/语言/CVE/entry 分支）

改在 `expand_typescript_route_controller_findings`（`course_vulngym_localize.py`），
仅在该 fallback 被显式启用时生效（`include_function_spans=True`）：

1. **route→controller handler 函数 span 无条件产出**：不再因解析到下游 service 而丢弃。
2. **同文件调用闭包（深度≤2）**：新增 `_ts_intra_file_callees`，从 handler 起沿同文件内
   实际定义的被调用函数展开（只认本文件里真的定义了的符号，不猜名字），覆盖薄包装→实现的链。

效果：`entry-00063` 现产出 `account.service.ts:107`（span 覆盖 112）；
`entry-00270` 产出 `login-method.controller.ts:64`（span 覆盖 86）。无新依赖。

## 3. 4 臂全量（53 条）

臂：`base`=quota_even 无 route；`score`=score_ordered 无 route；
`route`=quota_even+route 覆盖；`route_score`=score_ordered+route 覆盖。

| 臂 | L1 | L2 | L3 | 候选池总量 | 池内真值对 | pooled FPR | 单文件最大占比 | 选择耗时 |
|---|---|---|---|---|---|---|---|---|
| base | 22 | 8 | 4 | 12608 | 65 | 99.48% | 33.3% | 5.42s |
| score | 22 | 8 | 3 | 12608 | 65 | 99.48% | 33.3% | 5.31s |
| route | 22 | 8 | 4 | 13280 | 70 | 99.47% | 33.3% | 6.26s |
| route_score | 22 | 7 | 3 | 13280 | 70 | 99.47% | 33.3% | 6.28s |

翻牌：

- `score`：得 `entry-00466`，失 `entry-00181`（L2 8→8，L3 4→3）。
- `route`：L2/L3 无变化（0 得 0 失）。
- `route_score`：失 `entry-00181`，无得（L2 8→7）。

`entry-00181` / `entry-00182` 的 C4：base 两条都 True；`score` 与 `route_score` 都把
`entry-00181` 打掉（C4 `(118,126)` 回归），只有 `route`（quota_even）保住两条。

## 4. 新增候选的真/噪

route 覆盖 53 条合计新增 **672** 条候选（≈12.7/条，池 +5.3%），其中 span 覆盖真值的仅 **5** 条
→ 新增候选精度 **0.74%**（噪声 667/672）。pooled FPR 99.48%→99.47%，基本持平。

运行开销：route 展开 53 条合计 **146.65s**（≈2.77s/条）；选择环节本身 +0.8s 量级。
未引入 tree-sitter / Joern 等重依赖。

## 5. 决策（按既定判据）

- **不实现"证据类别序"重排**：`route_score` 臂 L2/L3 未升反降且 `entry-00181` 的 C4 回归，
  不满足"L2/L3 提升、00181/00182 不回归、pooled FPR 不上升"的判据。
- **不把 `selection_policy` 默认切到 `score_ordered`**：它只是用 `entry-00181` 换 `entry-00466`
  （L2 净 0、L3 −1），C4 回归。
- **不采用 route-chain 最低配额**（B 方案）：与判据冲突，且会挤掉同 subtype 的其他对。
- `include_route_controller` 保持 opt-in、默认关；覆盖能力保留，供后续与评分模型一起评。

## 6. 源码改动

- `src/vulnagent/benchmark/course_vulngym_localize.py`
  - 新增 `_ts_intra_file_callees`（同文件调用闭包，深度≤2）。
  - `expand_typescript_route_controller_findings`：route→controller span 无条件产出；
    service/controller 侧追加同文件调用闭包对。
- 回测脚本：`artifacts/course_datasets_scale_2026-11-17/vulngym_two_stage/offline_route_selection.py`
- 测试：`test_vulngym_route_controller_fallback.py` + `test_course_vulngym_localize.py` 64 passed / 1 skipped。

## 7. 边界

- 离线、无模型调用；真值仅评测侧读取。
- 结论仅覆盖"12 槽 + 现有 cap + 现有评分"这一配置；槽宽本身未改，属下一步单独评估。
