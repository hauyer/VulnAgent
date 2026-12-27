# Web 目标执行面设计与可行性评估（2026-11-27）

只出设计，未改代码。范围：让 TS/JS 目标从“定位到行”走到“可执行、可确认”。

## 0. 结论摘要

- **静态条件（lockfile + 启动脚本 + 无外部服务强绑定）**：14/14 条满足，11/11 个快照满足。
- **叠加本机工具链后**：**9/14** 条可起（全部 n8n 快照，Node 24 满足 `>=22.16`）；**5/14** 起不来（全部 Flowise 快照，要求 Node `>=18.15 <19 || ^20`，本机只有 Node 24，且无 nvm/volta/fnm）。
- 本轮**没有真正执行** `pnpm install` / build / start，所以“可起”是“声明与工具链兼容”，不是“已启动成功”；install/build 失败率未测。
- 授权类 oracle 建议**新增并行**，不动 sanitizer 签名口径。

## 1. 通用执行面

### 1.1 入口：RepoProfiler（只读，产出计划）

输入只有快照目录，不读 advisory 答案。输出 `RuntimePlan`：

```json
{
  "runtime": {"kind": "node", "version": "22.16"},
  "package_manager": {"kind": "pnpm", "version": "10.22.0", "lockfile": "pnpm-lock.yaml"},
  "install": ["pnpm", "install", "--frozen-lockfile"],
  "build": ["pnpm", "build"],
  "start": {"cmd": "pnpm start", "cwd": ".", "port": 5678, "health": "/healthz"},
  "env": {"DB_TYPE": "sqlite", "...": "..."},
  "services": [],
  "seed": {"mode": "repo-migrations|api-fixtures", "steps": []},
  "reason_codes": []
}
```

探测顺序全部是**能力探测**，不是框架识别：

1. **包管理器**：按锁文件唯一确定（`pnpm-lock.yaml` → pnpm，`package-lock.json` → npm，`yarn.lock` → yarn）；同时读 `packageManager` / `engines` 固定版本。冲突（多锁文件）→ fail closed。
2. **启动命令**：`package.json.scripts` 里按 `start` → `dev` → `workspaces/*/package.json` 的 `start`/`bin` 的顺序找；候选命令必须能被解析为“长驻进程 + 监听端口”。找不到 → 报 `no_start_command`。
3. **端口**：`PORT`/`N8N_PORT` 等 env 名 + `.env*example` + 常见默认（3000/5678/8000）；由运行器用端口租约分配后通过 env 覆盖，不信任仓库默认值。
4. **数据库**：读配置默认值；Flowise `DATABASE_TYPE` 默认 `sqlite`、n8n `DB_TYPE` 默认 sqlite（本批已核实）。默认 sqlite 是“无外部强绑定”的关键；若默认指向 postgres/mysql → 计划里必须出现 `services`，否则 `external_service_required`。
5. **服务依赖**：仓库声明了 compose 才起 compose 服务（只起被引用的 service），不自动引入 DB/Redis。
6. **种子数据**：优先用仓库自带 migration/seed；没有就走“API 引导”：注册两个租户、各自一个用户和一个资源，资源名写入每租户随机 nonce（供 oracle 指纹用）。

### 1.2 确定性与隔离

- **工具链固定**：Node 版本来自 `engines`/`.nvmrc`，用 corepack/volta 固定；pnpm 版本来自 `packageManager`，没有就按锁文件版本反推，绝不使用“本机最新”。
- **离线可复现**：pnpm store 预热 + `--frozen-lockfile`；build 走 turbo 缓存。
- **每个 job 一个容器**：快照只读挂载，写目录独立；容器内非 root；网络默认禁出站，只允许本地探针。
- **重置**：每轮确认前重建 sqlite 文件与数据目录，避免上一轮残留。
- **就绪判据**：端口 listen + `health` 探针 200 + 首屏/登录路由可用；超时即 `start_timeout`。
- **失败原因码**：`no_lockfile` / `no_start_command` / `runtime_version_mismatch` / `external_service_required` / `install_failed` / `build_failed` / `start_timeout` / `health_failed`。全部落盘，不静默降级。

### 1.3 防止“只有特定框架能跑”的隐性分支

- 适配器只接受 `RuntimePlan` 的能力字段；**禁止**任何 `if repo == ...` / `if framework == "next"` 分支。
- 加一条硬门禁：profiler 对全部快照跑一遍，产出计划；代码评审 + 单测检查源码中不出现仓库名/组织名常量。
- 歧义时 fail closed（例如同时存在 pnpm 与 npm 锁文件），不允许“猜一个能跑的”。

## 2. 授权/越权 oracle：差分回放

### 2.1 判据（2×3 矩阵）

准备两个租户 A、B 各一个资源（`R_A`、`R_B`），资源内容里写入每租户随机 nonce（指纹 `F_A`/`F_B`）。

| 请求 | 期望 | 作用 |
|---|---|---|
| A → `R_A` | 200 且含 `F_A` | 基线：证明功能正常、指纹可读 |
| B → `R_A` | 403/404 **且不含** `F_A` | 被测：越权 |
| B → `R_B` | 200 且含 `F_B` | 有效性对照：证明 B 的会话与请求形状合法 |
| anon → `R_A` | 401/403 且不含 `F_A` | 未授权 |
| A → `R_B` | 不含 `F_B` | 对称对照：排除“任何人都能读” |

**确认条件**：基线、有效性对照、对称对照全部成立，且 `B→R_A` 或 `anon→R_A` 拿到了 `F_A`（或写操作造成 A 侧可读回的状态变化）。任一对照不成立 → 记 `setup`/`environment`，不算确认。

### 2.2 反误判

- **内容而非状态码**：只用 200/403 判会误判；必须有指纹内容或写后读回的效果。
- **指纹唯一性**：nonce 由运行器生成并写入资源，不是“id 字段非空”这种通用值；排除错误信封里回显请求 id 的情况。
- **公共资源豁免**：如果 `anon→R_A` 本来就返回 `F_A`，说明端点设计为公开，不是漏洞；此时只能靠 sibling 守卫（已有路由级差分）作为意图证据，不能单凭差分下结论。
- **缓存与重放**：每次用新资源 id；同一请求间隔重发一次，排除 CDN/进程缓存。
- **业务正常返回**：以 `B→R_B` 的 200 作为“正常返回”的模板；`B→R_A` 的响应若与该模板同构（同一 DTO、同一字段集）且含 `F_A`，才算泄漏。
- **写入类**：以 A 身份读回被 B 修改后的值，确认副作用真实存在。

### 2.3 与现有 sanitizer oracle 的关系

- **并行新增，不扩展**：sanitizer oracle 继续只认 ASan/UBSan 签名，不加入 HTTP 语义；授权差分是独立证据类型 `authz_differential`，写自己的 `verification_record`。
- 共享同一套身份/哈希接地：源文件哈希、请求字节哈希、租户/资源 id、manifest。
- 合并规则：任一枚举到执行证据的 oracle 都可给出 `CONFIRMED`，但记录分类型保留；没有执行证据仍是 `UNCERTAIN`（沿用 `ReplayBackedVerifier` 的语义）。
- 证据最小集：请求/响应原文哈希 + 状态码 + 指纹命中 + 写后读回值 + 目标版本标识。

## 3. 可行性实测（14 条，逐条核对）

14 条对应 11 个快照（Flowise 4、n8n 7）。

| 快照 | 条目 | lockfile | start/dev | 服务入口 | 仓库根 compose | DB 默认 | 本机 Node 兼容 |
|---|---|---|---|---|---|---|---|
| Flowise 7c803f | 00064 | pnpm-lock | start/dev/build | packages/server/src/index.ts | 无 | sqlite | 否（需 18/20） |
| Flowise af81d8 | 00269 | pnpm-lock | start/dev/build | packages/server/src/index.ts | 无 | sqlite | 否 |
| Flowise 55b691 | 00262, 00277 | pnpm-lock | start/dev/build | packages/server/src/index.ts | 无 | sqlite | 否 |
| Flowise 4b1b8b | 00466 | pnpm-lock | start/dev/build | packages/server/src/index.ts | 无 | sqlite | 否 |
| n8n 538181 | 00186 | pnpm-lock | start/dev/build | packages/cli/bin/n8n | 无 | sqlite | 是 |
| n8n 911d37 | 00105 | pnpm-lock | start/dev/build | packages/cli/bin/n8n | 无 | sqlite | 是 |
| n8n 3af909 | 00189, 00176 | pnpm-lock | start/dev/build | packages/cli/bin/n8n | 无 | sqlite | 是 |
| n8n 60670e | 00085 | pnpm-lock | start/dev/build | packages/cli/bin/n8n | 无 | sqlite | 是 |
| n8n 24af74 | 00113 | pnpm-lock | start/dev/build | packages/cli/bin/n8n | 无 | sqlite | 是 |
| n8n 8e81f3 | 00184, 00180 | pnpm-lock | start/dev/build | packages/cli/bin/n8n | 无 | sqlite | 是 |
| n8n 09e2c2 | 00511 | pnpm-lock | start/dev/build | packages/cli/bin/n8n | 无 | sqlite | 是 |

- 本机：Node `v24.15.0`、pnpm `11.24.0`、corepack `0.34.6`；无 nvm/volta/fnm。
- 按你给的三个条件：**14/14**。
- 叠加 Node engine：**9/14**；5 条 Flowise 仅因 Node 版本不满足而起不来（装 Node 20 即可，不需要改仓库）。
- 未测：`pnpm install` 成功率、turbo build 时长、启动/健康检查、种子流程、差分请求能否打通。这些必须在实现阶段实测，不能用本表替代。

## 4. 风险

1. **起不来占比**：当前 5/14（35.7%）被本机 Node 版本挡住；加上 install/build 失败（native 依赖、postinstall husky、网络）可能再降。启动失败的条目只能停在 `harness`，与现在的端到端结果一样。
2. **启动成本**：两个仓库都是 pnpm workspace + turbo，安装体积以 GB 计、build 多包并发；单条准备时间远高于定位（当前定位 1–10 分钟），批量成本会成为主项。需要 store 预热与 build 缓存，否则每轮都重付。
3. **隐性框架分支**：一旦为 Flowise/n8n 写“专门启动逻辑”，就退化成按仓库特判。必须坚持能力探测 + fail closed，并加“源码不得出现仓库名”的检查；否则第 4 个仓库进来时全部重写。
4. **oracle 误判**：授权类最大的风险是把“公共端点”或“业务允许的共享”判成越权。2×3 矩阵和 nonce 指纹能挡住大部分，但“意图”最终仍依赖 advisory 类别 + sibling 守卫，单靠差分不够。
5. **非确定性**：端口、时间、sqlite 残留、后台 worker/队列、license/首次注册流程；每个 job 必须从干净数据目录起。
6. **安全**：执行的是不可信仓库代码。必须容器化、只读挂载快照、限制出站、禁止挂载宿主目录；这条不满足就不应开跑。
7. **跨平台**：本机是 Windows，仓库脚本大量假设 POSIX（`start:default` 用 `./run`）。建议执行统一放 Linux 容器，Windows 只做控制面。

## 5. 待确认

- 是否接受“先只支持 Node/pnpm 单栈”，把非 Node 目标直接记为 `unsupported_runtime`。
- 是否允许为补齐 Node 版本引入固定版本运行时（corepack/volta 或容器镜像）。
- 授权 oracle 的“意图”证据是否只用 sibling 守卫 + advisory 类别，还是要额外要求人工标注的访问策略。
