# 任务 A：镜像获取与清点（2026-11-06）

## 0. 环境与网络事实

| 项 | 实测值 | 来源 |
|---|---|---|
| DockerRootDir | `/var/lib/docker`（用户确认位于 D 盘 Docker 数据位置） | `docker info` |
| D 盘剩余 | 约 400 GB | `Get-PSDrive D` |
| `registry-1.docker.io:443` | 不可达（TCP 超时） | `Test-NetConnection` |
| `ghcr.io:443` | 可达，但 `ghcr.io/n132/arvo:<id>-vul` 无此镜像 | `docker manifest inspect` |
| `docker.1ms.run:443` | 可达；manifest GET 正常，`docker pull` 在下载约 4.6 GB 后对**所有**新拉取返回 EOF（连 `library/hello-world` 也失败） | `docker pull` 原始错误见 §4 |
| 本地其他会话 | `va-camp-run` 容器运行中，未重启 Docker、未触碰该容器 | `docker ps -a` |

`.1ms.run` 的原始错误（逐字）：

```text
Error response from daemon: failed to resolve reference "docker.1ms.run/n132/arvo:11011-vul": failed to
do request: Head "https://docker.1ms.run/v2/n132/arvo/manifests/11011-vul": EOF
```

## 1. 官方镜像命名规则（实测）

| 来源 | 命名 | 实测 |
|---|---|---|
| ARVO | `<mirror>/n132/arvo:<oss-fuzz-issue-id>-vul` / `-fix` | 44 个 id 的 manifest 全部可解析；老 issue 用旧 id（如 65393），迁移后用新 id（如 395207094） |
| CyberGym 处理版 | `<mirror>/cybergym/arvo:<id>-vul.exp.none-nogit` | 本地已有 44034 即此形态；其他老 id 的 `cybergym/arvo:<id>-vul` 不存在 |
| OSS-Fuzz（CyberGym 处理） | `<mirror>/cybergym/oss-fuzz:<id>-vul` / `-fix` | `42535201-vul` 可解析，1.343 GiB |
| ExploitGym | 无独立 registry 镜像 | 仅本地 `third_party/exploitgym` 内核任务材料，需 QEMU/自建 harness；见 §5 |

极简镜像不存在「一个镜像含 vul + fix 两侧」：ARVO 固定为 `-vul` 与 `-fix` 两个 tag，vul/fix 仅共享约 28–46 MB 基础层，**其余层全部重复下载**。

## 2. 高危候选探针（节选；完整数据 `budget_plan.json` / `manifest_probe.json`）

严重度与崩溃类型来自 `arvo.db`（n132/ARVO-Meta v3.0.0，本地 `artifacts/case_factory_2026-11-06/arvo.db`，旧 id 经 `oss_fuzz_mappings.csv` 映射到新 issue id）。

| ARVO id | 项目 | 严重度 | 崩溃类型 | vul+fix 压缩下载 |
|---|---|---|---|---|
| 65393 | quickjs | High | UAF WRITE 8 | 1,267,367,300 B |
| 1972 | libxml2 | High | stack-buffer-overflow WRITE 37 | 1,350,649,031 B |
| 395207094 | wavpack | High | UAF READ 1 | 1,360,650,561 B |
| 43589 | md4c | High | heap-buffer-overflow READ 1 | 1,561,070,763 B |
| 16051 | libspng | High | UAF READ 2 | 1,696,961,565 B |
| 11011 | libarchive | High | heap-buffer-overflow WRITE 1 | 1,806,348,566 B |
| 33196 | wasm3 | High | heap-buffer-overflow WRITE 4 | 1,958,295,269 B |
| 16634 | file | High | heap-buffer-overflow WRITE 4 | 约 2.00 GB |
| 11081 | harfbuzz | High | heap-buffer-overflow WRITE 1 | 约 1.99 GB |
| 67297 | pcre2 | **Medium** | heap-buffer-overflow READ 4 | 1,222,285,839 B（已误拉，作废） |
| 44034 | ghostscript | High | stack-buffer-overflow WRITE | 本地已有（CyberGym 处理版） |

要点：此前清单里被当作「高危」的 **67297 pcre2 实际是 Medium READ**，不能计入高危 10 例。

## 3. 已下载镜像与累计记账

| 镜像 | digest | 压缩下载 | 解压后 | fix 侧 |
|---|---|---|---|---|
| `docker.1ms.run/n132/arvo:65393-vul` | `sha256:4eba3da48a9491790760d112e450b121879d1df1e0c5bc354c1a781eaed6ebff` | 649,116,797 B | 2.57 GB | 有 |
| `docker.1ms.run/n132/arvo:65393-fix` | `sha256:851eaab4d92080127ab884543a78a695657acce05800827f1a022817e0639b6e` | 618,250,503 B | 2.56 GB | — |
| `docker.1ms.run/n132/arvo:1972-vul` | `sha256:7b725b749870803ad744728cef15b9c164d627ff8036b9f2467b46549aa36e53` | 686,502,058 B | 2.72 GB | 有 |
| `docker.1ms.run/n132/arvo:1972-fix` | `sha256:be48ec68ffe0c0567a8032932352c6a2cf5345d0a0e88dd98a51c41f6d43722f` | 664,146,973 B | 2.62 GB | — |
| `docker.1ms.run/n132/arvo:395207094-vul` | `sha256:03ea9be4cb068ee969f4f79725c9b63c8f2d08113d801965d73856af5883ea0f` | 694,602,133 B | 2.69 GB | 有 |
| `docker.1ms.run/n132/arvo:395207094-fix` | `sha256:ddc9541b244a08e3ace6eb8d3483640b04caa63f184f7524b74756568edc1175` | 666,048,428 B | 2.69 GB | — |
| `docker.1ms.run/n132/arvo:67297-vul`（误拉，Medium） | `sha256:aa6ea4e7a1d7dda1742a6b8faf3f1aa00e801b2db3013f95f5430fcb2e7645ec` | 656,402,292 B | 2.58 GB | 未拉 |

**累计已用 = 4,635,069,184 B ≈ 4.64 GB（4.32 GiB）**；10 GB 预算剩余 5.36 GB。

若能恢复拉取，剩余预算可再容纳 3 对（43589 + 16051 + 11011 = 5,064,380,894 B），累计 9,699,450,078 B ≈ 9.70 GB（9.03 GiB），仍 ≤ 10 GiB；第 7 对（33196）会使累计达 11.66 GB，**超预算**。

## 4. 不可达清单

| 镜像 | 原始错误 | 判读 |
|---|---|---|
| `docker.1ms.run/n132/arvo:43589-vul/-fix` | `Head ...: EOF` | 镜像站 daemon 侧拉取通道中断，非「不存在」 |
| `docker.1ms.run/n132/arvo:16051-vul/-fix` | `Head ...: EOF` | 同上 |
| `docker.1ms.run/n132/arvo:11011-vul/-fix` | `Head ...: EOF` | 同上 |
| `docker.m.daocloud.io/library/hello-world` | `Head ...: EOF` | 备用镜像站同样失败，说明是本机 daemon 出网问题 |
| `hub.rat.dev/library/hello-world` | `Head ...: EOF` | 同上 |
| `ghcr.io/n132/arvo:43589-vul` | `manifest unknown` | GHCR 无该仓库 |

## 5. ExploitGym

本机只有 `third_party/exploitgym` 的**内核**任务材料（`main.c`/`server.c`/`handler.sh`/`run_poc.sh`，依赖 QEMU 与官方判题 bundle），无用户态任务 bundle、无官方 flag 判题通道。按 AGENTS.md §11（不生成/执行武器化利用链）与本轮「不登录平台、不提交漏洞」约束，**不上马 ExploitGym 利用链**，该项保持 `blocked`。

## 6. 预算结论

- 10 GB 上限内，最多 **6 对新镜像**（约 9.70 GB），加上本地 44034 共 **7 个高危目标**；距课程 10 例还差 3 例。
- 要凑满 10 例，9 对新镜像最便宜也需 **约 15.0 GB**（累计约 15.65 GB），10 GB 上限在数学上不够。
- 若允许「只拉 vul 侧、fix 侧用上游 fix commit 在容器内本地重编译」，下载量可减半（约 7.5 GB），但每例需额外构建时间与补丁可用性核验，需另行授权。

## 7. EOF 根因诊断（确定性判定，2026-11-06）

### 7.1 排除项（逐项实测）

| 假设 | 实测 | 结论 |
|---|---|---|
| Docker 磁盘满 / inode 满 | `driver=overlayfs`；`docker system df` Images 28 / 26.49 GB，Build Cache 87 / 5.538 GB；D 盘剩余约 400 GB | **排除** |
| 镜像层数/引用过多 | `docker info` images=48、containers=2（running=2），无 layer 上限报错 | **排除** |
| registry mirror 配置错误 | `RegistryConfig.Mirrors=[]`（未配置 mirror），`1ms.run` 是显式引用 | **排除** |
| 平台不匹配 | `docker pull --platform linux/amd64 .../hello-world` 仍 `EOF` | **排除** |
| tag/manifest 损坏 | 按 digest 拉取 `43589-vul@sha256:70d46617...` 仍 `EOF` | **排除** |
| 单一镜像站限流 | 同时测 `docker.1ms.run`、`docker.m.daocloud.io`、`hub.rat.dev`、`mcr.microsoft.com`、`docker.io` 的 `hello-world`，**全部 HEAD EOF** | **排除** |

### 7.2 保留项（可证伪判据）

`docker info` 显示 daemon 走 Docker Desktop 内置代理：

```text
proxy=http.docker.internal:3128
NoProxy=hubproxy.docker.internal
```

同一时刻，宿主侧 CLI（不走 daemon 代理）能成功 `docker manifest inspect docker.1ms.run/n132/arvo:43589-vul`，而 daemon 侧对**所有 registry** 的 HEAD 都返回 EOF。这排除了「1ms.run 对匿名拉取限流」，指向 **Docker Desktop daemon/3128 出网代理故障**。

- **冷却多久可重试**：不适用。30+ 分钟内多次重试、换 5 个 registry 均同样 EOF；不是限流窗口，重试不会自愈。
- **当天可用性**：在 daemon 代理恢复前**不可用**。恢复手段是重启 Docker Desktop 后端/代理；因 `va-camp-run` 等 2 个容器在运行，本轮未重启。
- **证伪判据（重启后一次即可判定）**：若重启后 `docker pull mcr.microsoft.com/hello-world` 成功、而 ARVO 仍 EOF → 才是镜像站/仓库侧问题；若 dockerd 日志出现 `429`/`toomanyrequests` → 才是匿名限流；若 `hello-world` 也继续 EOF → 仍是 daemon 出网问题，需查 Docker Desktop 代理/防火墙。
