# NLTK VulnGym 真实 Docker 复测记录

日期：2026-10-22  
运行身份：`2026-10-22-nltk-docker-formal-evaluate`  
目标：VulnGym 本地任务 `01-vulngym`，`nltk/nltk` commit `40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e`  
已知标签：`GHSA-JM6W-M3J8-898G`  
镜像：本机已有 `vulngym/nltk-wordnet:40d0bc1d`，image/repo digest `sha256:92f91b99bd8b9db0196c0b30158d0ca18e5771f94d5bc8ffe867506cce3f4754`

## Docker 启动故障与恢复

Docker Desktop 启动失败时，日志显示 WSL 无法挂载 `D:\DockerData\docker_data.vhdx`，错误为 `Wsl/Service/AttachDisk/MountDisk/HCS/E_ACCESSDENIED`。因此 Docker Desktop 的 WSL 后端没有看到预期数据盘，Docker Engine 起不来。检查没有发现需要重建数据盘的证据。

停止失效的 Desktop/WSL 状态后，以管理员权限启动已经安装的 Docker Desktop，数据盘挂载成功，Docker Engine 29.8.2 恢复运行。没有修改 VHDX ACL、重装 Docker、下载镜像或安装依赖。该机器后续启动 Docker Desktop 时请使用“以管理员身份运行”，否则同一 WSL 挂载权限问题可能再次出现。

## 真实容器执行

通过正式入口 `experiments.run_course_vulngym evaluate` 执行本地官方 judge，使用本机已有的 VulnGym 镜像。输入复用定位运行 `20261022T132037-0b113b` 生成的 100 条 findings，SHA-256 为 `b78a1a78ca3adeccb1fecda94d621076406f5e3b247944325a7f0bfb42b2abe5`。候选生成使用确定性无模型路径，没有读取 ground truth。

Judge 确认容器服务启动后 `/` 返回 HTTP 200；本地任务 judge 发出该任务的触发请求后，服务关闭，容器以退出码 0 结束，端口连接被拒绝，服务日志出现 `Server shutting down!`。动态 oracle 为 `CONFIRMED`。单任务官方评分为 advisory recall `1/1`、entry recall `1/1`，100 条候选中有 96 条未匹配 ground truth。容器在结束后已清理，运行后 `docker ps -a` 无残留容器。

这次测的是公开已知的 NLTK VulnGym 任务，结果属于已知披露的定位和动态复现证据。它不表示系统独立发现了漏洞，不是 0day 发现，也不等于完成全套课程考核。

## 修复的程序问题

第一次直接调用官方 judge 时，动态阶段实际完成，但 Windows GBK 控制台无法编码 judge 后续 Unicode 输出，造成结束阶段 `UnicodeEncodeError`。正式 runner 之前没有强制子解释器使用 UTF-8。现已在 `experiments/run_course_vulngym.py` 为 judge 子进程增加 `-X utf8`，并将 `python_utf8_mode` 写入 `judge_result.json`。新增回归覆盖子进程参数和结果解析。

修复后从正式项目入口重跑，judge 与外层 evaluate 均以退出码 0 完成。`tests/benchmark_course` 共 **92 passed**。首次 GBK 失败和 UTF-8 直接 judge 的日志分别保存在[直接 Docker 运行记录](../2026-10-22-nltk-docker-live/judge_output.txt)与[UTF-8 复测记录](../2026-10-22-nltk-docker-live/judge_output_utf8.txt)；正式 runner 的结果摘要见 [`evaluate/judge_result.json`](evaluate/judge_result.json)。

## 关键文件与摘要

- [机器可读运行清单](manifest.json)：Docker 版本、启动故障及恢复方式、目标 commit、镜像 digest、输入身份、容器身份、结果和限制。
- [`evaluate/judge.stdout.txt`](evaluate/judge.stdout.txt)：官方 judge 的完整输出。
- [`evaluate/judge.stderr.txt`](evaluate/judge.stderr.txt)：标准错误输出（空）。
- [`evaluate/judge_result.json`](evaluate/judge_result.json)：正式 CLI 的结构化评测结果。
- [`export/findings.jsonl`](export/findings.jsonl)：本次输入给 judge 的 100 条候选。
- [候选来源报告](../2026-10-22-nltk-route-priority-100-final3/RESULTS.md)：本地定位 run 与生成口径。

正式 evaluate 的 judge SHA-256：`32da40a920077dbb706aff22508772406ae81a9a7f89e4c01a2eff762dc80deb`。结构化结果 SHA-256：`749c4e1fe6f8df44a556b25a8593e2ded7d8a64b9dc00fb4cb20e0dcf189e2b4`。未下载镜像、源码、依赖或模型，也没有记录 API key 或其他秘密。
