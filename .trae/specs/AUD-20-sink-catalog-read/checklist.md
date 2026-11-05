# AUD-20 Checklist

- [x] 判定依据在 spec 中写死（库读族名单 / 下标读 load 判定 / 宏读方案 (b) 及理由）。
- [x] 宏名未出现在 `src/vulnagent/research/`（`Select-String -Pattern EndGetI32` 为空）。
- [x] `budget_exhausted ⇒ paths==()` 未改。
- [x] `truncated` 语义未改。
- [x] `TaintCaps` 默认值未改。
- [x] 无 `chmd.c` / `vvdecimpl.cpp` 特例分支。
- [x] 四档判定代码与定义未改。
- [x] A/A2/B/C 结果 JSON 落 `results_aud20/`，含 path_id。
- [x] libarchive 基线重跑：180,061 条，305.57 s，`truncated=false`，无 `budget_exhausted`。
- [x] 前后对比表齐全（旧/新判定、旧/新路径数、exact path_id）。
- [x] 未命中案例写明原因（库读族对本批案例零贡献，如实记录）。
- [x] 定向测试通过。
- [x] 未触碰红线文件；未跑全量 pytest。
- [ ] 提交前贴 `git diff --cached --name-only`。
