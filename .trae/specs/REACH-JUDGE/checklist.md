# REACH-JUDGE Checklist

## 规格与范例
- [x] 四步法每步都有输入、输出、证据与失败处理
- [x] 字段表每行都有位宽/编码、约束、源码行号
- [x] 明确 `dist_cache[4]` / `num-258` 不是 `circular_memcpy` 触发路径
- [x] 记录内联导致 PC 表缺行、gdb 行断点为决定性证据
- [x] `bounded ≠ 安全` 写进规格与报告表头

## 逐条扫描（每条 30 分钟上限）
- [ ] 到达三态有证据（覆盖 before/after 或 gdb 命中；输入 sha256）
- [ ] `not_reached` 写明是“缺构造工具”还是“字段校验挡住”（源码行 + 报错原文）
- [ ] `bounded` 给容量来源 + 余量关系式 + 行号
- [ ] `violatible` 给谓词 + 触发输入形态（本批预计 0）
- [ ] `unresolved` 写明缺哪类事实
- [ ] 跨函数形参容量回到所有调用点

## 报告
- [ ] 总表含：位置、到达、容量、依据、耗时
- [ ] `violatible` 总数与 `unresolved` 剩余条数
- [ ] 0 个 `violatible` 时写边界（未判位置与原因）
- [ ] 不把 `bounded` 写成安全、不把 `Task COMPLETED` 写成漏洞确认

## Git / 环境
- [ ] `docker ps -a --filter name=va-lh-` = 0
- [ ] 不 amend、不 `-A/-u`
- [ ] 仅显式提交 `artifacts/rar5_filter_seed_2026-11-06/`
- [ ] 提交前贴 staged 清单
