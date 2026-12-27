# AUD-24 Tasks

1. [x] spec / tasks / checklist / progress 落盘（先于代码）。
2. [x] A：同对象别名证明（L0/L1/L2），L3 只作说明；比较两侧符号必须过 A 级证明。
3. [x] B：B1 单调剩余量、B2 配对偏移/剩余量；维持链断裂即回落 unresolved；min-branch 下界 guard。
4. [x] C：一级形参容量摘要（同文件全部调用点，全部解析且容量一致；否则 unresolved）。
5. [x] `classify_sink` 判定顺序接入 A/B/C，`capacity_note` 写证明等级。
6. [x] 定向测试：A/L1、A 证不出、B1、B2、B2 断链、C 成功、C 缺调用点、`#define` 后置（19 passed）。
7. [x] 重跑 5 案例到 `results_aud24/`，三态 89 / 280 / 0，对照 107 / 262 / 0。
8. [x] 7 条 unresolved 逐条判定：rank 3 消解（B2+L1+min-branch），其余 6 条未消解。
9. [x] `violatible` 为 0；报告写明判定边界，不把 unresolved 当无漏洞。
10. [x] 写 `report_aud24.md`；4/4 `exact` 与 lead 集测试断言。
11. [ ] 显式路径提交（code / tests+specs+artifacts 分开），贴 staged 清单。
