# AUD-12 Checklist

- [x] `harness/images.py` 是唯一镜像真相：`RESEARCH_BASE.tag=="m1"`，`DEFAULT_RESEARCH_IMAGE=="research-base:m1"`
- [x] 全仓 `research-base:m0` 计数为 0（历史 artifacts 豁免项单独列出）
- [x] `src/` 内除 `harness/images.py` 外无 `"research-base:"` 字符串常量（docstring 与测试 fixture 除外）
- [x] 所有 18 处默认值/回退值引用同一常量（AST 断言）
- [x] 镜像缺失时 `require_image_available` 抛出 `ResearchImageUnavailableError`，消息含镜像名，不静默降级
- [x] `dry_run=True` 不触发镜像校验，既有 dry-run 测试仍通过
- [x] `research.reachability_classify` 在 research profile 的 registry 可见；`experimental_tools=False` 下 transendence 工具仍不可见
- [x] `classify_reachable` 是唯一分类器；`coverage_profile` 的 BFS 已委托（全仓仅一份可达性 BFS；R8 `localized_candidates._shortest_path` 是既有的、语义不同的最短链搜索，未纳入本轮，见交付④）
- [x] `ProgramIndex.reachability` 在索引阶段固化，discovery 不重建 call graph
- [x] discovery 产出 `stages["reachability"]` 与 TOOL_RESULT Evidence（`artifact_sha256` 与文件一致）
- [x] `reachable_unobserved_sinks` 至少影响一处决策（假设排序或改进目标），非仅日志
- [x] `unknown` 不降权、不剔除候选；报告 `scope` 写明"无 callsite 级动态归因"（R8 `REACH_UNREACHABLE` 丢弃路径为既有代码，已登记为豁免，见交付⑥）
- [x] `content["sink_reachability"]` 仅投影 Evidence；无 Evidence 时状态为 `unavailable`，不伪造 0
- [x] 既有测试升级而非弱化：裸证据计数改为存在性 + metadata；m0 fixture 改为非 m0 显式值
- [x] 全部新增测试使用假 docker / fake runner，未启动任何容器
- [x] 未改 `verification/` 判定逻辑、授权边界、`.env`、settings 默认值
- [x] 无 git 写操作；未跑全量 pytest
