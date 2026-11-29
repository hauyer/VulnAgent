# libbf 自主验收：任务清单

1. [ ] `settings.py` 增加 `model_io_audit_enabled: bool = True`（env `MODEL_IO_AUDIT_ENABLED`）。
2. [ ] 新建 `src/vulnagent/llm/model_io_audit.py`：schema `model_io_audit/1`、64 KiB 截断、原子写、`model_io_index.jsonl`、写入失败只告警。
3. [ ] `automation/discovery.py::_generate_observed_model_output` 接线，覆盖 harness_generation / seed_generation / harness_repair（及同类 discovery 决策点）。
4. [ ] `llm/agent_observability.py::AgentModelCallObserver.call_and_consume` 接线，覆盖 planner_advisory。
5. [ ] 新增 `tests/llm/test_model_io_audit.py`（正常写入、截断、关闭开关、写失败不影响主链、decision_source）。
6. [ ] 跑 `tests/llm` 相关子集 + `tests/contracts` + `tests/architecture`。
7. [ ] 无人干预复跑 libbf，输出目录 `artifacts/autonomous/libbf_2026-11-08-r2`（保留首轮产物）。
8. [ ] 核对：每个实际模型调用都有 `model_io/<call_id>.json`；失败则整理精确阶段、原始报错、已排除原因。
9. [ ] 汇报：结论、各阶段耗时、模型实际参与位置、fallback 标注、失败边界（如有）。
