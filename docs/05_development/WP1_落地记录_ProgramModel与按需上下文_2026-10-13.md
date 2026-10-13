# WP1 落地记录：Code-aware ProgramModel 与按需上下文（2026-10-13）

> 《VulnAgent_能力与推理升级开发文档_2026-10-13.md》WP1 实施记录（提交基点：f0c02d6，分支 feature/0day-harness）。

## 1. 交付内容

### 1.1 新模块 `src/vulnagent/research/program_model.py`

私有研究领域记录（不改冻结公共契约）：

- `SymbolRef`：name / qualified_name / kind / file / line_start / line_end / file_hash(sha256 前 16 位) / completeness / evidence_level。符号与文件 hash + 行范围绑定，名字不再可猜测。
- `RepoSnapshot`：snapshot_id / project_identity / commit / target_dir / files / file_hashes / parse_errors / skipped_oversized / scanned。
- `ProgramMap`：snapshot + symbols + call_graph + entry_points + parser_version + token_budget + truncated_paths + unresolved_paths；`symbol()` 精确查询（qualified 优先）、`symbols_in_file()`、`callees()`、`summary_text(max_tokens)` 有界摘要（显式报告 TRUNCATED/UNRESOLVED/parse_errors，防模型把不完整 map 当完整仓库）。
- `ProgramModelProvider`：只读 facade。`build(root, ...)` 跑一次 `SourceProjectParser` 生成 map 并 attach；`resolve()` 精确查询；`slice_symbol(ref)` 直接按 SymbolRef 行范围窗口读取（`read_lines_range`），不再依赖正则重扫——C/C++ 函数定义也能切片，大文件后部符号可定位。

### 1.2 context_slice 大文件边界修复（`analyzers/source/audit/context_slice.py`）

- `read_lines_range(path, start, end)`：流式读取指定行区间（1-based 含端点），不整读文件。
- `_scan_for_definition(path, symbol, max_scan_lines)`：流式扫描全文件定位定义行（旧实现只读前 max_lines 行，大文件后部符号永远找不到）。
- `slice_symbol` / `slice_call_site` 改为"流式扫描定位 + 精准区间读取"，支持大文件中部/后部符号与调用点。
- `SliceResult` 新增 `unread_ranges`：预算截断显式记录未读文件/范围。

### 1.3 native_parser 稳定性修复（tree-sitter binding 缺陷）

**根因**（已定位）：py-tree-sitter 0.26.0（及 0.24.0）与已装语法包（tree-sitter-c 0.24.2 等）在 Windows/CPython 3.13 上存在 ABI 不匹配，表现为：
- Node 对象引用计数归零时 dealloc 段错误（0xC0000005，faulthandler 显示 `Garbage-collecting` / `_text` 内崩溃）；
- 边遍历边丢弃临时节点时非确定性崩溃；预收集全部节点后稳定。

**修复**：
1. `pyproject.toml` 固定 `tree-sitter>=0.25.2,<0.25.3`（0.25.2 + grammar 0.24.x 验证稳定：cJSON.c 3 次全量 parse_file OK）。
2. 代码层防御（跨版本有效）：`_walk` 将每个产出节点 append 进线程本地 keepalive，`parse_file` 开头 clear 本线程会话；整个解析期间任何 Node 的引用计数不为零。
3. `parse_file` 两阶段化：`items = list(_walk(root))` 预收集全部节点，再 `_ast_from_items(items)`（有界 AST，截断标记 `ast_truncated`）与 `_function` 批量处理。

### 1.4 ResearchDriver 接入（`src/vulnagent/research/driver.py`）

- `__init__` 新增 `program_map` / `program_provider`（未给 provider 时自动构建并 attach）。
- `lead_hypothesis_prompt()` 新增程序地图块：map 摘要 + 入口文件首符号切片 + 前两个符号切片（确定性选择，不含答案），每条切片标注 file、行范围、sha256 前缀；预算 `max_tokens=1800`，超预算显式标注截断。
- map 缺失/未扫描 → 提示词要求 `blocked/uncertain`，禁止编造函数路径；并要求 source/sink 指向真实符号（格式 file:line）。

### 1.5 运行器接入（`experiments/research/run_full_track.py`）

`run_full_track` 从 `artifacts/cve_repro/src/<target>` 构建 ProgramMap（missing → 诚实 unavailable map），传给 ResearchDriver。

## 2. 验证

- 单元/集成：`tests/unit/test_context_slice.py`（+3：大文件后部符号、深行调用点、截断 unread_ranges）、`tests/research/test_program_model.py`（新 9 用例：定位/hash/精确查询/missing 诚实/summary 预算/切片回读/driver prompt 有无 map）——87 passed（含 source_audit）。
- 真实目标集成（host 侧，无容器）：
  - cjson-1.7.18：2 文件 / 115 符号 / 236 调用边，`parse_value → cJSON.c:1325-1377`（后部符号定位成功），构建 0.3s；
  - miniz-3.0.2：10 文件 / 190 符号 / 603 边，`tinfl_decompress → miniz_tinfl.c:186-670`，1.1s；
  - pugixml-1.14：3 文件 / 742 符号 / 1854 边，`parse → pugixml.cpp:2691-2737`，1.3s。
- 全量回归：1274+ passed（见提交记录）。

## 3. 完成标准对照（文档 WP1）

| 标准 | 状态 |
| --- | --- |
| 研究 Prompt 内代码声明可点回文件/行/符号/snapshot hash | ✅ 切片带 file:line + sha256 + map digest |
| 单元查询能找到大文件后部符号 | ✅ 真实目标 parse_value/tinfl_decompress/parse 均后部定位 |
| 模型无法获得代码或状态不确定 → blocked/uncertain 不编造 | ✅ map 缺失提示词强制；unresolved/truncated 进摘要 |

## 4. 遗留

- `run_full_track` 的 `episodes>1` 时每轮仍复用同一 map（快照不变时正确；若后续支持版本切换需重建 map）。
- deepseek-reasoner 回切调优仍在留档（文档 §9.2）。
