# 项目外产物回收记录（2026-11-17）

本轮把散落在 `D:\` 根、`D:\tmp`、`D:\课程设计小学期` 一层的 VulnAgent 产物收进项目内 `_external/`。**没有删除任何数据**；被清空的只是搬移后留下的空壳目录。

## 1. 目标结构

```
D:\课程设计小学期\VulnAgent\_external\        （已在 .gitignore 中，整体不入库）
├── _encoding_mishap_2026-11-08\              编码事故证据（原样保留内部结构）
├── coldstore_2026-11-03\                     原 D:\课程设计小学期\_vulnagent_coldstore
├── java_runtime_home_2026-11-08\             原 D:\home
├── ofd3_work_2026-11-08\                     原 D:\va_ofd3
├── pytest_cache_root_2026-10-28\             原 D:\.pytest_cache
├── tmp_2026-11-08\                           原 D:\tmp（除 ws）
└── vhfw_work_2026-11-07\                     原 D:\vhfw_work
```

搬入后合计 **210,397 个文件 / 7,902.14 MB**。

## 2. 逐项搬移结果

搬移方式全部为同卷 `Move-Item`（重命名，不复制）。每个单元在源端生成"相对路径 + 字节 + SHA-256"清单，搬移后在目标端重算并用 `Compare-Object` 比对。

| 单元 | 原位置 | 新位置 | 文件数 | 字节 | 哈希比对 |
|---|---|---|---:|---:|---|
| 编码事故 | `D:\è¯¾ç¨è®¾è®¡å°å­¦æ\`、`D:\璇剧▼璁捐灏忓鏈VulnAgent\` | `_external\_encoding_mishap_2026-11-08\`（保持原名与内部结构） | 30 | 4,480 | 差异 0 |
| OFD3 工作区 | `D:\va_ofd3` | `_external\ofd3_work_2026-11-08` | 647 | 1,341,832 | 差异 0 |
| 固件 Web 工作区 | `D:\vhfw_work` | `_external\vhfw_work_2026-11-07` | 1 | 6 | 差异 0 |
| Java 运行时 home | `D:\home` | `_external\java_runtime_home_2026-11-08` | 11 | 2,207,860 | 差异 0 |
| 根 pytest 缓存 | `D:\.pytest_cache` | `_external\pytest_cache_root_2026-10-28` | 4 | 542 | 差异 0 |
| 临时工作根 | `D:\tmp`（除 `ws`） | `_external\tmp_2026-11-08` | 76,780 | 5,515,617,271 | 差异 0 |
| 冷存储 | `D:\课程设计小学期\_vulnagent_coldstore` | `_external\coldstore_2026-11-03`（含 `2026-11-03`、`2026-11-17_jeecg_runtime_leftover`） | 132,923 | 2,766,819,261 | 差异 0 |

搬移后源端均已不存在（`D:\tmp` 只余下第 4 节的保留项），目标端文件数与字节数与源端完全一致。

`tmp_2026-11-08` 内部保留了原 133 个顶层条目：`kkv`（3,754 MB，kkFileView 源码包 + 构建 + 运行目录 + payloads）、`java2_src`（1,074 MB）、`jdk8`（292 MB）、`maven` + `apache-maven.zip`、29 个 `pytest-*`、7 个 `probe-*`、19 个 `vulnagent_*`，以及 `aj_*`/`xxl*`/`sa_*` 等散文件。这些都是 2026-11-07/08 Java 与 PHP 定向挖掘的下载与构建材料，按批准方案**搬入而不删除**。

## 3. 编码事故证据

`_encoding_mishap_2026-11-08\` 内含两个原样搬入的目录（保持原乱码名，因为目录名本身是证据），并附 `README.md` 说明来源。要点：

- 目录名是「课程设计小学期」的 UTF-8 字节按 GBK 解码后的乱码，内部路径却是本仓库的 `artifacts\...` 结构。
- 其中一份含 `cnvd_hunt_ofd3_2026-11-07\out\ofd_analyze\parsing\escaped_in_parsing_parent.txt` 与 `victim\overwrite_me.txt`，即 2026-11-08 00:06 那次 OFD 解包越界/zip-slip 实测的逃逸痕迹。
- 另一份是同一机制自 2026-10-15 起多次累积的片段（kodbox 请求响应、`submission_2026-11-07\ofd2\_stage` 骨架）。
- 尚未定位写入方；在修复编码与相对路径处理前保留作证据。

## 4. 未搬 / 跳过清单

| 项 | 原因 | 现状 |
|---|---|---|
| `D:\tmp\ws` | 三个测试硬编码依赖（见第 6 节），按要求原地保留 | 保留（空目录，mtime 2026-10-13） |
| `D:\tmp\out_harness.c` | **搬走后 20:39 被其他会话重新生成**，mtime 落在 60 分钟活跃窗口内 | 保留待二次清扫；31 字节，SHA-256 `F5DA3B85…FF013D9` |
| `D:\_va_*` 45→46 个目录 | 另一个会话正在写入，本轮按批准方案不搬 | 46 个 / 13,977 文件 / 906.1 MB；最新目录 `_va_tmp_ep2`（20:11:45） |
| `D:\_va_*.py`、`_va_qjs_harness.c` | 同上（同一会话的探针脚本） | 8 个文件，最新 mtime 20:14:57 |
| `D:\app` | 不在批准清单内，且是空目录树 | 未动 |
| `D:\DockerData`、`20261013课程材料`、`渗透`、`models`、`seed_materials`、`tmp_s2_smoke`、`123pan`、`BaiduNetdiskDownload`、`course-*-20260714-*`、`Trae CN`、系统目录 | 明确不碰 | 未动 |

本轮执行时（20:17）按"跳过 60 分钟内活跃条目"扫描 `D:\tmp` 的 133 个条目，**无一命中**，因此没有因活跃而跳过的条目；第 4 节的跳过项都是明确排除或搬移后新产生的。

## 5. `restore.ps1` 与 `manifest.jsonl` 的路径更新

冷存储搬移后，原 `restore.ps1` 与 `manifest.jsonl` 里的外部路径失效，已更新（仅此两个文件被修改，其余 132,921 个文件保持搬移时原样）。

修改位置：

| 文件 | 行 | 修改前 | 修改后 |
|---|---|---|---|
| `2026-11-03\restore.ps1` | 6 | `..\_vulnagent_coldstore\2026-11-03\restore.ps1` | `_external\coldstore_2026-11-03\2026-11-03\restore.ps1` |
| `2026-11-03\restore.ps1` | 9 | `../_vulnagent_coldstore/2026-11-03/<name>` | `_external/coldstore_2026-11-03/2026-11-03/<name>` |
| `2026-11-03\manifest.jsonl` | 1–3 | `../_vulnagent_coldstore/2026-11-03/<name>` | `_external/coldstore_2026-11-03/2026-11-03/<name>` |

文件哈希（修改前 → 修改后）：

- `restore.ps1`：`D0DF6802…9ED8DDC` → `521ABCA4…553D4648`
- `manifest.jsonl`：`10D6A91C…1739442` → `4E7B0A16…C16C132`

修改后已做三项校验：`restore.ps1` PowerShell 语法解析通过；`manifest.jsonl` 三行均可被 `ConvertFrom-Json` 解析；三个 `new` 路径从仓库根用 `Test-Path` 全部可达。这两处修改发生在哈希比对完成之后，属于有意变更，已在此记录。

## 6. 硬编码外部路径清单（只列不改）

扫描范围：`src/`、`tests/`、`scripts/`、`experiments/`、`configs/`、`.trae/specs/`、`docs/`。

### 6.1 真实代码（会实际读外部路径）

| 位置 | 内容 | 影响 |
|---|---|---|
| `src/vulnagent/benchmark/course_arvo_campaign.py:95,99` | `DEFAULT_JUDGE`、`DEFAULT_ANSWERS_ROOT` = `D:\课程设计小学期\20261013课程材料\...` | 默认值写死；课程材料换位置即失效 |
| `src/vulnagent/benchmark/course_exploitgym_rce.py:65` | `TASK_DIR` = `...\03-exploitgym` | 同上 |
| `tests/unit/test_wasm_structure.py:110-112` | `Path(r"D:\课程设计小学期\VulnAgent\src\vulnagent\benchmark\wasm_structure.py").read_text()` | **按绝对路径读仓库源码**，换机器/改目录名必失败，优先级最高 |
| `experiments/run_course_vulngym.py:73` | `COURSE_DEFAULT_ROOT` = `...\20261013课程材料\assessment` | 实验默认根 |
| `experiments/course/_inspect.py:5` | `ROOT = Path(r"D:\课程设计小学期\VulnAgent")` | 同上 |
| `experiments/build_microtar_archive.py:12` | `ROOT = ...\artifacts\experiments\p1c-microtar-exploration` | 项目内绝对路径，仍不可移植 |
| `experiments/research/libmspack_analyze.py:15,16`、`libmspack_finalize.py:14` | `WS`、`sys.path` 指向项目内绝对路径 | 项目内绝对路径 |
| `scripts/manual_rerun_2026-11-03.ps1:34` | `$Docker = 'C:\Program Files\Docker\...\docker.exe'` | 机器相关 |
| `scripts/start_research_ollama.ps1:3` | `$ModelDirectory = 'D:\123pan\vulnagent-llm\models'` | 指向用户下载目录 |

### 6.2 测试固定路径（dry-run / monkeypatch，路径不需要真实存在）

| 位置 | 内容 | 说明 |
|---|---|---|
| `tests/harness/test_wsl_docker.py:56` | `r"D:\tmp\ws"`，`dry_run=True` | 只构造 argv |
| `tests/harness/test_wsl_docker.py:92` | `r"D:\tmp\ws"`，`_run_process` 已 monkeypatch | 不访问文件系统 |
| `tests/harness/test_wsl_docker.py:113` | `r"D:\tmp\ws"`，同上 | 不访问文件系统 |
| `tests/research/test_wp3_run_manifest.py:270` | `r"D:\tmp\ws"`，`dry_run=True` | 只构造 argv |

结论：这 4 处只是字符串，`D:\tmp\ws` 并非运行必需；保留它只是为了避免本轮顺带改测试。

### 6.3 测试夹具字符串（不是真实路径，无需处理）

`tests/unit/fuzz/test_native_parallel_plan.py:38`、`tests/unit/fuzz/test_value_profile_gate.py:32`（`C:\build\demo*.exe`）、`tests/intake/test_validator.py:88`（非法路径反例）、`tests/unit/test_crash_cluster.py:16`、`tests/unit/test_discovery_ports_symbolize.py:42-43`、`tests/unit/test_libfuzzer_engine.py:45-47`、`tests/unit/test_untrusted_input.py:28,83`。

### 6.4 文档与规格记录（历史命令与审计证据，不改）

`.trae/specs/AUD-15-cross-procedure-taint/progress.md`（11 处 `C:\Users\...\AppData\Local\Temp\...` basetemp）、`.trae/specs/AUD-16-observation-driven-loop/{spec,tasks,progress}.md`（`D:\tmp\pytest-aud16-*`、`D:\flask\miniconda\python.exe`）、`.trae/specs/NATIVE-01`、`.trae/specs/HARNESS-BUILD-UNBLOCK`、`docs/07_review/*.json`、`docs/05_development/_research/*`。

### 6.5 `D:\tmp\ws` 的改造方案（先不动，待批准）

四处均为"路径字符串"，最省事的做法是改用 pytest 内置 fixture，让路径随测试临时目录走：

```python
# tests/harness/test_wsl_docker.py
async def test_start_returns_container_name(tmp_path: Path) -> None:
    backend = WslDockerBackend()
    handle = await backend.start("t9", str(tmp_path / "ws"), image="research-base:test-fixture", dry_run=True)
```

`tests/research/test_wp3_run_manifest.py:270` 同理加 `tmp_path`。若希望路径落在项目内而不是系统临时目录，可在 `pyproject.toml` 里统一配置 pytest 的 `--basetemp`（或 `addopts`）指向 `artifacts/_scratch/pytest`，与 `.gitignore` 中已有的 `/artifacts/_scratch/` 对应。

需要同步处理：`tests/unit/test_wasm_structure.py:110-112` 应改为相对当前文件的路径（`Path(__file__).parents[2] / "src/vulnagent/benchmark/wasm_structure.py"`），否则该测试在非本机路径下必然失败。

## 7. 配置与规范改动

`.gitignore` 新增（本次）：3 行注释 + `/_external/`（第 163–167 行）。

`.gitignore` 另有 3 行 `_scratch` 规则（第 113–117 行）**不是本次改动**，是同期另一会话写入的，已确认与本方案不冲突。

`AGENTS.md` 新增 §10.1「产物落盘位置（硬约束）」（第 159–171 行，14 行），要求所有下载、解压、构建产物、日志、临时目录写在项目内且被 `.gitignore` 覆盖，禁止盘符根与用户目录，禁止代码中硬编码盘符路径。

`AGENTS.md` §13 的一行改动同样来自另一会话（要求 `.env` 必须经 `Settings`/pydantic-settings 读取），非本次改动。

## 8. 前后状态

| 指标 | 搬移前（20:15） | 搬移后 | 说明 |
|---|---:|---:|---|
| 仓库已跟踪文件数 | 15,098 | **15,098** | 未变，`_external/` 不入库 |
| `git status --porcelain` 行数 | 357 | 361 | 增加来自其他会话的新未跟踪文件，非本次搬移 |
| D 盘可用空间 | 334,884 MB | 334,326 MB | 同盘移动不释放空间，差值来自其他进程写入 |
| `_external` 体积 | 0 | 7,902.14 MB / 210,397 文件 | 全部为搬入内容 |
| `D:\` 根外部残留 | 7 类 | 仅剩 `_va_*`（等会话停止） | 见第 4 节 |
