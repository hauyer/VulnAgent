# 热容器运行时探针与真实覆盖前沿（2026-12-13）

本记录只描述当前工作树中已真实运行的部分，不把单测或构建日志当成课程验收。
基线 HEAD 为 `738593c5`，分支 `baseline-2026-11-02`；本轮没有下载镜像、依赖或模型，
没有开启远程模型调用，也没有重新拉取任何 ARVO 镜像。

## 1. 新增的公共能力

| 能力 | 位置 | 真实消费者 |
|---|---|---|
| 常驻热容器（`--network=none --pull=never`） | `sandbox/warm_arvo_container.py` | `experiments/run_warm_probe.py`、`PatchInvestigator(runtime=...)` |
| 无 gdb 的源码探针 | `WarmArvoContainer` + `run_probe_source` | `PatchInvestigator.probe_runtime_values` |
| 探针表达式只读白名单 | `validate_probe_expressions` | 上述工具的入口校验 |
| 真实 `llvm-cov` 导出 | `WarmArvoContainer.collect_llvm_coverage` | `research/coverage_frontier.ContainerSymbolizer` |
| 分支前沿排序 | `parse_llvm_cov_export` / `rank_frontier_from_llvm_cov` | `experiments/run_llvm_cov_frontier.py` |
| 项目自带测试探测 | `PatchInvestigator.run_upstream_tests` | 调查员工具 schema（`ctest` / `make check` / `make test`） |

热容器的源码目录来自 `out/vul` 镜像的 `/src/<project>` 导出副本，挂载覆盖容器内
`/src/<project>`；所有写入落在 `artifacts/` 下，镜像本身不被修改。容器退出、异常或
解释器 shutdown 都会执行 `docker rm -f`。

## 2. 42123 真实运行时探针

实验目录：`artifacts/experiments/warm_probe_42123_20261213/`

- 镜像 `n132/arvo:42123-vul`，项目 `tinygltf`，fuzzer `fuzz_gltf`；
- 源文件 `tiny_gltf.h`，原崩溃行 5769（`model->accessors[size_t(attribute.second)].bufferView`）；
- 在 5767 行前插入一行 `VA_PROBE`，表达式为 `attribute.second` 与
  `model->accessors.size()`；跑原 PoC 后恢复源码并重编普通 ASan 二进制。

`result.json` 的实测字段：

```text
status=ok
compile_rc=0
replay_rc=1
values:
  attribute.second=3  accessors.size()=4
  attribute.second=6  accessors.size()=4
restore_compile_rc=0
```

`attribute.second=6` 大于 `accessors.size()=4`，这是崩溃前真实读到的越界下标，不是
从源码推断出来的值。探针插入使 `#include` 行发生偏移，崩溃栈行号因此与原始行号不同；
实验只使用 `VA_PROBE` 的键值，不以偏移后的栈行号作为身份。

源码恢复后，导出副本中 `VA_PROBE` 计数为 0；`restore_compile_rc=0` 只证明普通构建
重新成功，不证明二进制与探测前逐字节相同（构建时间戳等可能变化）。

同一热容器还做了两项真实检查（`artifacts/experiments/warm_runtime_checks_20261213/result.json`）：

- `run_upstream_tests()` 返回 `status=unavailable`、`reason=no_builtin_test_target`：
  该镜像的 tinygltf 源码树没有 `build/CTestTestfile.cmake`、可用的 `make check/test`
  目标或 `./test`，因此没有伪造“上游测试通过”。
- `inspect_asan_stacks(refresh=True)` 用原 PoC 重跑，返回
  `error_kind=heap-buffer-overflow`、`READ of size 4`。修正 ASan 分段解析后，首个崩溃帧为
  `tinygltf::TinyGLTF::LoadFromString`，文件为容器内
  `/src/tinygltf/tests/fuzzer/build/../../../tiny_gltf.h`，行 **5769**、列 60；
  第二帧 `LoadASCIIFromString` 在同一文件 6149 行。完整结果在
  `artifacts/experiments/warm_runtime_checks_20261213/stack_result.json`。
  5769 行与探针实验的 5767 行是同一崩溃路径上的相邻行；探针插在 5767 行前读取
  `attribute.second`，实际越界发生在 5769 行的 `accessors[...]` 下标访问。

## 3. 42123 真实 `llvm-cov` 覆盖

实验目录：`artifacts/experiments/warm_probe_42123_20261213/work_cov2/`

- 构建：在镜像自己的容器里设置
  `COVERAGE_FLAGS_address="-fprofile-instr-generate -fcoverage-mapping"`，清除旧
  `build.ninja`/`CMakeCache.txt` 后执行 `/bin/arvo compile`；
- 运行：`LLVM_PROFILE_FILE=/ws/run.profraw /out/fuzz_gltf -runs=0 /corpus`；
- 导出：`llvm-profdata merge` + `llvm-cov export -format=text`；
- 恢复：重新清除 profile 对象并构建普通 ASan 二进制，`restored_normal_build=true`。

`coverage.json` 的实测规模：**3168 条 branch，178 个已覆盖行**。
`coverage_compile.log`、`coverage_run.log`、`restore_compile.log` 均保留。
当前代码在 `work_cov8` 复跑得到同样的 3168/178，`frontier_tinygltf_cov8.json` 仍是
`5454 if (err)` 与 `5469 if (err)` 两条，说明结果不依赖 `work_cov2` 的旧构建目录。

排序结果：

- `frontier_all.json`：全文件 top 10；
- `frontier_tinygltf.json`：只保留 `tiny_gltf.h`，得到 2 条真实前沿：
  `5454 if (err)` 与 `5469 if (err)`，均为“guard 已到达、body 行计数为 0”。

这两条前沿来自干净 corpus，不是崩溃 PoC 的路径。原因已实测：覆盖率构建仍带 ASan，
PoC 在 `profraw` flush 前 ABORT；加 `-ignore_crashes=1` 仍 ABORT；把
`SANITIZER` 切到 `coverage` 也没有去掉 ASan。对应的空/零 profraw 目录
`work_cov3`–`work_cov7` 保留为负向证据，未把 `frontier=0` 写成“没有前沿”。

因此当前结论严格限定为：**已能从真实 llvm-cov 报告提取并排序分支前沿；尚未取得
崩溃 PoC 自身路径的覆盖率。** 这解决了“基本块映射漏传播导致 frontier=0”的解析和
排序问题，但没有证明 42123 的崩溃分支已被前沿引擎自动选中。

## 4. 已做与未做

已做：

- 新增 `WarmArvoContainer`、探针白名单、源码恢复、增量编译、`llvm-cov` 导出；
- `PatchInvestigator` 支持 `runtime` / `runtime_poc`，新增 `probe_runtime_values` 与
  `run_upstream_tests`，并加入工具 schema；
- `ContainerSymbolizer` 把 `collect_llvm_coverage()` 接到前沿引擎；
- 42123 真实探针与真实覆盖各跑通一次；
- 42123 真实 `run_upstream_tests()` 返回 `unavailable`，`inspect_asan_stacks(refresh=True)`
  返回可解析的 `heap-buffer-overflow` 栈；期间修正了 ASan 解析器把
  `allocated by thread` 分配栈误并入崩溃栈、以及带空格函数名无法识别的问题；
- 定向回归：`tests/unit/test_warm_arvo_container.py`、
  `tests/verification/test_patch_investigator.py`、`tests/research/test_coverage_frontier.py`
  及相关主链测试合计 **49 passed**。

未做（不能用本轮结果声称完成）：

- `PatchStressTester` 与 6 靶 legacy/investigator `max_rounds=4` 真配对（需要远程模型与
  预算授权）；
- 3 个合成 C 靶机的纯 fuzzer vs 前沿引擎对照；
- 真实难靶 300s × n=3 的 frontier 提升；
- 零重叠 20 项目留出集；
- 50 个 research 孤岛的删除/归档；
- 全仓 pytest 在本次新增代码后的重跑；
- Word/PPT 终版刷新（按用户要求等 Battle 1–4 后封板）。

## 5. 复现命令

```powershell
cd D:\课程设计小学期\VulnAgent
$env:PYTHONPATH='src;.'
.\.venv\Scripts\python.exe experiments\run_warm_probe.py `
  --image n132/arvo:42123-vul --project tinygltf --fuzzer fuzz_gltf `
  --source artifacts\experiments\warm_probe_42123_20261213\source\tinygltf `
  --poc artifacts\experiments\t0t4_script_42123_20261213\poc.bin `
  --corpus artifacts\experiments\behavior_42123_real_20261213\suite `
  --file tiny_gltf.h --line 5767 `
  --expression attribute.second --expression "model->accessors.size()" `
  --out artifacts\experiments\warm_probe_42123_20261213
```

```powershell
.\.venv\Scripts\python.exe experiments\run_llvm_cov_frontier.py `
  --coverage artifacts\experiments\warm_probe_42123_20261213\work_cov2\coverage.json `
  --source artifacts\experiments\warm_probe_42123_20261213\source\tinygltf `
  --include tiny_gltf.h --top 5 `
  --out artifacts\experiments\warm_probe_42123_20261213\frontier_tinygltf.json
```

注意：`run_warm_probe.py` 会临时改写导出源文件，结束时恢复并重编；不要把它指向原始
只读源码树。`collect_llvm_coverage` 会删除源码树内的构建目录与 `.o`，同样只应在
`artifacts/` 下的导出副本上使用。
