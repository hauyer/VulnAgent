# llvm-cov 覆盖集喂给 reachable_gap（research-base:m1）

更新：2026-10-15。本页说明如何用镜像里自带的 clang 源码覆盖（source-based coverage）
产出"实际覆盖函数集"，替换掉之前 `nm --defined-only` + 崩溃栈正则的粗近似。

## 工具位置（无需安装，不要重下）

镜像 `research-base:m1`（Ubuntu clang 18.1.3）里：

- `llvm-cov-18` → `/usr/bin/llvm-cov-18`（在 PATH 上）
- `llvm-profdata-18` → `/usr/bin/llvm-profdata-18`（在 PATH 上）
- 未加后缀的 `llvm-cov` / `llvm-profdata` 不在 PATH，但真实二进制在
  `/usr/lib/llvm-18/bin/`。
- 没有独立的 `sancov` 可执行文件——source-based coverage 用运行时
  `.profraw`，不需要 `.sancov` dump。

`src/vulnagent/harness/clang_coverage.py::find_llvm_tools()` 已经按
`llvm-cov` → `llvm-cov-18` → `/usr/lib/llvm-18/bin/llvm-cov` 的顺序解析，
容器内直接用即可，不需要改 PATH 或软链。

## 三步出覆盖集

1. **编译时插桩**（harness 的 `compile_build(coverage=True)` 已经做了）：
   ```
   clang ... -fprofile-instr-generate -fcoverage-mapping ... -o fuzz_target
   ```
2. **跑的时候指定 profile 输出**（`run_fuzz(profile_file=...)` 已经做了）：
   ```
   LLVM_PROFILE_FILE=$PWD/fuzz.profraw ./fuzz_target ...
   ```
3. **收集集合**，在容器内：
   ```python
   from pathlib import Path
   from vulnagent.harness.clang_coverage import collect_gap_sets
   from vulnagent.research.reachable_gap import analyze_gap

   cs = collect_gap_sets(
       binary=Path("work/fuzz_target"),
       profraw=Path("work/fuzz.profraw"),
       allowed_basenames={"chmd.c", "lzx.c", "mszipd.c"},  # 只统计目标库源文件
   )
   # cs.errors 非空时表示本次测量失败（profraw 缺失/工具没找到/非零退出），
   # 此时 cs.reachable/cs.observed 为空集合，必须按"未知"处理，不能沿用旧 nm 近似。
   gap = analyze_gap(cs.reachable, cs.observed)
   # gap.coverage_ratio = covered / reachable（0.0 表示分母为空=未知）
   ```
   等价命令行（给 shell 调用）：
   ```
   PYTHONPATH=/repo/src python3 -m vulnagent.harness.clang_coverage \
       --binary work/fuzz_target --profraw work/fuzz.profraw \
       --allow chmd.c,lzx.c
   ```

## 集合语义（和 reachable_gap 的约定对齐）

- `reachable` = llvm-cov export 里**所有**带覆盖映射的函数（命中与否都算），
  替换掉原来的 `nm --defined-only`。
- `observed` = 其中运行计数 `count > 0` 的函数，替换掉原来崩溃栈上的函数名
  正则。
- 两边都来自同一份 `llvm-cov export`，命名一致（静态函数形如
  `file.c:func_name`），set 运算直接成立，不需要再和 nm 符号对齐。
- `allowed_basenames` 把结果限定到目标库源文件，避免把 libFuzzer runtime、
  ASan runtime 和 harness 自己的函数算进分母。

## 验证记录

2026-10-15 在镜像内用最小 C 样例（`called_fn` 被调、`uncalled_fn` 不被调）
跑通：`total_functions=3, covered_functions=2, coverage_ratio=0.6667`，
`reachable_not_covered=['s.c:uncalled_fn']`，与 `analyze_gap` 对接无报错。
复现方法：`docker run --rm --entrypoint sh research-base:m1` 内依次执行
`clang -O0 -g -fprofile-instr-generate -fcoverage-mapping` 编译、
`LLVM_PROFILE_FILE=...` 运行、再调
`python3 -m vulnagent.harness.clang_coverage --binary ... --profraw ...`。
