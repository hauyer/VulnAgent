# F1 第二阶段复盘：QuickJS 基线 UBSan 深度化

> 2026-09-27 · 目标 26fdf65（2023-12-09 漏洞版）· libFuzzer + ASan + UBSan 子集

## 完成内容

**新增 2 个入口 harness**（与既有 eval/compile 共 4 个，并行长跑）：
- `fuzz_json`：`JS_ParseJSON2(EXT)` + `JS_JSONStringify` → JSON 解析器与序列化器
- `fuzz_module`：`JS_EVAL_TYPE_MODULE` → 模块解析/链接/执行 setup（覆盖最高的入口）

**UBSan 检查集裁剪成功**——这是本阶段最大的工程收获。UBSan 全开在 QuickJS 下**任何输入都崩**，逐轮定位 3 类纯噪音：

| 噪音检查 | 证据 | 根因 | 处理 |
| --- | --- | --- | --- |
| `function` | cutils.c:114 | Windows CRT memcpy/malloc 函数指针调用误报 | `-fno-sanitize=function` |
| `alignment` | libunicode.c:163 | QuickJS Unicode 表**故意 packed 未对齐**（合法设计） | 移除 |
| `float-cast-overflow` | quickjs.h:554 | JS 大数字面量 double→int 语义截断（规范路径） | 移除 |

最终保留：`bounds / pointer-overflow / null` + `-fno-sanitize-recover=undefined`——**无噪音、可长跑、exec/s 与纯 ASan 相当**。

## 结果（4 实例 × 20 分钟并行）

| harness | 迭代 | exec/s | 新增单位 | 崩溃 |
| --- | --- | --- | --- | --- |
| fuzz_eval | ~52,800 | 44 | 1,251 | 0 |
| fuzz_compile | ~52,800 | 44 | 1,231 | 0 |
| fuzz_json | ~55,200 | 46 | 1,541 | 0 |
| fuzz_module | ~52,800 | 44 | 1,302 | 0 |
| **合计** | **~213,600** | — | — | **0** |

**累计 404,000 次迭代（ASan 19 万 + UBSan 21 万），0 崩溃。**

## 诚实的解读：为什么零崩溃

不是"基线干净"一句话能盖过的，三个因素叠加：

1. **表面入口**：4 个 harness 都是"任意字节→引擎入口"，字节级变异对 JS 语法命中率极低——大多数输入在词法/语法层就被拒，到不了深层状态机（内置方法、GC、属性缓存、regexp）。
2. **引擎成熟度**：2023-12-09 快照表层路径边界检查齐全，短时间字节 fuzz 摸不到深水区。
3. **缺结构感知**：没有 JS 语法字典、没有真实脚本种子、没有 builtin 定向 harness。QuickJS 官方 oss-fuzz 能挖到东西，靠的正是结构感知输入 + 大量定向 harness。

## 下一步杠杆（按性价比排序）

| 杠杆 | 成本 | 收益 | 说明 |
| --- | --- | --- | --- |
| **结构感知输入**：JS 关键词字典 + 真实 JS 种子语料 | 低 | 高 | libFuzzer 自带 dictionary；从 QuickJS 测试套件提取种子 |
| **内置对象定向 harness**：RegExp/ArrayBuffer/TypedArray/Date/Promise | 中 | 高 | 每个 builtin 一个入口，字节变异直接进对象方法 |
| 更长预算挂机 | 低 | 中 | 40 万→数百万量级才有意义 |
| F2：LLM 崩溃分析自动化 | 中 | 待 F1 出候选 | 当前 0 崩溃，分析管道无输入 |

**教训沉淀**（已写入 `docs/07_review/quickjs_baseline_ubsan_review.md`）：Windows+UBSan 下 `function` 必误报；QuickJS 的 packed 表与数值截断是合法实现依赖而非 bug；字节级 fuzz 对语法严格语言有天花板——**结构感知是下一阶段第一优先级**。
