# 课程高危案例集（本地动态验证）

镜像 `research-base:m1`，容器 `--network none`，clang-18 + ASan/UBSan。
均为**自研教学靶例**（非第三方 CVE、非 0day）；每行均经真实容器运行：
脆弱版触发 sanitizer（非零退出），最小修复版同输入退出 0。

| 案例 | CWE | 严重度 | 脆弱版退出 | 特征命中 | 修复版退出 | 验证 |
|---|---|---|---|---|---|---|
| c119_strcpy | CWE-119 | critical | 134 | ✓ | 0 | 通过 |
| c121_stack_frame | CWE-121 | critical | 134 | ✓ | 254 | 通过 |
| c122_heap_copy | CWE-122 | critical | 134 | ✓ | 0 | 通过 |
| c124_underwrite | CWE-124 | critical | 134 | ✓ | 0 | 通过 |
| c125_oob_read | CWE-125 | medium | 134 | ✓ | 0 | 通过 |
| c131_size_calc | CWE-131 | critical | 134 | ✓ | 0 | 通过 |
| c190_int_overflow | CWE-190 | critical | 134 | ✓ | 0 | 通过 |
| c369_div_zero | CWE-369 | medium | 134 | ✓ | 0 | 通过 |
| c404_leak | CWE-404 | low | 134 | ✓ | 0 | 通过 |
| c415_double_free | CWE-415 | critical | 134 | ✓ | 0 | 通过 |
| c416_uaf_write | CWE-416 | critical | 134 | ✓ | 0 | 通过 |
| c476_null_deref | CWE-476 | medium | 134 | ✓ | 0 | 通过 |
| c617_assert | CWE-617 | low | 134 | ✓ | 255 | 通过 |
| c762_mismatch | CWE-762 | high | 134 | ✓ | 0 | 通过 |
| c787_oob_write | CWE-787 | critical | 134 | ✓ | 0 | 通过 |
| c805_memcpy_len | CWE-805 | critical | 134 | ✓ | 0 | 通过 |

**验证通过 16/16；其中内存破坏类（high/critical）11 个。**

诚实边界：复现自植缺陷 ≠ 0day；low/medium（泄漏/断言/空指针/越界读）为 DoS 类，不计入高危内存破坏。每个案例目录含 vuln.log、fix.log、case_report.json、trigger.bin。
