set -u
export ASAN_OPTIONS='detect_leaks=1:abort_on_error=1:symbolize=1:halt_on_error=1'
export UBSAN_OPTIONS='halt_on_error=0:print_stacktrace=1'
CID=c119_strcpy
SRC=/repo/benchmarks/course_cases/$CID
OUT=/repo/artifacts/course_cases/$CID
mkdir -p $OUT
if [ -f $SRC/vuln.cpp ]; then CC=clang++-18; STD=-std=c++17; V=vuln.cpp; F=fix.cpp; DRV=/repo/benchmarks/course_cases/driver.cpp; else CC=clang-18; STD=-std=c11; V=vuln.c; F=fix.c; DRV=/repo/benchmarks/course_cases/driver.c; fi
echo "=== $CID compile ==="
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$V $DRV -o /tmp/$CID-vuln 2> $OUT/vuln.build.log
echo vuln_build_rc=$? > $OUT/vuln.build.rc
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$F $DRV -o /tmp/$CID-fix 2> $OUT/fix.build.log
echo fix_build_rc=$? > $OUT/fix.build.rc
/tmp/$CID-vuln $SRC/trigger.bin > $OUT/vuln.log 2>&1; echo $? > $OUT/vuln.rc
/tmp/$CID-fix $SRC/trigger.bin > $OUT/fix.log 2>&1; echo $? > $OUT/fix.rc
CID=c121_stack_frame
SRC=/repo/benchmarks/course_cases/$CID
OUT=/repo/artifacts/course_cases/$CID
mkdir -p $OUT
if [ -f $SRC/vuln.cpp ]; then CC=clang++-18; STD=-std=c++17; V=vuln.cpp; F=fix.cpp; DRV=/repo/benchmarks/course_cases/driver.cpp; else CC=clang-18; STD=-std=c11; V=vuln.c; F=fix.c; DRV=/repo/benchmarks/course_cases/driver.c; fi
echo "=== $CID compile ==="
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$V $DRV -o /tmp/$CID-vuln 2> $OUT/vuln.build.log
echo vuln_build_rc=$? > $OUT/vuln.build.rc
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$F $DRV -o /tmp/$CID-fix 2> $OUT/fix.build.log
echo fix_build_rc=$? > $OUT/fix.build.rc
/tmp/$CID-vuln $SRC/trigger.bin > $OUT/vuln.log 2>&1; echo $? > $OUT/vuln.rc
/tmp/$CID-fix $SRC/trigger.bin > $OUT/fix.log 2>&1; echo $? > $OUT/fix.rc
CID=c122_heap_copy
SRC=/repo/benchmarks/course_cases/$CID
OUT=/repo/artifacts/course_cases/$CID
mkdir -p $OUT
if [ -f $SRC/vuln.cpp ]; then CC=clang++-18; STD=-std=c++17; V=vuln.cpp; F=fix.cpp; DRV=/repo/benchmarks/course_cases/driver.cpp; else CC=clang-18; STD=-std=c11; V=vuln.c; F=fix.c; DRV=/repo/benchmarks/course_cases/driver.c; fi
echo "=== $CID compile ==="
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$V $DRV -o /tmp/$CID-vuln 2> $OUT/vuln.build.log
echo vuln_build_rc=$? > $OUT/vuln.build.rc
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$F $DRV -o /tmp/$CID-fix 2> $OUT/fix.build.log
echo fix_build_rc=$? > $OUT/fix.build.rc
/tmp/$CID-vuln $SRC/trigger.bin > $OUT/vuln.log 2>&1; echo $? > $OUT/vuln.rc
/tmp/$CID-fix $SRC/trigger.bin > $OUT/fix.log 2>&1; echo $? > $OUT/fix.rc
CID=c124_underwrite
SRC=/repo/benchmarks/course_cases/$CID
OUT=/repo/artifacts/course_cases/$CID
mkdir -p $OUT
if [ -f $SRC/vuln.cpp ]; then CC=clang++-18; STD=-std=c++17; V=vuln.cpp; F=fix.cpp; DRV=/repo/benchmarks/course_cases/driver.cpp; else CC=clang-18; STD=-std=c11; V=vuln.c; F=fix.c; DRV=/repo/benchmarks/course_cases/driver.c; fi
echo "=== $CID compile ==="
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$V $DRV -o /tmp/$CID-vuln 2> $OUT/vuln.build.log
echo vuln_build_rc=$? > $OUT/vuln.build.rc
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$F $DRV -o /tmp/$CID-fix 2> $OUT/fix.build.log
echo fix_build_rc=$? > $OUT/fix.build.rc
/tmp/$CID-vuln $SRC/trigger.bin > $OUT/vuln.log 2>&1; echo $? > $OUT/vuln.rc
/tmp/$CID-fix $SRC/trigger.bin > $OUT/fix.log 2>&1; echo $? > $OUT/fix.rc
CID=c125_oob_read
SRC=/repo/benchmarks/course_cases/$CID
OUT=/repo/artifacts/course_cases/$CID
mkdir -p $OUT
if [ -f $SRC/vuln.cpp ]; then CC=clang++-18; STD=-std=c++17; V=vuln.cpp; F=fix.cpp; DRV=/repo/benchmarks/course_cases/driver.cpp; else CC=clang-18; STD=-std=c11; V=vuln.c; F=fix.c; DRV=/repo/benchmarks/course_cases/driver.c; fi
echo "=== $CID compile ==="
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$V $DRV -o /tmp/$CID-vuln 2> $OUT/vuln.build.log
echo vuln_build_rc=$? > $OUT/vuln.build.rc
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$F $DRV -o /tmp/$CID-fix 2> $OUT/fix.build.log
echo fix_build_rc=$? > $OUT/fix.build.rc
/tmp/$CID-vuln $SRC/trigger.bin > $OUT/vuln.log 2>&1; echo $? > $OUT/vuln.rc
/tmp/$CID-fix $SRC/trigger.bin > $OUT/fix.log 2>&1; echo $? > $OUT/fix.rc
CID=c131_size_calc
SRC=/repo/benchmarks/course_cases/$CID
OUT=/repo/artifacts/course_cases/$CID
mkdir -p $OUT
if [ -f $SRC/vuln.cpp ]; then CC=clang++-18; STD=-std=c++17; V=vuln.cpp; F=fix.cpp; DRV=/repo/benchmarks/course_cases/driver.cpp; else CC=clang-18; STD=-std=c11; V=vuln.c; F=fix.c; DRV=/repo/benchmarks/course_cases/driver.c; fi
echo "=== $CID compile ==="
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$V $DRV -o /tmp/$CID-vuln 2> $OUT/vuln.build.log
echo vuln_build_rc=$? > $OUT/vuln.build.rc
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$F $DRV -o /tmp/$CID-fix 2> $OUT/fix.build.log
echo fix_build_rc=$? > $OUT/fix.build.rc
/tmp/$CID-vuln $SRC/trigger.bin > $OUT/vuln.log 2>&1; echo $? > $OUT/vuln.rc
/tmp/$CID-fix $SRC/trigger.bin > $OUT/fix.log 2>&1; echo $? > $OUT/fix.rc
CID=c190_int_overflow
SRC=/repo/benchmarks/course_cases/$CID
OUT=/repo/artifacts/course_cases/$CID
mkdir -p $OUT
if [ -f $SRC/vuln.cpp ]; then CC=clang++-18; STD=-std=c++17; V=vuln.cpp; F=fix.cpp; DRV=/repo/benchmarks/course_cases/driver.cpp; else CC=clang-18; STD=-std=c11; V=vuln.c; F=fix.c; DRV=/repo/benchmarks/course_cases/driver.c; fi
echo "=== $CID compile ==="
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$V $DRV -o /tmp/$CID-vuln 2> $OUT/vuln.build.log
echo vuln_build_rc=$? > $OUT/vuln.build.rc
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$F $DRV -o /tmp/$CID-fix 2> $OUT/fix.build.log
echo fix_build_rc=$? > $OUT/fix.build.rc
/tmp/$CID-vuln $SRC/trigger.bin > $OUT/vuln.log 2>&1; echo $? > $OUT/vuln.rc
/tmp/$CID-fix $SRC/trigger.bin > $OUT/fix.log 2>&1; echo $? > $OUT/fix.rc
CID=c369_div_zero
SRC=/repo/benchmarks/course_cases/$CID
OUT=/repo/artifacts/course_cases/$CID
mkdir -p $OUT
if [ -f $SRC/vuln.cpp ]; then CC=clang++-18; STD=-std=c++17; V=vuln.cpp; F=fix.cpp; DRV=/repo/benchmarks/course_cases/driver.cpp; else CC=clang-18; STD=-std=c11; V=vuln.c; F=fix.c; DRV=/repo/benchmarks/course_cases/driver.c; fi
echo "=== $CID compile ==="
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$V $DRV -o /tmp/$CID-vuln 2> $OUT/vuln.build.log
echo vuln_build_rc=$? > $OUT/vuln.build.rc
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$F $DRV -o /tmp/$CID-fix 2> $OUT/fix.build.log
echo fix_build_rc=$? > $OUT/fix.build.rc
/tmp/$CID-vuln $SRC/trigger.bin > $OUT/vuln.log 2>&1; echo $? > $OUT/vuln.rc
/tmp/$CID-fix $SRC/trigger.bin > $OUT/fix.log 2>&1; echo $? > $OUT/fix.rc
CID=c404_leak
SRC=/repo/benchmarks/course_cases/$CID
OUT=/repo/artifacts/course_cases/$CID
mkdir -p $OUT
if [ -f $SRC/vuln.cpp ]; then CC=clang++-18; STD=-std=c++17; V=vuln.cpp; F=fix.cpp; DRV=/repo/benchmarks/course_cases/driver.cpp; else CC=clang-18; STD=-std=c11; V=vuln.c; F=fix.c; DRV=/repo/benchmarks/course_cases/driver.c; fi
echo "=== $CID compile ==="
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$V $DRV -o /tmp/$CID-vuln 2> $OUT/vuln.build.log
echo vuln_build_rc=$? > $OUT/vuln.build.rc
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$F $DRV -o /tmp/$CID-fix 2> $OUT/fix.build.log
echo fix_build_rc=$? > $OUT/fix.build.rc
/tmp/$CID-vuln $SRC/trigger.bin > $OUT/vuln.log 2>&1; echo $? > $OUT/vuln.rc
/tmp/$CID-fix $SRC/trigger.bin > $OUT/fix.log 2>&1; echo $? > $OUT/fix.rc
CID=c415_double_free
SRC=/repo/benchmarks/course_cases/$CID
OUT=/repo/artifacts/course_cases/$CID
mkdir -p $OUT
if [ -f $SRC/vuln.cpp ]; then CC=clang++-18; STD=-std=c++17; V=vuln.cpp; F=fix.cpp; DRV=/repo/benchmarks/course_cases/driver.cpp; else CC=clang-18; STD=-std=c11; V=vuln.c; F=fix.c; DRV=/repo/benchmarks/course_cases/driver.c; fi
echo "=== $CID compile ==="
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$V $DRV -o /tmp/$CID-vuln 2> $OUT/vuln.build.log
echo vuln_build_rc=$? > $OUT/vuln.build.rc
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$F $DRV -o /tmp/$CID-fix 2> $OUT/fix.build.log
echo fix_build_rc=$? > $OUT/fix.build.rc
/tmp/$CID-vuln $SRC/trigger.bin > $OUT/vuln.log 2>&1; echo $? > $OUT/vuln.rc
/tmp/$CID-fix $SRC/trigger.bin > $OUT/fix.log 2>&1; echo $? > $OUT/fix.rc
CID=c416_uaf_write
SRC=/repo/benchmarks/course_cases/$CID
OUT=/repo/artifacts/course_cases/$CID
mkdir -p $OUT
if [ -f $SRC/vuln.cpp ]; then CC=clang++-18; STD=-std=c++17; V=vuln.cpp; F=fix.cpp; DRV=/repo/benchmarks/course_cases/driver.cpp; else CC=clang-18; STD=-std=c11; V=vuln.c; F=fix.c; DRV=/repo/benchmarks/course_cases/driver.c; fi
echo "=== $CID compile ==="
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$V $DRV -o /tmp/$CID-vuln 2> $OUT/vuln.build.log
echo vuln_build_rc=$? > $OUT/vuln.build.rc
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$F $DRV -o /tmp/$CID-fix 2> $OUT/fix.build.log
echo fix_build_rc=$? > $OUT/fix.build.rc
/tmp/$CID-vuln $SRC/trigger.bin > $OUT/vuln.log 2>&1; echo $? > $OUT/vuln.rc
/tmp/$CID-fix $SRC/trigger.bin > $OUT/fix.log 2>&1; echo $? > $OUT/fix.rc
CID=c476_null_deref
SRC=/repo/benchmarks/course_cases/$CID
OUT=/repo/artifacts/course_cases/$CID
mkdir -p $OUT
if [ -f $SRC/vuln.cpp ]; then CC=clang++-18; STD=-std=c++17; V=vuln.cpp; F=fix.cpp; DRV=/repo/benchmarks/course_cases/driver.cpp; else CC=clang-18; STD=-std=c11; V=vuln.c; F=fix.c; DRV=/repo/benchmarks/course_cases/driver.c; fi
echo "=== $CID compile ==="
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$V $DRV -o /tmp/$CID-vuln 2> $OUT/vuln.build.log
echo vuln_build_rc=$? > $OUT/vuln.build.rc
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$F $DRV -o /tmp/$CID-fix 2> $OUT/fix.build.log
echo fix_build_rc=$? > $OUT/fix.build.rc
/tmp/$CID-vuln $SRC/trigger.bin > $OUT/vuln.log 2>&1; echo $? > $OUT/vuln.rc
/tmp/$CID-fix $SRC/trigger.bin > $OUT/fix.log 2>&1; echo $? > $OUT/fix.rc
CID=c617_assert
SRC=/repo/benchmarks/course_cases/$CID
OUT=/repo/artifacts/course_cases/$CID
mkdir -p $OUT
if [ -f $SRC/vuln.cpp ]; then CC=clang++-18; STD=-std=c++17; V=vuln.cpp; F=fix.cpp; DRV=/repo/benchmarks/course_cases/driver.cpp; else CC=clang-18; STD=-std=c11; V=vuln.c; F=fix.c; DRV=/repo/benchmarks/course_cases/driver.c; fi
echo "=== $CID compile ==="
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$V $DRV -o /tmp/$CID-vuln 2> $OUT/vuln.build.log
echo vuln_build_rc=$? > $OUT/vuln.build.rc
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$F $DRV -o /tmp/$CID-fix 2> $OUT/fix.build.log
echo fix_build_rc=$? > $OUT/fix.build.rc
/tmp/$CID-vuln $SRC/trigger.bin > $OUT/vuln.log 2>&1; echo $? > $OUT/vuln.rc
/tmp/$CID-fix $SRC/trigger.bin > $OUT/fix.log 2>&1; echo $? > $OUT/fix.rc
CID=c762_mismatch
SRC=/repo/benchmarks/course_cases/$CID
OUT=/repo/artifacts/course_cases/$CID
mkdir -p $OUT
if [ -f $SRC/vuln.cpp ]; then CC=clang++-18; STD=-std=c++17; V=vuln.cpp; F=fix.cpp; DRV=/repo/benchmarks/course_cases/driver.cpp; else CC=clang-18; STD=-std=c11; V=vuln.c; F=fix.c; DRV=/repo/benchmarks/course_cases/driver.c; fi
echo "=== $CID compile ==="
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$V $DRV -o /tmp/$CID-vuln 2> $OUT/vuln.build.log
echo vuln_build_rc=$? > $OUT/vuln.build.rc
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$F $DRV -o /tmp/$CID-fix 2> $OUT/fix.build.log
echo fix_build_rc=$? > $OUT/fix.build.rc
/tmp/$CID-vuln $SRC/trigger.bin > $OUT/vuln.log 2>&1; echo $? > $OUT/vuln.rc
/tmp/$CID-fix $SRC/trigger.bin > $OUT/fix.log 2>&1; echo $? > $OUT/fix.rc
CID=c787_oob_write
SRC=/repo/benchmarks/course_cases/$CID
OUT=/repo/artifacts/course_cases/$CID
mkdir -p $OUT
if [ -f $SRC/vuln.cpp ]; then CC=clang++-18; STD=-std=c++17; V=vuln.cpp; F=fix.cpp; DRV=/repo/benchmarks/course_cases/driver.cpp; else CC=clang-18; STD=-std=c11; V=vuln.c; F=fix.c; DRV=/repo/benchmarks/course_cases/driver.c; fi
echo "=== $CID compile ==="
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$V $DRV -o /tmp/$CID-vuln 2> $OUT/vuln.build.log
echo vuln_build_rc=$? > $OUT/vuln.build.rc
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$F $DRV -o /tmp/$CID-fix 2> $OUT/fix.build.log
echo fix_build_rc=$? > $OUT/fix.build.rc
/tmp/$CID-vuln $SRC/trigger.bin > $OUT/vuln.log 2>&1; echo $? > $OUT/vuln.rc
/tmp/$CID-fix $SRC/trigger.bin > $OUT/fix.log 2>&1; echo $? > $OUT/fix.rc
CID=c805_memcpy_len
SRC=/repo/benchmarks/course_cases/$CID
OUT=/repo/artifacts/course_cases/$CID
mkdir -p $OUT
if [ -f $SRC/vuln.cpp ]; then CC=clang++-18; STD=-std=c++17; V=vuln.cpp; F=fix.cpp; DRV=/repo/benchmarks/course_cases/driver.cpp; else CC=clang-18; STD=-std=c11; V=vuln.c; F=fix.c; DRV=/repo/benchmarks/course_cases/driver.c; fi
echo "=== $CID compile ==="
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$V $DRV -o /tmp/$CID-vuln 2> $OUT/vuln.build.log
echo vuln_build_rc=$? > $OUT/vuln.build.rc
$CC -O0 -g $STD -fsanitize=address,undefined $SRC/$F $DRV -o /tmp/$CID-fix 2> $OUT/fix.build.log
echo fix_build_rc=$? > $OUT/fix.build.rc
/tmp/$CID-vuln $SRC/trigger.bin > $OUT/vuln.log 2>&1; echo $? > $OUT/vuln.rc
/tmp/$CID-fix $SRC/trigger.bin > $OUT/fix.log 2>&1; echo $? > $OUT/fix.rc
