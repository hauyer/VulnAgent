from __future__ import annotations

from vulnagent.benchmark.course_arvo_reference import _fault


def test_target_frame_skips_asan_interceptor() -> None:
    log = (
        "==7==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x1\n"
        "#0 0x48ac56 in strcat "
        "/src/llvm-project/compiler-rt/lib/asan/asan_interceptors.cpp:378:7\n"
        "#1 0x64b872 in xmlSnprintfElementContent "
        "/src/libxml2/valid.c:1279:3\n"
    )
    fault, frame = _fault(log, "libxml2")
    assert fault == "stack-buffer-overflow"
    assert frame == "xmlSnprintfElementContent /src/libxml2/valid.c:1279"


def test_target_frame_falls_back_to_project_name() -> None:
    log = (
        "==7==ERROR: AddressSanitizer: heap-use-after-free on address 0x2\n"
        "#0 0x5591 in unpack_dsd_samples /src/wavpack/src/unpack_dsd.c:88:58\n"
    )
    fault, frame = _fault(log, "wavpack")
    assert fault == "heap-use-after-free"
    assert frame == "unpack_dsd_samples /src/wavpack/src/unpack_dsd.c:88"
