"""Tests for the generic arvo campaign runner hard-acceptance gates."""
from __future__ import annotations

import pytest

from vulnagent.benchmark.course_arvo_campaign import (
    build_extract_seeds_cmd,
    build_fuzz_cmd,
    build_inspect_cmd,
    build_minimize_cmd,
    build_reproduce_cmd,
    build_runs0_cmd,
    crash_location_is_target,
    parse_crash_signature,
)


def test_framework_noise_rejected():
    log = (
        "/src/libfuzzer/FuzzerLoop.cpp:471:13: runtime error: call to function "
        "LLVMFuzzerTestOneInput through pointer to incorrect function type\n"
        "/src/yara/tests/oss-fuzz/rules_fuzzer.c:45: note: LLVMFuzzerTestOneInput defined here\n"
        "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior "
        "/src/libfuzzer/FuzzerLoop.cpp:471:13 in\n"
    )
    legit, reason = crash_location_is_target(log, "yara")
    assert legit is False
    assert "harness_noise" in reason


def test_target_pcre2_accepted():
    log = (
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow\n"
        "#0 0x56d59f in LLVMFuzzerTestOneInput /src/pcre2/src/pcre2_fuzzsupport.c:302:7\n"
        "#1 0x43ddf3 in fuzzer::Fuzzer::ExecuteCallback /src/llvm-project/compiler-rt/lib/fuzzer/FuzzerLoop.cpp:611\n"
        "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/pcre2/src/pcre2_fuzzsupport.c:302:7\n"
    )
    legit, reason = crash_location_is_target(log, "pcre2")
    assert legit is True
    assert "pcre2_fuzzsupport.c" in reason


def test_target_libtpms_summary_accepted():
    log = (
        "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior "
        "/src/libtpms/src/tpm2/crypto/openssl/CryptPrime.c:377:20 in\n"
    )
    legit, reason = crash_location_is_target(log, "libtpms")
    assert legit is True
    assert "CryptPrime.c" in reason


def test_target_bare_ubsan_summary():
    log = (
        "parser.c:1282:5: runtime error: index 5 out of bounds for type "
        "'const xmlChar *[5]'\n"
        "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior parser.c:1282:5\n"
    )
    legit, reason = crash_location_is_target(log, "libxml2")
    assert legit is True


def test_crash_signature_clusters():
    log = (
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602\n"
        "#0 0x56d59f in LLVMFuzzerTestOneInput /src/pcre2/src/pcre2_fuzzsupport.c:302\n"
    )
    sig = parse_crash_signature(log)
    assert "heap-buffer-overflow" in sig["fault"]
    assert "LLVMFuzzerTestOneInput" in sig["top_frame"]


def test_every_arvo_docker_command_is_offline_and_no_pull():
    commands = [
        build_inspect_cmd("img"),
        build_extract_seeds_cmd(
            "img", "/host/ws", "/out/fuzzer", "/out/seeds.zip",
            "/out/fuzzer.dict", "/src/tests",
        ),
        build_runs0_cmd("img", "/out/fuzzer", "/host/ws", "/ws/fuzzer.dict"),
        build_fuzz_cmd(
            "img", "/out/fuzzer", "/host/ws", "/ws/fuzzer.dict",
            artifact_dir="/ws/crashes/", max_len=4096, total_time=5,
        ),
        build_minimize_cmd(
            "img", "/out/fuzzer", "/host/ws", "/ws/crashes/crash-1",
            "/ws/fuzzer.dict",
        ),
        build_reproduce_cmd("img", "/host/poc"),
    ]
    assert all("--pull=never" in command for command in commands)
    assert all(
        command[command.index("--network") + 1] == "none"
        for command in commands
    )
