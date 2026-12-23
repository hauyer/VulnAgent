"""Fast unit tests for Stage-2 multi-frame extraction, freed-by/harness inclusion, and context window."""

from __future__ import annotations

from experiments.run_patch_loop import extract_project_frames


def test_extract_project_frames_includes_use_freed_by_and_harness() -> None:
    asan_uaf = """
==123==ERROR: AddressSanitizer: heap-use-after-free on address 0x6020000000b0
    #0 0x4bdbe5 in __interceptor_memcpy /src/llvm-project/compiler-rt/lib/asan/asan_interceptors.cpp:10
    #1 0x561001 in unpack_samples_worker_thread /src/wavpack/src/unpack_utils.c:513:9
    #2 0x561020 in get_words_lossless /src/wavpack/src/unpack_utils.c:420:5
    #3 0x55e2ba in LLVMFuzzerTestOneInput /src/wavpack/fuzzing/fuzzer.cc:44:16
freed by thread T1 here:
    #0 0x524ead in free /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:129:3
    #1 0x562001 in free_single_stream /src/wavpack/src/unpack_utils.c:801:3
    #2 0x562050 in cleanup_worker /src/wavpack/src/unpack_utils.c:830:5
previously allocated by thread T0 here:
    #0 0x524ead in malloc /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:129:3
"""
    frames = extract_project_frames(asan_uaf, max_frames=5, include_secondary_stacks=True)
    assert "/src/wavpack/src/unpack_utils.c:513" in frames
    assert "/src/wavpack/src/unpack_utils.c:420" in frames
    assert "/src/wavpack/src/unpack_utils.c:801" in frames
    assert "/src/wavpack/fuzzing/fuzzer.cc:44" in frames


def test_extract_project_frames_includes_deep_harness_frame_past_depth_5() -> None:
    asan_jsoncpp = """
==366==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020000000b4
    #0 0x573495 in skipSpaces /src/jsoncpp/src/lib_json/json_reader.cpp:1282:14
    #1 0x573495 in readToken /src/jsoncpp/src/lib_json/json_reader.cpp:1173:3
    #2 0x56c81a in skipCommentTokens /src/jsoncpp/src/lib_json/json_reader.cpp:1165:7
    #3 0x56c81a in readValue /src/jsoncpp/src/lib_json/json_reader.cpp:1076:3
    #4 0x56baae in parse /src/jsoncpp/src/lib_json/json_reader.cpp:1045:21
    #5 0x588571 in OurCharReader::parse /src/jsoncpp/src/lib_json/json_reader.cpp:1898:23
    #6 0x554e20 in LLVMFuzzerTestOneInput /src/jsoncpp/build/../src/test_lib_json/fuzz.cpp:44:13
"""
    frames = extract_project_frames(asan_jsoncpp, max_frames=5, include_secondary_stacks=True)
    assert "/src/jsoncpp/src/lib_json/json_reader.cpp:1282" in frames
    assert "/src/jsoncpp/src/test_lib_json/fuzz.cpp:44" in frames
