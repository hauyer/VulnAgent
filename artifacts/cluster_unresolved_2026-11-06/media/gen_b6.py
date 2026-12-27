"""Generate b6 gdb probe for G2 filter lines + G1 folder-shape lines."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
lines = [
    4351, 4363, 4373, 4379, 4380, 4381, 4382,          # x86
    4802, 4811, 4833,                                  # ia64
    4422, 4465, 4466, 4467, 4468, 4469, 4470, 4474, 4475, 4476, 4477,  # arm/thumb
    4870, 4872,                                        # delta
    4626, 4627, 4630, 4631, 4632, 4633, 4637, 4638, 4639, 4641,  # ppc
    4672, 4676, 4681, 4682, 4688, 4690, 4693, 4702, 4703, 4704,  # riscv
    4981, 5002, 5003, 5018,                            # bcj2
    4108, 4109, 4111, 4112, 4107, 4110, 4113,          # 4-coder
    4032, 4033, 4038, 4039,                            # 2-coder
    1406, 1495, 1668, 1669, 2767,                       # properties / folder digest
]
out = [
    "set pagination off",
    "set confirm off",
    "set breakpoint pending on",
    "set environment ASAN_OPTIONS=detect_leaks=0",
    "set environment LSAN_OPTIONS=detect_leaks=0",
]
for line in lines:
    out += [
        f"tbreak /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:{line}",
        "commands",
        "  silent",
        f'  printf "HIT 7z:{line}\\n"',
        "  bt 2",
        "  continue",
        "end",
    ]
out += ["run", 'printf "DONE\\n"', ""]
(root / "media" / "round2_b6.gdb").write_text("\n".join(out), encoding="utf-8")
print(len(lines))
