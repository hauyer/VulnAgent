# VulnAgent Phase 3 — 自动 Fuzz 0day 真实开源 C/C++ 目标短名单

- 调研日期：2026-10-16
- 调研人：联网调研（纯资料核对，未 clone、未构建、未跑 docker）
- 适用消费方式：`python -m vulnagent.automation --target <git_url> --out <dir> --generate-harness --execute --rounds N`，在 `research-base:m1`（Ubuntu 24.04、clang 18、无外网）内 clone/下载 → 构建静态库 → 自动生成 `LLVMFuzzerTestOneInput` → libFuzzer + ASan/UBSan。
- 选目标画像：与已跑通的 mujs（JS 解释器，make）/ oniguruma（正则库，cmake）同形态——**解析不可信字节的 C/C++ 库**，有清晰 `init → parse/decode(buf,len) → free` 生命周期，能产出可链接静态库，**不是** daemon/服务/网络对端。

> 重要：本清单只负责"选目标"。每个目标"是否真能由自动 harness 在无外网容器里一次构建跑通"需要后续真实 docker 验证；下文"构建命令"为基于仓库公开文件的**建议**，未在容器内实跑。授权边界：仅用于本地/已授权的安全研究，不对公网或第三方目标运行。

---

## 1. 主表（候选总览）

OSS-Fuzz 权威名单核对入口：
- 项目总表：<https://introspector.oss-fuzz.com/projects-overview>（共 1270 个项目，2026-10 快照）
- 源码目录：<https://github.com/google/oss-fuzz/tree/master/projects>

| 名称 | 仓库 URL | 最新 commit | 首次发布/年龄 | License | 语言/构建 | 格式类别 | 是否在 OSS-Fuzz（查证） | 活跃度 | 预计可 harness 公开入口（头文件:函数） | 攻击面/复杂度 | 被 fuzz 现状 | 优先级 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **miniaudio** | <https://github.com/mackron/miniaudio> | hash 未核实；仓库活动到 2026（含 2026 年 CVE 修复） | 单文件库，约 2017–2018 起源，持续演进至今 | 公有领域 / 0BSD（LICENSE 双许可，等同 MIT-0） | C（单文件 `miniaudio.c/.h`），自带 CMakeLists，零三方依赖 | 音频解码（WAV/FLAC/MP3 内置解码器） | **否**。projects-overview A–R 全表无 `miniaudio`；注意其前身 dr_libs 已被 OSS-Fuzz 覆盖，但 miniaudio 未被收编 | 极高：3967 commits，2026 年仍有安全修复 | `miniaudio.h`: `ma_decoder_init_memory(pData,dataSize,&config,&dec)` → `ma_decoder_read_pcm_frames(...)` → `ma_decoder_uninit(&dec)` | 三路内置解码器（RIFF/WAV 元数据、FLAC 块、MP3 帧同步状态机），状态多、长度/偏移算术密集 | 自带极少量测试，无 OSS-Fuzz；2026 年仍被外部研究者挖出堆越界 | **高** |
| **cgltf** | <https://github.com/jkuhlmann/cgltf> | hash 未核实；仓库持续提交（近年新增多个 KHR 扩展） | 约 2018 起源 | MIT | C99（单头文件），header-only（`#define CGLTF_IMPLEMENTATION`），零依赖 | 3D 模型交换格式（glTF 2.0 JSON + GLB 二进制 + base64 内嵌） | **否**。projects-overview C 段无 `cgltf`（相近项为 cgif/cjson） | 高：516 commits，被 bgfx/Filament/raylib 采用，扩展持续追加 | `cgltf.h`: `cgltf_parse(&opts,data,size,&gltf)` → 遍历 → `cgltf_free(&gltf)` | 内嵌 jsmn JSON 解析器 + GLB chunk 长度/偏移算术 + base64 data URI + 大量 KHR 扩展分支 | **自带 `fuzz/`（llvm-fuzz）但极弱、未接入 OSS-Fuzz** | **高** |
| **LIEF** | <https://github.com/lief-project/LIEF> | pushed_at 2026-10-10（created 2017-03-16），精确 hash 未核实 | 2017-03 创建 | Apache-2.0 | C++（cmake，vendored third-party），可关 Python/Rust 产出静态库 | 可执行/容器格式解析（ELF/PE/Mach-O/COFF/OAT/DEX/VDEX/ART） | **否**。projects-overview L 段全表无 `LIEF` | 极高：3156 commits，pushed 2026-10-10，更新 2026-10-14 | `LIEF/Parser.hpp` / 各格式 `Parser::parse(...)`（内存 buffer 入口需在头文件确认；备用方案写临时文件后 `parse(path)`） | DWARF/PDB、dyld chained fixups、PE RichHeader、Android DEX/OAT/ART——近三年大量新增格式分支 | 自带 `fuzzing/` 目录，未接入 OSS-Fuzz | **中高**（构建稍重） |
| **basis_universal** | <https://github.com/BinomialLLC/basis_universal> | v2.5（2026），1423 commits，精确 hash 未核实 | 约 2019 起源；2026 发布 v2.5 全新编解码 | Apache-2.0（transcoder 仅依赖 vendored Zstd，可选） | C/C++（cmake），transcoder 模块零硬依赖 | GPU 超压缩纹理转码（.basis / KTX2 / DDS；ETC1S/UASTC/ASTC/XUASTC/XUBC7） | **否**。projects-overview B 段无 `basis_universal` | 极高：v2.5（2026）新写 XUASTC/XUBC7 算术解码 + Weight-Grid DCT + Zstd | `transcoder/basisu_c_binding.h` 或 `transcoder/basisu_transcoder.h`: `basisu_transcoder_init()` → `start_transcoding(data,size)` → `get_image_info/transcode_image(...)` | 全新熵编码（算术/Zstd/混合 profile）、ASTC 全 14 块尺寸解码、权重网格 DCT、mipmap/数组切片 | 仅 `test_files/` 样例，无 OSS-Fuzz；v2.5 编解码是 2026 新代码，几乎未被安全社区审过 | **中高** |
| tomlc99（备选） | <https://github.com/cktan/tomlc99> | 未核实 | 约 2019–2020 | MIT | C（`toml.c/toml.h`，make），零依赖 | 文本配置（TOML） | 未在 A–R 表中出现，判断**否**（T 段未逐字核，标"未逐字核实"） | 中：仅随发行更新 | `toml.h`: `toml_parse(...)` / `toml_load_file` → `toml_free` | 文本解析，内存 bug 面小于二进制解码器 | 无 OSS-Fuzz | 低（文本解析，回报低） |

> 说明：真正"2020 年后爆红"的解析库（yyjson、simdutf、ada-url、quickjs、libspng、libultrahdr 等）**几乎都已被 OSS-Fuzz 收编**（见第 3 节排除清单）。本清单选的是"起源 2017–2019 但至今未进 OSS-Fuzz、且 2025–2026 仍在密集加新代码/新格式分支"的库——这正是"尚未被安全社区充分审查"的空档。

---

## 2. 高优先级目标 — 自动 harness 方案

### 2.1 miniaudio（音频解码，优先级：高）

- 仓库：<https://github.com/mackron/miniaudio>
- 为什么是它：单文件、零三方依赖、自带 WAV/FLAC/MP3 三条解码器；**2026 年刚有外部研究者报出堆越界读（CVE-2026-32837，WAV BEXT 元数据长度处理）**，证明攻击面真实且尚未被系统化 fuzz。它的前身 `dr_libs` 已进 OSS-Fuzz，但 miniaudio 这条主分支没有。
- 构建（建议，未实跑）：
  - 单头/单文件：建一个 `#define MINIAUDIO_IMPLEMENTATION` 的 TU 编译成目标文件再归档：
    - `cc -O1 -g -c miniaudio.c -o miniaudio.o -lpthread -lm`，`ar rcs libminiaudio.a miniaudio.o`
    - 或用仓库自带 `CMakeLists.txt`（在容器内离线 `cmake -B build && cmake --build build`）。
- 公开生命周期（已核对 <https://miniaud.io/docs/api/>）：
  - `ma_decoder_config cfg = ma_decoder_config_init(ma_format_f32, 2, 48000);`
  - `ma_decoder dec; ma_decoder_init_memory(pData, dataSize, &cfg, &dec);`
  - `ma_decoder_read_pcm_frames(&dec, buf, frames, &framesRead);`（循环到 EOF）
  - `ma_decoder_uninit(&dec);`
- fuzz 数据如何进入：fuzz 字节即 `pData`；`ma_decoder_init_memory` 自动嗅探 RIFF/WAVE、FLAC、MP3、Vorbis 等格式并派发对应解码器。
- 建议字典/种子：
  - magic：`RIFF` `WAVE` `fLaC` `OggS` `ID3` / MP3 同步字 `0xFF 0xFB` / `0xFF 0xF3`
  - 种子：仓库 `tests/` 与 `extras/` 里的小型 wav/flac/mp3；<https://www.gyan.dev/ffmpeg/builds/> 类公开样例需自行下载后放入语料（容器无外网，需预置）。
- 预期风险点：WAV BEXT/INFO chunk 的长度与偏移（CVE-2026-32837 所在）、MP3 frame-sync 状态机跨帧索引、FLAC SUBFRAME/RICE 编码分支、整数溢出导致的缓冲区大小计算。
- 构建坑：Linux 必须链接 `-lpthread -lm`；单头实现宏 `MINIAUDIO_IMPLEMENTATION` 只能在一个 TU 定义；不要在容器里拉取 SDL/ALSA（用 `ma_device` 才需要，纯解码 `ma_decoder` 不需要）。

### 2.2 cgltf（glTF/GLB 3D 模型，优先级：高）

- 仓库：<https://github.com/jkuhlmann/cgltf>
- 为什么是它：C99 单头文件、零依赖，被 raylib/Filament/bgfx 等大量游戏引擎当解析后端；**自带 `fuzz/` 目录（llvm-fuzz）但 harness 极薄、从未接入 OSS-Fuzz**；近年持续追加 KHR 扩展（如 KHR_materials_dispersion），新分支少人审。
- 构建（建议，未实跑）：header-only，一个 TU：
  - `echo '#define CGLTF_IMPLEMENTATION\n#include "cgltf.h"' > cgltf_imp.c`
  - `cc -O1 -g -c cgltf_imp.c -o cgltf.o && ar rcs libcgltf.a cgltf.o`
- 公开生命周期（已核对仓库 README）：
  - `cgltf_options opts = {0};`
  - `cgltf_data* data; cgltf_result r = cgltf_parse(&opts, bytes, size, &data);`
  - （可选）`cgltf_validate(data);` / 遍历 `data->meshes` 等
  - `cgltf_free(data);`
- fuzz 数据如何进入：fuzz 字节直接作为 `cgltf_parse` 的 `bytes,size`；函数自动识别 GLB 二进制（magic `glTF`）或 glTF JSON。
- 建议字典/种子：
  - magic：GLB `0x46546C67`（"glTF"）、JSON `{"asset":`、`{"meshes":`、data URI `data:application/octet-stream;base64,`
  - 种子：仓库 `fuzz/` 与 `tests/` 里的 `.gltf/.glb`；Khronos glTF-Sample-Models（需预置进容器）。
- 预期风险点：内嵌 jsmn 的 JSON 词法分析、GLB 12 字节头后 chunk length/offset 算术、base64 解码长度、扩展 JSON 对象的递归深度、`cgltf_buffer_view` 的 offset+size 越界。
- 构建坑：零依赖，最易构建；注意 `cgltf_parse` 成功后**必须** `cgltf_free`，否则 harness 内存增长触发假崩溃；默认 `cgltf_options` 不开文件读取，纯内存输入，适合无网容器。

### 2.3 LIEF（ELF/PE/Mach-O/DEX 可执行格式，优先级：中高）

- 仓库：<https://github.com/lief-project/LIEF>
- 为什么是它：可执行格式解析是经典内存 bug 富矿；LIEF 近三年把 Android OAT/DEX/VDEX/ART、dyld chained fixups、DWARF 都做成了分支，pushed 到 2026-10；**自带 `fuzzing/` 目录但未进 OSS-Fuzz**（binutils/elfutils 已在 OSS-Fuzz，LIEF 没有）。
- 构建（建议，未实跑）：
  - `cmake -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DLIEF_PYTHON_API=OFF -DLIEF_BUILD_EXAMPLES=OFF -DLIEF_ENABLE_JSON=OFF`
  - `cmake --build build -j`，产物 `build/libLIEF.a`（vendored `third-party/` 随仓库走，可离线）。
- 公开生命周期（C++，已核对 README 示例）：
  - 路径形式：`std::unique_ptr<LIEF::ELF::Binary> bin = LIEF::ELF::Parser::parse(path);`
  - 内存形式：优先查 `LIEF::Parser::parse(raw_data, raw_size)` 抽象入口（在 `include/LIEF/Parser.hpp` 确认）；若自动 harness 难以确定，兜底把 fuzz 字节写临时文件再 `parse(tmpfile)`。
- fuzz 数据如何进入：fuzz 字节即待识别的二进制；抽象 Parser 会按 magic 识别 ELF/PE/Mach-O 并派发。
- 建议字典/种子：
  - magic：ELF `0x7F 'E' 'L' 'F'`、PE `MZ`、Mach-O `0xFEEDFACE`/`0xFEEDFACF`/`0xCAFEBABE`、DEX `dex\n035`
  - 种子：系统 `/bin/ls`、最小 ELF/PE/Mach-O、仓库 `tests/` 样本。
- 预期风险点：section/segment 偏移与大小、动态符号表、DWARF 调试信息解析、PE 资源/重定位、Android DEX/OAT 新增格式。
- 构建坑：C++17、编译慢；务必关掉 Python/Rust/示例以减小体积；内存 buffer 解析入口需在容器里先 grep 头文件确认，不要假设；临时文件方案更稳。

### 2.4 basis_universal（GPU 超压缩纹理转码，优先级：中高）

- 仓库：<https://github.com/BinomialLLC/basis_universal>
- 为什么是它：v2.5（2026）新写的 XUASTC/XUBC7 熵解码器 + Weight-Grid DCT 是**全新、几乎无人审过**的复杂解码状态机；transcoder 模块无硬依赖（Zstd vendored 且可选），适合做"喂一段字节进解码器"的 harness。
- 构建（建议，未实跑）：
  - 只用 transcoder（不要 encoder，避免拉 QOI/DDS/EXR 第三方）：`cmake -B build -DBUILD_ENCODER=OFF`（具体开关名以仓库 `CMakeLists.txt` 为准，先 grep）。
  - 目标 `transcoder/` + C binding `transcoder/basisu_c_binding.cpp`，产出静态库。
- 公开生命周期（已核对仓库 README 与 `example_capi/`）：
  - `basisu_transcoder_init();`
  - `basisu_transcoder tc; tc.start_transcoding(data, size);`
  - `basist::basisu_image_info info; tc.get_image_info(data, size, &info, 0);`
  - `tc.transcode_image(...)` 选一个目标格式转码出块
  - 无需显式 free（transcoder 无跨调用分配）；结束 `tc.clear_session();`
- fuzz 数据如何进入：fuzz 字节即 .basis / KTX2 / DDS 文件内容，`start_transcoding` 识别容器后解码。
- 建议字典/种子：
  - magic：.basis `"sB"`（0x7362）、KTX2 `0xAB "KTX 20"`、DDS `"DDS "`
  - 种子：仓库 `test_files/` 自带的 .basis/.ktx2（容器内随仓库可得，无需外网）。
- 预期风险点：算术/Zstd/混合熵解码、ASTC 全 14 块尺寸分区模式、Weight-Grid DCT 反变换、mipmap 层级切片索引、Zstd 解压长度计算。
- 构建坑：只编 transcoder 不编 encoder；SIMD 路径在 clang 18 下需确认不触发向量 intrinsics 假设（必要时关 SIMD）；C binding 命名空间/链接方式先 grep `basisu_c_binding.h`。

---

## 3. 已排除清单（看起来合适但不符合硬条件，避免重复调研）

| 项目 | 仓库 | 排除原因 | 证据 |
|---|---|---|---|
| **yyjson** | <https://github.com/ibireme/yyjson> | 极年轻的高速 JSON C 库，但**已在 OSS-Fuzz**（introspector 报告存在） | <https://introspector.oss-fuzz.com/projects-overview>（含 yyjson） |
| **wasm3** | <https://github.com/wasm3/wasm3> | WASM 解释器，与 mujs 同画像，但**已在 OSS-Fuzz** | introspector 报告路径 `oss-fuzz-introspector/wasm3/` |
| **simdutf** | <https://github.com/simdutf/simdutf> | UTF 转码库（2021），README 自述"Continuously fuzzed"，**已在 OSS-Fuzz** | introspector 报告 `oss-fuzz-introspector/simdutf/` |
| **ada-url** | <https://github.com/ada-url/ada> | URL 解析（C++，2021），**已在 OSS-Fuzz**（10 fuzzers，86% 覆盖率） | projects-overview 表 ada-url 行 |
| **dr_libs** | <https://github.com/mackron/dr_libs> | 单头音频解码（dr_flac/dr_mp3/dr_wav），**已在 OSS-Fuzz**（3 fuzzers）；且作者已用 miniaudio 取代它 | projects-overview 表 dr_libs 行 |
| **quickjs** | <https://github.com/bellard/quickjs> | 小型 JS 引擎，**已在 OSS-Fuzz**（3 fuzzers）；本项目也已用 mujs 覆盖该类别 | projects-overview 表 quickjs 行 |
| **libspng** | <https://github.com/randy408/libspng> | PNG 解码，年轻但**已在 OSS-Fuzz**（3 fuzzers） | projects-overview 表 libspng 行 |
| **libultrahdr** | <https://github.com/google/libultrahdr> | Google Ultra HDR（2022），**已在 OSS-Fuzz**（Google 项目直接收编） | projects-overview 表 libultrahdr 行 |
| **libdeflate** | <https://github.com/ebiggers/libdeflate> | DEFLATE 解压 C 库、构建干净；但起源 2019 且被 Chrome/广泛部署，安全社区审查充分，作为解压库回报递减 | projects-overview L 段未列（非 OSS-Fuzz），排除理由为"已充分审计、不够新" |
| **tree-sitter** | <https://github.com/tree-sitter/tree-sitter> | 解析框架，需外挂语法文件才能 parse，不满足"单一字节入口即可 harness"的自动消费形态 | 框架形态不符 |

> 备注：mujs、oniguruma 是本项目已跑通的参考目标，按要求不再列入。

---

## 4. 证据与未核实项说明

- OSS-Fuzz "是否覆盖"的判定：基于 2026-10 introspector projects-overview 全表（1270 项）逐段核对 A–R；LIEF/miniaudio/cgltf/basis_universal 均**未出现**。S–Z 段未逐字拉全（分页只拿到 1000 行），但 4 个目标的首字母（b/c/l/m）均在已核对段内，判定可信。
- **commit hash 全部标注"未核实"**：未认证 GitHub API 在调研后段被限流，未能取到精确短 hash；上表以"仓库活动日期/版本号"替代，未编造任何 hash。后续真实接入时以 `git log -1` 为准。
- **CVE-2026-32837**（miniaudio WAV BEXT 堆越界读）来自 2026 年公开安全讨论；具体修复 commit 未逐字核对，接入时以仓库 security advisory 为准。
- API 名：`ma_decoder_init_memory`、`cgltf_parse/cgltf_free`、`basisu_transcoder_*` 已核对官方文档/README；LIEF 的内存 buffer 解析入口标了"需在头文件确认"，未编造函数签名。
- 所有构建命令为**建议草稿**，未在 `research-base:m1` 内实跑；"能否一次构建跑通"是下一步 docker 验证的责任，不在本选目标文档范围内。

## 5. 边界

本清单仅用于为 VulnAgent 选择 fuzz 目标。运行范围限于本地/已授权的安全研究；不默认扫描公网、不攻击第三方、不生成武器化利用链。课程测试集/Benchmark 仍按项目安排暂缓。
