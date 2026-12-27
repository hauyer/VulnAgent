# 262 条 `capacity_unresolved` 聚簇与最大 3 簇 REACH-JUDGE 报告

日期：2026-11-06
数据集：`artifacts/taint_recall_2026-11-05/results_aud23/libarchive-03b4260-baseline.json`
SHA-256：`756498CDB1A7B4F931EE057B7F7C048FED71C009710879F23A700DAFEDC51015`
（`triage.leads` 369 条：`capacity_proven_bounded` 107、`capacity_unresolved` 262、`capacity_violatible` 0）

> **`bounded` 不等于安全，只表示在这一条路径的容量关系可被证明。** 本报告只对“被判的那几条”负责，其余未判位置不构成任何结论。

---

## 一、任务 A：聚簇表

聚簇键 = `函数 + 缺失事实类型`（缺失事实类型取 `capacity_note` 前缀）。

### 1.1 必须给的数

| 指标 | 值 |
|---|---|
| 总簇数 | **100** |
| 最大 5 簇条数（占 262 的比例） | 16 (6.1%)、11 (4.2%)、11 (4.2%)、10 (3.8%)、10 (3.8%) |
| 最大 5 簇累计覆盖 | **58 / 262 = 22.1%** |
| 没有任何 bound 事实且跨函数 ≥2 | **226 条**（262 条 `capacity_evidence` 全为 `none`；其中 `min_cross_function_edges >= 2` 的 226 条） |
| 同函数无任何 bounded lead 且簇内有 cross≥2 的簇 | 53 个 |

缺失事实类型分布（262 条）：

| 类型 | 条数 |
|---|---|
| `no_capacity_fact_for_container` | 110 |
| `index_unbounded` | 83 |
| `not_index_sink` | 65 |
| `copy_length_not_bounded` | 3 |
| `copy_destination_has_offset` | 1 |

### 1.2 最大 5 簇

| 簇 | 函数（文件:行范围） | 条数 | 缺失事实类型 | 簇内已有 bounded | 能否 REACH-JUDGE |
|---|---|---|---|---|---|
| C1 | `archive_read_support_format_7zip.setup_decode_folder` (4032–4211) | 16 | `index_unbounded` | 23（同函数其它 lead） | 是 |
| C2 | `archive_read_support_format_7zip.read_SubStreamsInfo` (2679–2771) | 11 | `no_capacity_fact_for_container` | 0 | 是 |
| C3 | `archive_read_support_format_7zip.setup_decode_folder` (4074–4122) | 11 | `no_capacity_fact_for_container` | 23（同函数其它 lead） | 是 |
| C4 | `archive_read_support_format_7zip.armthumb_Convert` (4465–4477) | 10 | `no_capacity_fact_for_container` | 0 | 是 |
| C5 | `archive_read_support_format_7zip.powerpc_Convert` (4626–4641) | 10 | `no_capacity_fact_for_container` | 0 | 是 |

全部 100 簇见 [CLUSTERS.md](CLUSTERS.md)。

---

## 二、任务 B：最大 3 簇（每簇只判 1 条“最可疑”）

选条判据（写死）：① 无任何 bound 事实（`capacity_evidence = none`）；② 路径跨函数最多（`min_cross_function_edges` / `max_path_len`）；③ 下标来自外部字段（header 解析值或由其派生）。三条同时满足优先，簇内并列时取行号最小。

### C1：`setup_decode_folder [index_unbounded]`（16 条）

**选中：`7z:4209  b[idx[i]]`**（`4211 s[idx[i]]` 同构，同批验证）
判据：簇内唯一**变量下标**（其余 15 条均为常量 0/1/2/3）；`paths=316` 为簇内最大；`idx` 由 `bindPairs[0].inIndex`（header 解析值）决定是否置换。

- 到达判定：**`confirmed_reached`**
  证据（gdb 行断点，非覆盖表）：输入 `7z_bcj2_copy_1.7z` → `HITS 4074=2 4209=6 4211=6 2745=2`；`4209=6` = 3 次循环 × 2 次 `setup_decode_folder` 调用，与源码 `for (i=0;i<3;i++)` 一致。
- 容量判定：**`bounded`**
  关系式：容量 `b[3]` 声明于 [7zip.c:4068](file:///d:/课程设计小学期/VulnAgent/artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_7zip.c#L4068)、`s[3]` 于 [4071](file:///d:/课程设计小学期/VulnAgent/artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_7zip.c#L4071)；`idx[3]={0,1,2}` 于 [4072](file:///d:/课程设计小学期/VulnAgent/artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_7zip.c#L4072)，唯一改写为 [4080](file:///d:/课程设计小学期/VulnAgent/artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_7zip.c#L4080) 的 `{1,2,0}`，仍是 `0..2` 的置换；循环 `i<3` 于 [4208](file:///d:/课程设计小学期/VulnAgent/artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_7zip.c#L4208)。故 `idx[i] ≤ 2 = 容量 3 − 1`，无越界余量缺口。
- 备注：该簇剩余 15 条（常量下标 + `unPackSize` 等）本轮未判。

### C2：`read_SubStreamsInfo [no_capacity_fact_for_container]`（11 条）

**选中：`7z:2745  f[i]`**（与 2765 并列，取行号最小）
判据：`min_cross_function_edges=4`、`max_path_len=4`、`paths=8`，均为簇内最高；`i` 循环上界 `numFolders` 来自 header 解析并跨 `read_StreamsInfo → read_SubStreamsInfo` 传参。

- 到达判定：**`confirmed_reached`**
  证据（gdb）：`HITS … 2745=2`（两次 `read_SubStreamsInfo` 调用，每次进入该循环）；运行时 `V2745 i=0 numFolders=1 capf=1`（`capf` = `calloc` 时的 `ci->numFolders`，与传参一致）。
- 容量判定：**`bounded`**
  关系式：`f` 实参为 `si->ci.folders`（[7zip.c:2860-2861](file:///d:/课程设计小学期/VulnAgent/artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_7zip.c#L2860)），其内存由 `calloc(ci->numFolders, sizeof(*ci->folders))` 于 [2558](file:///d:/课程设计小学期/VulnAgent/artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_7zip.c#L2558) 分配；`External=1` 分支要求 `numFolders==0`（[2569](file:///d:/课程设计小学期/VulnAgent/artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_7zip.c#L2569)），不进循环。循环上界与容量是**同一个 `numFolders`**，`i < numFolders` 于 [2744](file:///d:/课程设计小学期/VulnAgent/artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_7zip.c#L2744) ⇒ `i ≤ numFolders-1`。
- 备注：该簇剩余 10 条（同 `f[i]` 其它行与同函数其它字段）本轮未判；`bounded_in_func=0` 说明此前审计从未在该函数给出过容量事实。

### C3：`setup_decode_folder [no_capacity_fact_for_container]`（11 条）

**选中：`7z:4074  fc[3]`**
判据：簇内 11 条全部 `cross=2 / paths=158`；`fc[3]` 是唯一常量最大下标（3），且该行自身就是类型 1 BCJ2 分支的准入守卫，索引上限由外部 `numCoders` 决定。

- 到达判定：**`confirmed_reached`**
  证据（gdb）：`HITS 4074=2`（`7z_bcj2_copy_1.7z` 与 `7z_bcj2_copy_2.7z` 均命中；分别对应 7z 的编码 header folder 与数据 folder）。
- 容量判定：**`bounded`**
  关系式：`fc = folder->coders`（[4062](file:///d:/课程设计小学期/VulnAgent/artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_7zip.c#L4062)）；`folder->coders` 由 `calloc(f->numCoders, sizeof(*f->coders))` 于 [2394](file:///d:/课程设计小学期/VulnAgent/artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_7zip.c#L2394) 分配，且头部先有 `numCoders > 4` 拒绝（[2390](file:///d:/课程设计小学期/VulnAgent/artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_7zip.c#L2390)）；同一行短路条件 `folder->numCoders == 4 && fc[3]...`（[4074](file:///d:/课程设计小学期/VulnAgent/artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_7zip.c#L4074)）保证读 `fc[3]` 时容量恰为 4，`3 ≤ 4-1`。
- 备注：该簇剩余 10 条本轮未判。

---

## 三、边界：判了几条、还剩几条

| 项 | 数 |
|---|---|
| 262 条中**已判** | **3**（C1:4209、C2:2745、C3:4074） |
| 262 条中**未判** | **259** |
| 本轮 `violatible` | **0** |

未判 259 条的构成（不做“其余类似”推断，仅按簇归属统计）：

- 最大 3 簇内除被选中的 3 条外：16-1=15（C1）+ 11-1=10（C2）+ 11-1=10（C3）= **35 条**
- 其余 97 个簇：**224 条**（其中 `not_index_sink` 65 条、`copy_length_not_bounded` 3 条、`copy_destination_has_offset` 1 条，这些类型按本方法定义不构成“索引/拷贝容量”问题，REACH-JUDGE 不适用；剩余 155 条为未选的索引/容器类簇）

**结论（按约定原文）：**
> 在已判的 3 条里未发现可越界点；剩余 259 条未判，原因是 时间（200 分钟时间盒内按约定只打最大 3 簇；每簇只判 1 条最可疑项）+ 事实类型（其中 65 条 `not_index_sink`、3 条 `copy_length_not_bounded`、1 条 `copy_destination_has_offset` 无法用 REACH-JUDGE 的索引/容器判定范式处理）。

---

## 四、证据与可回查

### 4.1 输入身份（本地拼装/解码，未联网、未改 libarchive 源码）

| 文件 | 字节 | SHA-256 | 来源 |
|---|---|---|---|
| `inputs/7z_bcj2_copy_1.7z` | 27492 | `E38AA02CAB53974BECF8DD1E4F6DC7183F3BD690DEFB19CEF5F96958D4FF4A4B` | `experiments/lead_poc_uu_decode.py` 解码 `test_read_format_7zip_bcj2_copy_1.7z.uu`（本地 fixture） |
| `inputs/7z_bcj2_copy_2.7z` | 27506 | `475E731D871771843DA5953821B34FDF4D3B7335F21C4A9B2A575A07373B5312` | 同法解码 `test_read_format_7zip_bcj2_copy_2.7z.uu` |

两个输入均为 7z 类型 1 BCJ2（`numCoders=4`、7 入 4 出、`fc[3].codec=_7Z_X86_BCJ2`），是命中 4074 的合法形态；类型 0（2 coders）只到 4124，不命中 4074。

### 4.2 运行身份

- 镜像：`research-base:libarchive-2026-10-23-deps`
- 二进制：`/workspace/build/src_fuzzer`（6076848 字节；工作区 `515ae4e24e994a3ca75f`）；DWARF 路径 `/tmp/vulnagent-build/src-full/...`
- 命令：`gdb -batch -x /art/gdb/count.gdb --args /workspace/build/src_fuzzer <input> -runs=1`
- 脚本：[count.gdb](gdb/count.gdb)（仅计数，避免 `-O1` 优化变量导致 `value has been optimized out` 中断）
- 日志：[gdb_clusters.log](logs/gdb_clusters.log)

原日志摘要：

```
=== /inputs/7z_bcj2_copy_1.7z
HITS 4074=2 4209=6 4211=6 2745=2
=== /inputs/7z_bcj2_copy_2.7z
HITS 4074=2 4209=6 4211=6 2745=2
```

### 4.3 覆盖表的局限（沿用上一轮结论）

`-print_full_coverage=1` 的行级 PC 表会把 gdb 已证执行的行标为 `UNCOVERED_PC`（7z 文件已实测）。因此本轮**行级到达只认 gdb 计数**，不引用覆盖表的行标记。

### 4.4 容器与清理

- 容器前缀 `va-lh-`，全部 `--rm`、`--network none`
- 残留核对：`docker ps -a --filter name=va-lh-` → **0**

---

## 五、复现

```sh
# 1) 解码本地 fixture（离线 stdlib）
python experiments/lead_poc_uu_decode.py \
  artifacts/native_asan_probe_2026-11-03/src/libarchive/test/test_read_format_7zip_bcj2_copy_1.7z.uu \
  artifacts/cluster_unresolved_2026-11-06/inputs/7z_bcj2_copy_1.7z

# 2) gdb 计数（3 簇选中行）
docker run --rm --network none --entrypoint sh \
  -v "<workspace>:/workspace:ro" \
  -v "artifacts/cluster_unresolved_2026-11-06:/art:ro" \
  -v "artifacts/cluster_unresolved_2026-11-06/inputs:/inputs:ro" \
  research-base:libarchive-2026-10-23-deps /art/run_clusters.sh
```
