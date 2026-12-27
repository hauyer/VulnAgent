# 案例包（W7，示例 bundle）

当前真实短预算运行 0 确认；本 bundle 是 14 槽骨架 + 1 个教学示例，所有条目显式标注为示例，不代表真实已确认高危案例。

# Case Pack: example_c119_strcpy

## target_identity [ok]
```json
{
  "commit": "local-example-commit",
  "cwe": "CWE-120",
  "project": "自建教学样例 benchmarks/course_cases/c119_strcpy (示例)"
}
```
_commit/source-tree hash required; a mutable tag is not enough_

## source [ok]
```json
{
  "human_contribution": "预置输入与固定假设",
  "model_contribution": "教学样例，非模型自主发现",
  "source": "teaching_sample"
}
```
_source vs. verification progress are separate dimensions_

## valid_entry [incomplete]
```json
{
  "discovery_run_id": ""
}
```
_public entry / preconditions / lifecycle must be proven, not assumed_

## discovery [incomplete]
```json
{
  "discovery_run_id": "",
  "input_sha256": ""
}
```
_task/run + input/build identity required_

## fault_root_cause [incomplete]
```json
{
  "cwe": "CWE-120",
  "fault_status": "not_applicable",
  "root_cause_key": "c119:buffer_overflow:strcpy"
}
```
_raw log + target location + harness exclusion required_

## independent_review [incomplete]
```json
{
  "fault_reproduced": null,
  "root_cause_supported": null,
  "verification_run_id": ""
}
```
_independent run id + clean build + same input required_

## fix_validity [incomplete]
```json
{
  "fix_status": "not_applicable",
  "fix_validated": null
}
```
_real fixed source + same input + normal-function regression_

## independence [incomplete]
```json
{
  "counts_as_independent": false,
  "root_cause_key": "c119:buffer_overflow:strcpy"
}
```
_dedup by source identity + root-cause location + mechanism_

## severity [incomplete]
```json
{
  "cwe": "CWE-120",
  "severity": "unknown"
}
```
_control surface / preconditions / impact with evidence; CWE=high is invalid_

## course_status [incomplete]
```json
{
  "course_judge_status": "not_submitted",
  "local_fault_status": "not_applicable"
}
```
_local verification and official acceptance are NOT the same_

## novelty [incomplete]
```json
{
  "novelty_status": "none",
  "upstream_match_state": ""
}
```
_search scope/date + historical match; empty OSV != 0day_

## integrity [incomplete]
```json
{
  "hash_matches": 0,
  "ok": false,
  "problems": [],
  "readable": 0,
  "total": 0
}
```
_content hash + readable path + identity consistency_

## integrity
```json
{
  "total": 0,
  "readable": 0,
  "hash_matches": 0,
  "ok": false,
  "problems": []
}
```