"""R7 acceptance: root-cause de-duplication.

* Same stack-hash bucket but different location / mechanism / object are NOT
  merged.
* Same source snapshot + file/function + access class + CWE family merge to one
  root cause even when the stack differs.
* Stack hash / crash signature is only the initial bucket.
"""
from __future__ import annotations

from vulnagent.verification.dedup import (
    RootCauseIdentity,
    cluster_causes,
    independent_root_cause_count,
    same_root_cause,
)


def _id(file="pngrutil.c", fn="png_read_row", access="read", cwe="CWE-125",
        commit="1.6.0", project="libpng"):
    return RootCauseIdentity(
        project=project, commit=commit, location_file=file,
        location_function=fn, access_class=access, cwe_family=cwe,
    )


class TestDedup:
    def test_same_location_mechanism_merge(self):
        a = _id()
        b = _id()
        assert same_root_cause(a, b)
        assert independent_root_cause_count([a, b]) == 1

    def test_different_mechanism_not_merged(self):
        # Same file/function, same stack bucket, but read vs write -> distinct.
        a = _id(access="read")
        b = _id(access="write")
        assert not same_root_cause(a, b)
        assert independent_root_cause_count([a, b]) == 2

    def test_different_location_not_merged(self):
        a = _id(file="pngrutil.c", fn="png_read_row")
        b = _id(file="pngtrans.c", fn="png_combine_row")
        assert not same_root_cause(a, b)
        assert independent_root_cause_count([a, b]) == 2

    def test_different_snapshot_not_fused(self):
        a = _id(commit="1.6.0")
        b = _id(commit="1.6.9")
        assert not same_root_cause(a, b)

    def test_cluster_groups_repeated_runs(self):
        a1 = _id()
        a2 = _id()
        other = _id(file="other.c", fn="other_fn")
        clusters = cluster_causes([a1, a2, other])
        assert len(clusters) == 2
        # The repeated-run cluster collapses to one case.
        sizes = sorted(len(c) for c in clusters)
        assert sizes == [1, 2]

    def test_patch_scope_participates_in_key_but_not_defect_split(self):
        a = RootCauseIdentity("libpng", "1.6.0", "f.c", "fn", "write",
                              "CWE-787", patch_scope="")
        b = RootCauseIdentity("libpng", "1.6.0", "f.c", "fn", "write",
                              "CWE-787", patch_scope="fix-A")
        # patch_scope feeds the stable key string ...
        assert a.key() != b.key()
        # ... but a different fix patch does NOT split one root cause into two
        # defects (it is evidence of the same underlying bug).
        assert same_root_cause(a, b)
