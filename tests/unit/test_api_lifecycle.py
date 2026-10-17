"""Unit tests for vulnagent.automation.api_lifecycle (generic
create -> use -> destroy inference). No docker, no network, no LLM.

Covers the three real e2e-failing engines (mujs / oniguruma / duktape) with
synthetic headers, plus the unknown-degrade cases the rulebook requires:
an incomplete lifecycle must stay ``unknown`` rather than being fabricated.
"""
from __future__ import annotations

from vulnagent.automation.api_lifecycle import LifecyclePlan, infer_lifecycle
from vulnagent.automation.target_ingest import EntryFunction


def _ef(name: str, signature: str, return_type: str, header: str = "x.h") -> EntryFunction:
    return EntryFunction(name=name, header=header, signature=signature, return_type=return_type)


def _mujs_entries() -> tuple[EntryFunction, ...]:
    return (
        _ef("js_newstate", "js_State *js_newstate(void *alloc, void *panic, int flags)", "js_State*", "src/mujs.h"),
        _ef("js_freestate", "void js_freestate(js_State *J)", "void", "src/mujs.h"),
        _ef("js_dostring", "int js_dostring(js_State *J, const char *s)", "int", "src/mujs.h"),
        _ef("js_gc", "void js_gc(js_State *J, int b)", "void", "src/mujs.h"),
    )


def _oniguruma_entries() -> tuple[EntryFunction, ...]:
    return (
        _ef("onig_new", "int onig_new(OnigRegex**, const OnigUChar* pattern, const OnigUChar* pattern_end, int option, OnigEncoding enc, OnigSyntaxType* syntax, OnigErrorInfo* einfo)", "int", "src/oniguruma.h"),
        _ef("onig_search", "int onig_search(OnigRegex reg, const OnigUChar* str, const OnigUChar* str_end, const OnigUChar* beg, const OnigUChar* end, OnigRegion* region, int option)", "int", "src/oniguruma.h"),
        _ef("onig_free", "void onig_free(OnigRegex reg)", "void", "src/oniguruma.h"),
        # side-context factory: must NOT win the ctor slot over onig_new
        _ef("onig_region_new", "OnigRegion* onig_region_new(void)", "OnigRegion*", "src/oniguruma.h"),
        _ef("onig_region_free", "void onig_region_free(OnigRegion* region, int f)", "void", "src/oniguruma.h"),
        # pure setup symbol from the real e2e failure: must not displace the matcher
        _ef("onig_add_end_call", "int onig_add_end_call(void *a)", "int", "src/oniguruma.h"),
    )


def _duktape_entries() -> tuple[EntryFunction, ...]:
    return (
        _ef("duk_create_heap_default", "duk_context *duk_create_heap_default(void)", "duk_context*", "src/duktape.h"),
        _ef("duk_destroy_heap", "void duk_destroy_heap(duk_context *ctx)", "void", "src/duktape.h"),
        _ef("duk_peval_string", "int duk_peval_string(duk_context *ctx, const char *str)", "int", "src/duktape.h"),
        _ef("duk_push_lstring", "void duk_push_lstring(duk_context *ctx, const char *data, unsigned long len)", "void", "src/duktape.h"),
    )


class TestMujsLifecycle:
    def test_triple_inferred(self):
        p = infer_lifecycle(_mujs_entries())
        assert p.status == "ready"
        assert p.family == "js"
        assert p.ctor is not None and p.ctor.name == "js_newstate"
        assert p.work is not None and p.work.name == "js_dostring"
        assert [d.name for d in p.dtors] == ["js_freestate"]
        assert p.resource_vars == ("js_ctx",)

    def test_setup_work_teardown_order_in_calls(self):
        p = infer_lifecycle(_mujs_entries())
        setup = "\n".join(p.setup_calls)
        assert "js_State" in setup and "js_newstate(" in setup
        assert "if (!js_ctx)" in setup
        assert "js_dostring(js_ctx" in p.work_call
        assert "(const char *)g_text" in p.work_call
        assert any("js_freestate(js_ctx)" in t for t in p.teardown_calls)
        # order: setup precedes work precedes teardown
        flat = "\n".join((*p.setup_calls, p.work_call, *p.teardown_calls))
        assert flat.index("js_newstate(") < flat.index("js_dostring(") < flat.index("js_freestate(")


class TestOnigurumaLifecycle:
    def test_out_param_ctor_uses_address_of_storage(self):
        p = infer_lifecycle(_oniguruma_entries())
        assert p.status == "ready"
        assert p.ctor is not None and p.ctor.name == "onig_new"
        setup = "\n".join(p.setup_calls)
        # out-parameter style: the storage variable is OURS, we hand its address
        assert "OnigRegex onig_ctx;" in setup
        assert "&onig_ctx" in setup
        assert "if (onig_rc != 0) return 0;" in setup

    def test_side_region_factory_does_not_win_ctor_slot(self):
        p = infer_lifecycle(_oniguruma_entries())
        assert p.ctor is not None and p.ctor.name == "onig_new"
        assert p.work is not None and p.work.name == "onig_search"
        assert p.dtors[0].name == "onig_free"
        # the region teardown must NOT run: we never create a region
        assert not any("onig_region_free" in t for t in p.teardown_calls)

    def test_work_call_passes_handle_and_text(self):
        p = infer_lifecycle(_oniguruma_entries())
        assert "onig_search(onig_ctx," in p.work_call


class TestDuktapeLifecycle:
    def test_triple_inferred(self):
        p = infer_lifecycle(_duktape_entries())
        assert p.status == "ready"
        assert p.family == "duk"
        assert p.ctor is not None and p.ctor.name == "duk_create_heap_default"
        assert p.work is not None and p.work.name == "duk_peval_string"
        assert p.dtors[0].name == "duk_destroy_heap"
        setup = "\n".join(p.setup_calls)
        assert "duk_context" in setup and "duk_create_heap_default(" in setup
        assert "duk_peval_string(duk_ctx" in p.work_call
        assert any("duk_destroy_heap(duk_ctx)" in t for t in p.teardown_calls)


class TestUnknownDegrades:
    def test_no_ctor_is_unknown_not_fabricated(self):
        # parson-style: parse returns the handle itself, no separate ctor.
        entries = (
            _ef("json_parse_string", "JSON_Value *json_parse_string(const char *s)", "JSON_Value*"),
            _ef("json_value_free", "void json_value_free(JSON_Value *v)", "void"),
        )
        p = infer_lifecycle(entries)
        assert p.status == "unknown"
        assert p.setup_calls == () and p.work_call == ""

    def test_no_dtor_is_unknown(self):
        entries = (
            _ef("x_new", "x_ctx *x_new(void)", "x_ctx*"),
            _ef("x_parse", "int x_parse(x_ctx *c, const char *s)", "int"),
        )
        p = infer_lifecycle(entries)
        assert p.status == "unknown"
        assert p.reason

    def test_no_work_entry_is_unknown(self):
        entries = (
            _ef("x_new", "x_ctx *x_new(void)", "x_ctx*"),
            _ef("x_free", "void x_free(x_ctx *c)", "void"),
        )
        p = infer_lifecycle(entries)
        assert p.status == "unknown"

    def test_empty_entries_is_unknown(self):
        p = infer_lifecycle(())
        assert p.status == "unknown"
        assert p.reason


class TestPlanIsFrozen:
    def test_plan_fields(self):
        p = infer_lifecycle(_mujs_entries())
        assert isinstance(p, LifecyclePlan)
        assert p.setup_calls and p.work_call and p.teardown_calls
        assert p.resource_vars == ("js_ctx",)
