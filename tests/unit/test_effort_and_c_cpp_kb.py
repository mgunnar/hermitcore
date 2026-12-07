"""Tests for calibrated effort estimation, expanded C/C++ rules, precision fixes, and '+' explanations."""

from __future__ import annotations

import json
import re
from pathlib import Path

from hermitcore.analyzers.effort import (
    estimate_rule_effort,
    format_hours_breakdown,
    format_hours_friendly,
)
from hermitcore.config import AuditConfig
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.rules.explanations import get_rule_explanation
from hermitcore.service import AuditBackendService, ScanRequest


def test_calibrated_effort_is_realistic_and_sublinear() -> None:
    # Single trivial mechanical occurrence should be around ~45 min - 1.5h, NOT 3-8h
    mech_1 = estimate_rule_effort(
        occurrences=1,
        consumer_count=0,
        severity="Medium",
        confidence="High",
        rule_id="CPP-REGISTER-KEYWORD",
        category="cpp_compatibility",
        distinct_files=1,
    )
    assert mech_1.estimated_hours_max <= 1.5
    assert "min" in format_hours_friendly(0.3, 0.7)

    # 19 repeated occurrences in a single file must scale sublinearly (not 28-56h!)
    dense_file = estimate_rule_effort(
        occurrences=19,
        consumer_count=0,
        severity="High",
        confidence="Medium",
        rule_id="X64-PTR-TO-32BIT-CAST",
        category="x64_portability",
        distinct_files=1,
    )
    assert dense_file.estimated_hours_max <= 8.0
    assert dense_file.estimated_hours_min < dense_file.estimated_hours_max

    # Small breakdown should show minutes, not inflate 1h into 1+1+1=3h
    bd = format_hours_breakdown(0.5, 1.5)
    assert "min" in bd


def test_x64_ptr_cast_does_not_false_positive_on_static_cast_int(tmp_path: Path) -> None:
    ws = tmp_path / "static_cast_ws"
    out = tmp_path / "static_cast_out"
    ws.mkdir()
    (ws / "clean_casts.cpp").write_text(
        "enum class Mode { A = 1, B = 2 };\n"
        "int convert(Mode m, double d) {\n"
        "    int a = static_cast<int>(m);\n"
        "    int b = static_cast<int>(d);\n"
        "    return a + b;\n"
        "}\n",
        encoding="utf-8",
    )
    result, _ = run_audit_pipeline(ws, out, AuditConfig(), quiet=True)
    assert not any(f.rule_id == "X64-PTR-TO-32BIT-CAST" for f in result.findings)

    # True positive with reinterpret_cast<int>(ptr) IS still caught
    (ws / "real_trunc.cpp").write_text(
        "int bad_trunc(void* ptr) {\n"
        "    return reinterpret_cast<int>(ptr);\n"
        "}\n",
        encoding="utf-8",
    )
    result2, _ = run_audit_pipeline(ws, out, AuditConfig(), quiet=True)
    assert any(f.rule_id == "X64-PTR-TO-32BIT-CAST" for f in result2.findings)


def test_expanded_cpp_and_c_rules_and_rich_explanations(tmp_path: Path) -> None:
    ws = tmp_path / "ccpp_kb_ws"
    out = tmp_path / "ccpp_kb_out"
    ws.mkdir()

    (ws / "modern_breaks.cpp").write_text(
        '#include <cstdbool>\n'
        '#include <memory>\n'
        '#include <type_traits>\n'
        '#include <filesystem>\n'
        'struct Iter : public std::iterator<std::forward_iterator_tag, int> {};\n'
        'class BadObj {\n'
        'public:\n'
        '    BadObj() { memset(this, 0, sizeof(*this)); }\n'
        '};\n'
        'void sample() {\n'
        '    char* literal_ptr = "immutable";\n'
        '    bool done = false;\n'
        '    done++;\n'
        '    volatile int ticks = 0;\n'
        '    ticks++;\n'
        '    static_assert(std::is_pod<int>::value, "");\n'
        '    using AllocPtr = std::allocator<int>::pointer;\n'
        '    auto p = std::filesystem::u8path("a.txt");\n'
        '    (void)literal_ptr; (void)p;\n'
        '}\n',
        encoding="utf-8",
    )

    (ws / "legacy_c.c").write_text(
        '#include <stdio.h>\n'
        '#include <stdlib.h>\n'
        '#include <string.h>\n'
        'int kr_add(a, b)\n'
        '    int a;\n'
        '    int b;\n'
        '{\n'
        '    int dyn_buf[a];\n'
        '    bzero(dyn_buf, sizeof(dyn_buf));\n'
        '    void* p = malloc(16);\n'
        '    p = realloc(p, 0);\n'
        '    char msg[] = "warn??!";\n'
        '    printf(msg);\n'
        '    return a + b;\n'
        '}\n',
        encoding="utf-8",
    )

    cfg = AuditConfig()
    result, run_dir = run_audit_pipeline(ws, out, cfg, quiet=True)
    rule_ids = {f.rule_id for f in result.findings}

    # New C++ rules detected
    for expected_cpp in (
        "CPP11-STRING-LITERAL-TO-CHAR-PTR",
        "CPP14-DEPRECATED-C-HEADERS",
        "CPP17-BOOL-INCREMENT",
        "CPP17-STD-ITERATOR-BASE",
        "CPP20-ALLOCATOR-REMOVED",
        "CPP20-VOLATILE-DEPRECATED",
        "CPP20-IS-POD-REMOVED",
        "CPP20-U8PATH-DEPRECATED",
        "CPP-MEMSET-ON-OBJECT",
    ):
        assert expected_cpp in rule_ids, f"Expected C++ rule {expected_cpp} to fire; got {sorted(rule_ids)}"
        expl = get_rule_explanation(expected_cpp)
        assert expl.why_problem and expl.standard_ref and expl.after_example

    # New C rules detected
    for expected_c in (
        "C23-KR-FUNCTION-DEF",
        "C23-REALLOC-ZERO-UB",
        "C23-TRIGRAPHS",
        "C11-VLA-STACK-RISK",
        "C-LEGACY-BSD-STRINGS",
        "C-FORMAT-STRING-NONLITERAL",
    ):
        assert expected_c in rule_ids, f"Expected C rule {expected_c} to fire; got {sorted(rule_ids)}"
        expl = get_rule_explanation(expected_c)
        assert expl.why_problem and expl.standard_ref and expl.after_example

    # Service annotated source view exposes why_problem + before/after for '+' button
    svc = AuditBackendService()
    sf = svc.read_source_file_annotated(str(run_dir), str(ws / "modern_breaks.cpp"))
    assert sf.annotations
    assert all(a.why_problem for a in sf.annotations)
    assert any(a.before_example and a.after_example for a in sf.annotations)

    # HTML report embeds why_problem and '+' expandable details UI
    html_text = (run_dir / "html" / "audit_report.html").read_text(encoding="utf-8")
    assert "Por que isso" in html_text
    m = re.search(r'<script id="audit-data" type="application/json">(.*?)</script>', html_text, re.DOTALL)
    assert m is not None
    payload = json.loads(m.group(1))
    cpp_file = next(f for f in payload["files"] if f["rel_path"].endswith("modern_breaks.cpp"))
    assert all(a.get("why_problem") for a in cpp_file["annotations"])


def test_results_view_avoids_sliding_tabbarview_and_has_plus_why_button(tmp_path: Path) -> None:
    import flet as ft
    from frontend.flet_app.state import AuditAppState
    from frontend.flet_app.views.results_view import build_results_view

    ws = tmp_path / "ui_plus_ws"
    out = tmp_path / "ui_plus_out"
    ws.mkdir()
    (ws / "demo.cpp").write_text(
        "#include <memory>\nvoid f() { std::auto_ptr<int> p(new int(1)); }\n",
        encoding="utf-8",
    )

    backend = AuditBackendService()
    job = backend.run_scan(ScanRequest(root_path=str(ws), output_dir=str(out), generate_pdf=False))
    state = AuditAppState(backend=backend)
    state.active_audit = backend.load_audit_detail(job.run_dir)

    class _DummyPage:
        def update(self) -> None:
            pass

        def run_thread(self, fn: object, *a: object, **kw: object) -> None:
            pass

    rv = build_results_view(_DummyPage(), state, file_picker=ft.FilePicker(), on_reload=lambda: None)

    def _walk(ctrl: object) -> list[object]:
        nodes: list[object] = [ctrl]
        for attr in ("content", "title", "subtitle", "leading", "trailing"):
            ch = getattr(ctrl, attr, None)
            if ch is not None and not isinstance(ch, (str, int, float, bool)):
                nodes.extend(_walk(ch))
        for attr in ("controls", "tabs"):
            items = getattr(ctrl, attr, None)
            if isinstance(items, list):
                for item in items:
                    nodes.extend(_walk(item))
        return nodes

    # Walk active tab & switch to tab 1 (Arquivos & Código) to inspect code highlight controls
    tabs_ctrl = next(n for n in _walk(rv) if isinstance(n, ft.Tabs))
    # Prove no sliding ft.TabBarView exists anywhere in results_view
    assert not any(isinstance(n, ft.TabBarView) for n in _walk(rv))

    # Trigger tab change to index 2 (Arquivos & Código — after Tab 1 Findings) and verify '+ Por quê?' button exists
    class _Evt:
        control = tabs_ctrl
        data = "2"

    tabs_ctrl.selected_index = 2
    tabs_ctrl.on_change(_Evt())

    code_nodes = _walk(rv)
    plus_btns = [
        n
        for n in code_nodes
        if isinstance(n, ft.OutlinedButton) and isinstance(n.content, str) and "Por quê" in n.content
    ]
    assert len(plus_btns) >= 1
