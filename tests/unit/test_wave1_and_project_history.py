"""Tests for project-isolated output/history comparability and all Wave 1 analyzers."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from hermitcore.analyzers.compiler_compat import WAVE1_COMPILER_COMPAT_RULES
from hermitcore.analyzers.include_preprocessor import WAVE1_INCLUDE_PREPROCESSOR_RULES
from hermitcore.analyzers.translation_unit import WAVE1_BUILD_RULES
from hermitcore.config import AuditConfig
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.rules.explanations import get_rule_explanation
from hermitcore.service import AuditBackendService, ScanRequest


def test_project_isolated_output_dirs_and_parameter_comparability(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "home"))
    out = tmp_path / "out"

    # Two distinct projects scanned into the SAME parent `out/` folder
    proj_a = tmp_path / "sqlite_demo"
    proj_b = tmp_path / "zlib_demo"
    proj_a.mkdir()
    proj_b.mkdir()

    src_a = proj_a / "engine.cpp"
    src_a.write_text(
        "#include <memory>\n"
        "#include <cstdlib>\n"
        "int f(const char* s) {\n"
        "    std::auto_ptr<int> p(new int(atoi(s)));\n"
        "    return *p;\n"
        "}\n",
        encoding="utf-8",
    )
    (proj_b / "compress.cpp").write_text("int ok() { return 0; }\n", encoding="utf-8")

    svc = AuditBackendService()

    # 1. Run sqlite_demo WITH misra_iso enabled
    r1 = svc.run_scan(
        ScanRequest(
            root_path=str(proj_a),
            output_dir=str(out),
            generate_pdf=False,
        )
    )
    assert r1.success is True
    assert Path(r1.run_dir).parent == out / "sqlite_demo"
    assert Path(r1.run_dir).name.startswith("analysis-")
    assert (out / "sqlite_demo" / "project_history.json").is_file()

    # 2. Run zlib_demo into the SAME `out/` -> isolated in `out/zlib_demo/`
    rb = svc.run_scan(
        ScanRequest(
            root_path=str(proj_b),
            output_dir=str(out),
            generate_pdf=False,
        )
    )
    assert rb.success is True
    assert Path(rb.run_dir).parent == out / "zlib_demo"

    # 3. Run sqlite_demo AGAIN with SAME source code, but DISABLING misra_iso plugin!
    r2_no_iso = svc.run_scan(
        ScanRequest(
            root_path=str(proj_a),
            output_dir=str(out),
            disabled_plugins=["misra_iso"],
            generate_pdf=False,
        )
    )
    assert r2_no_iso.success is True
    assert Path(r2_no_iso.run_dir).parent == out / "sqlite_demo"

    # project_history.json must track BOTH profiles cleanly
    ph = json.loads((out / "sqlite_demo" / "project_history.json").read_text(encoding="utf-8"))
    assert ph["runs_count"] == 2
    assert ph["profiles_count"] == 2
    assert ph["project_slug"] == "sqlite_demo"

    # Comparing r1 (with ISO) vs r2_no_iso (without ISO) must flag comparable=False!
    delta = svc.compare_runs(r1.run_dir, r2_no_iso.run_dir)
    assert delta.same_project is True
    assert delta.comparable is False
    assert any("Plugins alterados" in d for d in delta.parameter_differences)

    # HTML overview of r2_no_iso must NOT fake an improvement by mixing r1 (different profile) or zlib_demo!
    html_txt = (Path(r2_no_iso.run_dir) / "html" / "audit_report.html").read_text(encoding="utf-8")
    m = re.search(r'<script id="audit-data" type="application/json">(.*?)</script>', html_txt, re.DOTALL)
    assert m is not None
    payload = json.loads(m.group(1))
    assert len(payload["history"]) == 1  # Only comparable runs of THIS profile
    assert payload["history"][0]["trend_status"] == "baseline"
    assert len(payload["other_profile_runs"]) == 1  # r1 separated transparently!
    assert any("Plugins alterados" in d for d in payload["other_profile_runs"][0]["differences"])

    # get_project_progress on top-level `out/` isolates to latest project & profile (never mixes zlib_demo!)
    prog = svc.get_project_progress(str(out), project_slug="sqlite_demo")
    assert prog.project_name == "sqlite_demo"
    assert prog.runs_count == 1
    assert prog.excluded_other_profile_count == 1
    assert prog.excluded_other_project_count == 1


def test_anonymized_project_folder_does_not_leak_root_name(tmp_path: Path) -> None:
    secret_root = tmp_path / "TopSecretClientProject_999"
    out = tmp_path / "anon_out"
    secret_root.mkdir()
    (secret_root / "a.cpp").write_text("int f() { return 1; }\n", encoding="utf-8")

    cfg = AuditConfig(anonymize_paths=True)
    _res, run_dir = run_audit_pipeline(root=secret_root, output_parent=out, config=cfg, quiet=True)
    assert "TopSecretClientProject_999" not in str(run_dir)
    assert run_dir.parent.name.startswith("project_")
    hist_txt = (run_dir.parent / "project_history.json").read_text(encoding="utf-8")
    assert "TopSecretClientProject_999" not in hist_txt
    html_txt = (run_dir / "html" / "audit_report.html").read_text(encoding="utf-8")
    assert "TopSecretClientProject_999" not in html_txt


def test_wave1_translation_unit_include_preprocessor_compiler_and_risk_readiness(tmp_path: Path) -> None:
    ws = tmp_path / "wave1_cpp"
    out = tmp_path / "wave1_out"
    (ws / "inc" / "sub").mkdir(parents=True)
    (ws / "src").mkdir(parents=True)

    # Header 1: missing guard, self-containment risk (uses std::string without <string>), macro pollution (`min`), macro redef
    (ws / "inc" / "sub" / "badheader.h").write_text(
        "#define min(a, b) ((a) < (b) ? (a) : (b))\n"
        "#define SHARED_LIMIT 128\n"
        "struct Item { std::string label; };\n",
        encoding="utf-8",
    )

    # Header 2: clean header with pragma once, conflicting macro body for SHARED_LIMIT
    (ws / "inc" / "other.h").write_text(
        "#pragma once\n"
        "#include <string>\n"
        "#define SHARED_LIMIT 256\n"
        "struct Other { std::string name; };\n",
        encoding="utf-8",
    )

    # Source 1 (registered in compile_commands.json): backslash include, case mismatch, reachable #error, unguarded MSVC + GCC + void main
    main_cpp = ws / "src" / "main.cpp"
    main_cpp.write_text(
        '#include "sub\\BadHeader.h"\n'
        '#include "other.h"\n'
        "#ifdef FORCE_LEGACY_ERROR\n"
        "#error Legacy mode blocked\n"
        "#endif\n"
        "#ifdef L1\n#ifdef L2\n#ifdef L3\n#ifdef L4\n#ifdef L5\nint deep_x = 1;\n#endif\n#endif\n#endif\n#endif\n#endif\n"
        "__forceinline int fast_fn() { return 1; }\n"
        "int gnu_fn() __attribute__((unused));\n"
        "void main() {\n"
        "    std::auto_ptr<int> p(new int(1));\n"
        "}\n",
        encoding="utf-8",
    )

    # Guarded extensions file -> must NOT trigger false positives on MSVC/GCC compiler rules!
    guarded_cpp = ws / "src" / "guarded.cpp"
    guarded_cpp.write_text(
        "#ifdef _MSC_VER\n"
        "__forceinline int ok_msvc() { return 1; }\n"
        "#endif\n"
        "#ifdef __GNUC__\n"
        "int ok_gcc() __attribute__((unused));\n"
        "#endif\n"
        "int main() { return 0; }\n",
        encoding="utf-8",
    )

    # Orphan source file not listed in compile_commands.json
    (ws / "src" / "orphan.cpp").write_text("int unused_helper() { return 42; }\n", encoding="utf-8")

    # compile_commands.json supplying `-I inc`, `-DFORCE_LEGACY_ERROR`, and legacy `-fpermissive` flag
    cc_entries = [
        {
            "directory": str(ws),
            "file": str(main_cpp),
            "arguments": [
                "g++",
                "-std=c++17",
                "-fpermissive",
                "-DFORCE_LEGACY_ERROR",
                "-I",
                "inc",
                "-c",
                str(main_cpp),
            ],
        },
        {
            "directory": str(ws),
            "file": str(guarded_cpp),
            "command": f'g++ -std=c++20 -I inc -c "{guarded_cpp}"',
        },
    ]
    (ws / "compile_commands.json").write_text(json.dumps(cc_entries, indent=2), encoding="utf-8")

    result, run_dir = run_audit_pipeline(root=ws, output_parent=out, config=AuditConfig(), quiet=True)
    by_rid = {f.rule_id: f for f in result.findings}

    # Build Config & compile_commands.json
    assert "BUILD-COMPILE-DB-ORPHAN-SOURCES" in by_rid
    # Include Analysis v2 (resolved via compile_commands.json `-I inc`!)
    assert result.coverage.includes_resolved >= 2
    assert "INC-MISSING-GUARD" in by_rid
    assert "INC-BACKSLASH-SEPARATOR" in by_rid
    assert "INC-CASE-MISMATCH" in by_rid
    assert "INC-SELF-CONTAINMENT-RISK" in by_rid
    # Preprocessor Analysis
    assert "PP-MACRO-POLLUTION" in by_rid
    assert "PP-MACRO-REDEFINITION" in by_rid
    assert "PP-REACHABLE-ERROR-DIRECTIVE" in by_rid
    assert "PP-COMPLEX-IFDEF-NESTING" in by_rid
    # Compiler Compatibility Layer 1 (and guarded.cpp must NOT appear as evidence!)
    assert "COMP-MSVC-SPECIFIC-DIRECTIVES" in by_rid
    assert "COMP-GCC-SPECIFIC-EXTENSIONS" in by_rid
    assert "COMP-LEGACY-BUILD-FLAGS" in by_rid
    assert "COMP-STRICT-CONFORMANCE-RISK" in by_rid
    assert all("guarded.cpp" not in ev.path for ev in by_rid["COMP-MSVC-SPECIFIC-DIRECTIVES"].evidence)
    assert all("guarded.cpp" not in ev.path for ev in by_rid["COMP-GCC-SPECIFIC-EXTENSIONS"].evidence)

    # ComponentSections for Build Config, Include/Preprocessor, Compiler Compat, and Compile Risk & Readiness
    sec_by_id = {s.component_id: s for s in result.component_sections}
    assert "core.build_config" in sec_by_id
    assert sec_by_id["core.build_config"].metrics["compile_commands_entries"] == 2
    assert "core.include_preprocessor" in sec_by_id
    assert "core.compiler_compat" in sec_by_id
    assert "core.compile_risk_readiness" in sec_by_id

    rr = sec_by_id["core.compile_risk_readiness"].raw_data
    assert rr["overall_compile_risk_score"] > 0
    assert 0 <= rr["overall_readiness_score"] <= 100
    assert len(rr["readiness_matrix"]) == 7  # cpp17, cpp20_23, x64_portability, cross_compiler, abi_stability, security_quality, build_hygiene
    assert len(rr["top_risk_files"]) >= 1

    # Verify inventory.json contains the new Wave 1 sections cleanly
    inv = json.loads((run_dir / "inventory" / "inventory.json").read_text(encoding="utf-8"))
    assert any(s["component_id"] == "core.compile_risk_readiness" for s in inv["component_sections"])


def test_all_wave1_rules_have_explanations_and_service_catalog_entries() -> None:
    wave1_ids = [
        r.rule_id
        for r in (*WAVE1_BUILD_RULES, *WAVE1_INCLUDE_PREPROCESSOR_RULES, *WAVE1_COMPILER_COMPAT_RULES)
    ]
    assert len(wave1_ids) == 15

    for rid in wave1_ids:
        expl = get_rule_explanation(rid)
        assert expl.why_problem and len(expl.why_problem) > 20, f"Missing why_problem for {rid}"
        assert expl.standard_ref, f"Missing standard_ref for {rid}"
        assert expl.before_example and expl.after_example, f"Missing before/after examples for {rid}"

    svc = AuditBackendService()
    catalog_ids = {r.rule_id for r in svc.list_rule_definitions()}
    for rid in wave1_ids:
        assert rid in catalog_ids, f"Wave 1 rule {rid} missing from Safe Rule Editor catalog"


def test_small_project_granular_progress_and_loading_modal_layout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "home_prog"))
    ws = tmp_path / "tiny_proj"
    out = tmp_path / "tiny_out"
    ws.mkdir()
    (ws / "main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")

    # 1. Backend emits granular, monotonic progress across discovery, analyzers, and report stages
    events = []
    svc = AuditBackendService()
    job = svc.run_scan(
        ScanRequest(root_path=str(ws), output_dir=str(out), generate_pdf=False),
        on_progress=events.append,
    )
    assert job.success is True
    assert len(events) >= 10
    pcts = [e.percent for e in events]
    assert pcts == sorted(pcts)
    stages = {e.stage for e in events}
    assert {"validate", "discovery", "graph", "reports_json", "reports_markdown", "reports_html", "done"}.issubset(stages)

    # 2. Flet loading dialog has explicit full-width log box (never collapsed vertically!) & initial log entry
    import flet as ft
    from frontend.flet_app.state import AuditAppState
    from frontend.flet_app.views.scan_view import build_scan_view

    shown_dialogs: list[object] = []

    class _DummyPage:
        def update(self) -> None:
            pass

        def show_dialog(self, d: object) -> None:
            shown_dialogs.append(d)

        def pop_dialog(self) -> None:
            pass

        def run_thread(self, fn: object) -> None:
            # Capture dialog without running worker asynchronously
            pass

    st = AuditAppState(backend=svc)
    st.root_path = str(ws)
    st.output_dir = str(out)
    st.generate_pdf = False
    view = build_scan_view(_DummyPage(), st, file_picker=ft.FilePicker(), on_scan_completed=lambda: None)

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

    run_btn = next(
        n for n in _walk(view) if isinstance(n, ft.FilledButton) and n.content == "Executar Auditoria Estática"
    )
    # Prevent spawning a live background worker thread in this layout-only unit test
    monkeypatch.setattr("frontend.flet_app.views.scan_view.threading.Thread.start", lambda self: None)
    run_btn.on_click(None)
    assert len(shown_dialogs) == 1
    dlg = shown_dialogs[0]
    dlg_nodes = _walk(dlg)
    log_boxes = [
        n for n in dlg_nodes if isinstance(n, ft.Container) and getattr(n, "height", None) == 150
    ]
    assert len(log_boxes) == 1
    assert log_boxes[0].width == 480
    log_col = log_boxes[0].content
    assert isinstance(log_col, ft.Column)
    assert len(log_col.controls) >= 1
    assert log_col.auto_scroll is True
