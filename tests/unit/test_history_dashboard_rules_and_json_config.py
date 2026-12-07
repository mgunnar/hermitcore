"""Tests for accurate history & overview trend chart, safe rule editor, auto-saved paths, and JSON export/import."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from frontend.flet_app.state import AuditAppState
from hermitcore.service import AuditBackendService, ScanRequest


def test_history_precision_and_overview_trend_chart_in_html_and_markdown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "home_hist"))
    ws = tmp_path / "MeuProjetoCpp"
    out = tmp_path / "audit_history_out"
    ws.mkdir()
    src = ws / "engine.cpp"
    src.write_text(
        "#include <memory>\n"
        "#include <cstdlib>\n"
        "int calc(const char* s) {\n"
        "    std::auto_ptr<int> p(new int(atoi(s)));\n"
        "    return *p;\n"
        "}\n",
        encoding="utf-8",
    )

    svc = AuditBackendService()
    req = ScanRequest(root_path=str(ws), output_dir=str(out), generate_pdf=False)

    # Run 1 (baseline)
    j1 = svc.run_scan(req)
    assert j1.success is True

    # Fix auto_ptr -> unique_ptr so Run 2 improves!
    src.write_text(
        "#include <memory>\n"
        "#include <cstdlib>\n"
        "int calc(const char* s) {\n"
        "    auto p = std::make_unique<int>(atoi(s));\n"
        "    return *p;\n"
        "}\n",
        encoding="utf-8",
    )
    j2 = svc.run_scan(req)
    assert j2.success is True
    assert j2.findings_total < j1.findings_total

    # Accurate history metadata (project name, formatted date, severities, improved status)
    runs = svc.list_history(str(out))
    assert len(runs) == 2
    assert runs[0].project_name == "MeuProjetoCpp"
    assert "/" in runs[0].date_label and ":" in runs[0].date_label

    prog = svc.get_project_progress(str(out))
    assert prog.project_name == "MeuProjetoCpp"
    assert len(prog.timeline) == 2
    assert prog.timeline[0].trend_status == "baseline"
    assert prog.timeline[1].trend_status == "improved"
    assert prog.timeline[1].delta_vs_previous < 0

    # HTML report opens on Overview Dashboard with inline SVG trend chart & history payload
    html_text = (Path(j2.run_dir) / "html" / "audit_report.html").read_text(encoding="utf-8")
    assert 'id="panel-overview"' in html_text
    assert "<svg viewBox=" in html_text
    assert "http://" not in html_text and "https://" not in html_text

    m = re.search(r'<script id="audit-data" type="application/json">(.*?)</script>', html_text, re.DOTALL)
    assert m is not None
    payload = json.loads(m.group(1))
    assert payload["meta"]["project_name"] == "MeuProjetoCpp"
    assert len(payload["history"]) == 2
    assert payload["history"][-1]["trend_status"] == "improved"
    assert payload["history"][-1]["delta_vs_previous"] < 0

    # Markdown Executive Summary records Project Name, Date, and Evolution table
    exec_md = (Path(j2.run_dir) / "00_executive_summary.md").read_text(encoding="utf-8")
    assert "MeuProjetoCpp" in exec_md
    assert "Histórico e Evolução das Execuções" in exec_md
    assert "Melhorou" in exec_md


def test_safe_rule_editor_overrides_custom_rules_and_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "home_rules"))
    ws = tmp_path / "rules_ws"
    out = tmp_path / "rules_out"
    ws.mkdir()
    (ws / "sample.cpp").write_text(
        "#include <memory>\n"
        "void f() {\n"
        "    std::auto_ptr<int> p(new int(1));\n"
        "    ForbiddenLegacyCall(42);\n"
        "}\n",
        encoding="utf-8",
    )

    svc = AuditBackendService()
    state = AuditAppState(backend=svc)
    all_rules = state.list_rules()
    assert any(r.rule_id == "CPP-AUTO-PTR" and r.origin == "Linguagem C++" for r in all_rules)

    # 1. Invalid regex in custom rule is safely rejected
    ok_bad, msg_bad, _ = state.save_custom_rule(
        {"rule_id": "BAD-RX", "title": "Regex quebrada", "pattern": "[unclosed(", "severity": "High"}
    )
    assert ok_bad is False
    assert "Regex" in msg_bad

    # 2. Valid custom rule is saved cleanly
    ok_good, _msg, rules_after = state.save_custom_rule(
        {
            "rule_id": "NO-FORBIDDEN-API",
            "title": "Proibir ForbiddenLegacyCall no módulo",
            "pattern": r"\bForbiddenLegacyCall\s*\(",
            "severity": "Critical",
            "why_problem": "API interna descontinuada pela equipe.",
            "recommendation": "Usar ModernSafeCall().",
        }
    )
    assert ok_good is True
    assert any(r.rule_id == "CUSTOM-NO-FORBIDDEN-API" and r.is_custom for r in rules_after)

    # 3. Customize built-in rule: rename & elevate severity to Critical
    ok_ov, _, _ = state.save_rule_override(
        "CPP-AUTO-PTR",
        enabled=True,
        severity_override="Critical",
        display_name="[Prioridade Time] Eliminar std::auto_ptr",
        justification="Bloqueador para upgrade C++17 no Q1",
    )
    assert ok_ov is True

    state.root_path = str(ws)
    state.output_dir = str(out)
    state.generate_pdf = False
    job = state.execute_scan()
    assert job.success is True
    detail = svc.load_audit_detail(job.run_dir)
    by_rid = {f.rule_id: f for f in detail.findings}
    assert "CPP-AUTO-PTR" in by_rid
    assert by_rid["CPP-AUTO-PTR"].severity == "Critical"
    assert by_rid["CPP-AUTO-PTR"].title == "[Prioridade Time] Eliminar std::auto_ptr"
    assert "CUSTOM-NO-FORBIDDEN-API" in by_rid
    assert by_rid["CUSTOM-NO-FORBIDDEN-API"].severity == "Critical"

    # 4. Disable CPP-AUTO-PTR -> no longer emitted in subsequent scan
    state.save_rule_override("CPP-AUTO-PTR", enabled=False, justification="Temporariamente ignorada")
    job2 = state.execute_scan()
    detail2 = svc.load_audit_detail(job2.run_dir)
    assert "CPP-AUTO-PTR" not in {f.rule_id for f in detail2.findings}


def test_auto_persisted_paths_unified_json_export_import_and_settings_ui(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "home_json"))
    svc = AuditBackendService()
    st = AuditAppState(backend=svc)
    st.root_path = str(tmp_path / "proj_a")
    st.output_dir = str(tmp_path / "out_a")
    st.history_dir = str(tmp_path / "out_a")
    st.config_path = str(tmp_path / "custom.toml")
    st.theme_mode = "light"
    st.save_app_settings()
    st.save_rule_override("CPP-REGISTER-KEYWORD", enabled=False, justification="Ignorado")

    # Re-opening the app restores ALL folder paths automatically!
    reopened = AuditAppState(backend=svc)
    assert reopened.root_path == str(tmp_path / "proj_a")
    assert reopened.output_dir == str(tmp_path / "out_a")
    assert reopened.history_dir == str(tmp_path / "out_a")
    assert reopened.config_path == str(tmp_path / "custom.toml")
    assert "CPP-REGISTER-KEYWORD" in reopened.rule_overrides

    # Export unified JSON -> wipe home -> Import JSON restores everything!
    export_file = tmp_path / "exported_config.json"
    exported_path = reopened.export_settings_json(str(export_file))
    assert Path(exported_path).is_file()
    raw = json.loads(Path(exported_path).read_text(encoding="utf-8"))
    assert raw["schema_version"] == "2.0"
    assert raw["last_root_path"] == str(tmp_path / "proj_a")
    assert "CPP-REGISTER-KEYWORD" in raw["rule_overrides"]

    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "brand_new_machine"))
    fresh_state = AuditAppState(backend=svc)
    assert fresh_state.root_path == ""
    fresh_state.import_settings_json(str(export_file))
    assert fresh_state.root_path == str(tmp_path / "proj_a")
    assert fresh_state.output_dir == str(tmp_path / "out_a")
    assert fresh_state.theme_mode == "light"
    assert "CPP-REGISTER-KEYWORD" in fresh_state.rule_overrides

    # Flet 1.1.4 smoke test on 3-tab settings_view (zero sliding TabBarView!)
    import flet as ft
    from frontend.flet_app.views.settings_view import build_settings_view

    class _DummyPage:
        def update(self) -> None:
            pass

        def show_dialog(self, d: object) -> None:
            pass

        def pop_dialog(self) -> None:
            pass

    sv = build_settings_view(_DummyPage(), fresh_state, file_picker=ft.FilePicker(), on_theme_changed=lambda _: None)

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

    nodes0 = _walk(sv)
    assert not any(isinstance(n, ft.TabBarView) for n in nodes0)
    assert any(
        isinstance(n, ft.OutlinedButton) and isinstance(n.content, str) and "Exportar" in n.content
        for n in nodes0
    )

    # Switch to Tab 1 (Plugins & Linguagens) and Tab 2 (Editor Seguro de Regras)
    tabs_ctrl = next(n for n in nodes0 if isinstance(n, ft.Tabs))

    class _Evt1:
        control = tabs_ctrl
        data = "1"

    tabs_ctrl.selected_index = 1
    tabs_ctrl.on_change(_Evt1())
    nodes1 = _walk(sv)
    assert any(
        isinstance(n, ft.OutlinedButton) and isinstance(n.content, str) and "Detecção Automática" in n.content
        for n in nodes1
    )

    class _Evt2:
        control = tabs_ctrl
        data = "2"

    tabs_ctrl.selected_index = 2
    tabs_ctrl.on_change(_Evt2())
    nodes2 = _walk(sv)
    assert any(isinstance(n, ft.FilledButton) and isinstance(n.content, str) and "Nova Regra" in n.content for n in nodes2)

    class _Evt3:
        control = tabs_ctrl
        data = "3"

    tabs_ctrl.selected_index = 3
    tabs_ctrl.on_change(_Evt3())
    nodes3 = _walk(sv)
    assert any(
        isinstance(n, ft.FilledButton) and isinstance(n.content, str) and "Verificar todas as fontes" in n.content
        for n in nodes3
    )
