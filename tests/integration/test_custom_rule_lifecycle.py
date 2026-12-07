"""Integration tests for custom rule lifecycle (add -> edit -> audit), Flet 1.1.4 kwarg safety,
Markdown report viewport ergonomics, and Findings highlight + scroll restoration.
"""
from __future__ import annotations

import ast
import asyncio
import inspect
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from hermitcore.service import AuditBackendService, ScanRequest


REPO_ROOT = Path(__file__).resolve().parents[2]
WEBSERV_TARGET = Path(r"C:\dev\target\Webserv")


def _build_mini_webserv_fixture(root: Path) -> Path:
    proj = root / "mini_webserv"
    (proj / "incs").mkdir(parents=True, exist_ok=True)
    (proj / "srcs").mkdir(parents=True, exist_ok=True)
    (proj / "incs" / "TCPListener.hpp").write_text(
        "#pragma once\n"
        "#define MAX_EVENTS 128\n"
        "class TCPListener {\n"
        "public:\n"
        "    void pollEvents();\n"
        "};\n",
        encoding="utf-8",
    )
    (proj / "srcs" / "TCPListener.cpp").write_text(
        '#include "TCPListener.hpp"\n'
        "void TCPListener::pollEvents() {\n"
        "    int limit = MAX_EVENTS;\n"
        "    (void)limit;\n"
        "}\n",
        encoding="utf-8",
    )
    return proj


def _run_scan_detail(backend: AuditBackendService, target_root: Path, out_dir: Path):
    job = backend.run_scan(
        ScanRequest(
            root_path=str(target_root),
            output_dir=str(out_dir),
            generate_pdf=False,
        )
    )
    assert job.success, f"Scan failed: {job.error_message}"
    return backend.load_audit_detail(job.run_dir)


def _run_rule_lifecycle_check(
    *,
    target_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    rule_id: str,
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "hc_home"))
    backend = AuditBackendService()

    # 1. Baseline audit: custom rule does not exist yet
    out_base = tmp_path / "out_base"
    res_base = _run_scan_detail(backend, target_root, out_base)
    assert all(f.rule_id != rule_id for f in res_base.findings)

    # 2. Add custom rule matching MAX_EVENTS with Low severity
    ok_add, msg_add, rules_after_add = backend.save_custom_rule(
        {
            "rule_id": rule_id,
            "title": "Macro MAX_EVENTS detectada (inicial)",
            "pattern": r"\bMAX_EVENTS\b",
            "severity": "Low",
            "applicable_extensions": ".c, .cpp, .h, .hpp",
            "why_problem": "Limite fixo de eventos via macro.",
            "recommendation": "Preferir constexpr ou configuracao dinamica.",
            "enabled": True,
        }
    )
    assert ok_add, msg_add
    added_entry = next(r for r in rules_after_add if r.rule_id == rule_id)
    assert added_entry.is_custom is True
    assert added_entry.effective_severity == "Low"

    out_add = tmp_path / "out_after_add"
    res_add = _run_scan_detail(backend, target_root, out_add)
    f_add = next((f for f in res_add.findings if f.rule_id == rule_id), None)
    assert f_add is not None, f"Custom rule {rule_id} did not trigger on {target_root}"
    assert f_add.severity == "Low"
    assert "Macro MAX_EVENTS detectada (inicial)" in f_add.title
    assert len(f_add.evidence) >= 1

    # 3. Edit custom rule: change title, severity (Low -> High), and regex (MAX_EVENTS -> TCPListener)
    ok_edit, msg_edit, rules_after_edit = backend.save_custom_rule(
        {
            "rule_id": rule_id,
            "title": "Classe TCPListener auditada (editada)",
            "pattern": r"\bTCPListener\b",
            "severity": "High",
            "applicable_extensions": ".c, .cpp, .h, .hpp",
            "why_problem": "Inspecao de socket listener customizada.",
            "recommendation": "Revisar ciclo de vida de descritores.",
            "justification": "Validacao de edicao em teste de integracao.",
            "enabled": True,
        }
    )
    assert ok_edit, msg_edit
    edited_entry = next(r for r in rules_after_edit if r.rule_id == rule_id)
    assert edited_entry.display_name == "Classe TCPListener auditada (editada)"
    assert edited_entry.effective_severity == "High"
    assert edited_entry.pattern == r"\bTCPListener\b"
    assert edited_entry.justification == "Validacao de edicao em teste de integracao."

    out_edit = tmp_path / "out_after_edit"
    res_edit = _run_scan_detail(backend, target_root, out_edit)
    f_edit = next((f for f in res_edit.findings if f.rule_id == rule_id), None)
    assert f_edit is not None
    assert f_edit.severity == "High"
    assert "Classe TCPListener auditada (editada)" in f_edit.title
    assert any("TCPListener" in (ev.snippet or "") for ev in f_edit.evidence)

    # 4. Edit via save_rule_override: disable the rule and confirm it stops triggering
    ok_dis, msg_dis, _ = backend.save_rule_override(
        rule_id,
        enabled=False,
        severity_override="High",
        display_name="Classe TCPListener auditada (editada)",
        justification="Desativada temporariamente.",
    )
    assert ok_dis, msg_dis

    out_dis = tmp_path / "out_after_disable"
    res_dis = _run_scan_detail(backend, target_root, out_dis)
    assert all(f.rule_id != rule_id for f in res_dis.findings)


def test_custom_rule_lifecycle_on_small_cpp_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Always-run integration test: add -> audit -> edit -> audit -> disable -> audit."""
    proj = _build_mini_webserv_fixture(tmp_path)
    _run_rule_lifecycle_check(
        target_root=proj,
        tmp_path=tmp_path,
        monkeypatch=monkeypatch,
        rule_id="CUSTOM-FIXTURE-LISTENER",
    )


@pytest.mark.skipif(
    not WEBSERV_TARGET.is_dir(),
    reason=r"Local target project C:\dev\target\Webserv is not present on this machine.",
)
def test_custom_rule_lifecycle_on_real_target_webserv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Real-world integration test against C:\\dev\\target\\Webserv (strictly read-only)."""
    before_files = sorted(str(p) for p in WEBSERV_TARGET.rglob("*") if p.is_file())
    _run_rule_lifecycle_check(
        target_root=WEBSERV_TARGET,
        tmp_path=tmp_path,
        monkeypatch=monkeypatch,
        rule_id="CUSTOM-WEBSERV-LISTENER",
    )
    after_files = sorted(str(p) for p in WEBSERV_TARGET.rglob("*") if p.is_file())
    assert after_files == before_files, "Read-only violation: target project files changed!"


def test_flet_all_controls_use_valid_flet_1_1_kwargs() -> None:
    """AST guard preventing Flet 0.x deprecated kwargs (like helper_text=) anywhere in frontend/flet_app."""
    flet = pytest.importorskip("flet")
    flet_root = REPO_ROOT / "frontend" / "flet_app"
    invalid_calls: list[str] = []
    for py_file in sorted(flet_root.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "ft"
            ):
                cls = getattr(flet, node.func.attr, None)
                if isinstance(cls, type):
                    sig = inspect.signature(cls.__init__)
                    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
                        continue
                    valid_params = set(sig.parameters.keys())
                    for kw in node.keywords:
                        if kw.arg and kw.arg not in valid_params:
                            rel = py_file.relative_to(REPO_ROOT)
                            invalid_calls.append(f"{rel}:{node.lineno} ft.{node.func.attr}({kw.arg}=...)")
    assert not invalid_calls, "Invalid Flet constructor kwargs detected:\n" + "\n".join(invalid_calls)


def _walk_controls(root) -> list:
    out = []
    stack = [root]
    seen = set()
    while stack:
        c = stack.pop()
        if c is None or id(c) in seen:
            continue
        seen.add(id(c))
        out.append(c)
        for attr in ("content", "leading", "trailing", "title", "subtitle"):
            child = getattr(c, attr, None)
            if child is not None:
                stack.append(child)
        for attr in ("controls", "tabs", "actions"):
            seq = getattr(c, attr, None)
            if isinstance(seq, (list, tuple)):
                stack.extend(seq)
    return out


class _DummyPage:
    def __init__(self) -> None:
        self.dialogs: list = []
        self.services: list = []
        self.overlay: list = []
        self.tasks: list = []
        self.theme_mode = None
        self.bgcolor = None

    def show_dialog(self, dlg) -> None:
        self.dialogs.append(dlg)

    def pop_dialog(self) -> None:
        if self.dialogs:
            self.dialogs.pop()

    def update(self) -> None:
        pass

    def run_task(self, coro_fn, *args, **kwargs) -> None:
        self.tasks.append((coro_fn, args, kwargs))


def test_flet_settings_edit_rule_dialog_opens_and_saves_without_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression test for bug 0: clicking Editar on built-in and custom rules opens valid AlertDialog."""
    ft = pytest.importorskip("flet")
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "hc_home"))

    import sys
    flet_dir = str(REPO_ROOT / "frontend")
    if flet_dir not in sys.path:
        sys.path.insert(0, flet_dir)

    from flet_app.state import AuditAppState
    from flet_app.views.settings_view import build_settings_view

    page = _DummyPage()
    state = AuditAppState(AuditBackendService())
    ok, _, _ = state.save_custom_rule(
        {
            "rule_id": "CUSTOM-UI-TEST",
            "title": "Regra UI Inicial",
            "pattern": r"\bMAX_EVENTS\b",
            "severity": "Low",
            "applicable_extensions": ".cpp,.hpp",
            "why_problem": "Teste UI",
            "recommendation": "Ajustar",
            "enabled": True,
        }
    )
    assert ok

    view = build_settings_view(page, state, file_picker=ft.FilePicker(), on_theme_changed=lambda _m: None)
    all_ctrls = _walk_controls(view)
    tabs_ctrl = next(c for c in all_ctrls if isinstance(c, ft.Tabs))
    # Switch to tab 2 ("Editor Seguro de Regras")
    tabs_ctrl.on_change(SimpleNamespace(control=SimpleNamespace(selected_index=2), data="2"))

    rules_ctrls = _walk_controls(view)
    edit_btns = [
        c
        for c in rules_ctrls
        if isinstance(c, ft.OutlinedButton) and str(getattr(c, "content", "")) == "Editar"
    ]
    assert edit_btns, "Expected Editar buttons in Rules tab"

    # Click Editar on a built-in rule -> must open dialog cleanly without helper_text TypeError
    builtin_btn = None
    custom_btn = None
    for c in rules_ctrls:
        if isinstance(c, ft.Container) and isinstance(getattr(c, "content", None), ft.Row):
            sub = _walk_controls(c)
            texts = " ".join(str(getattr(t, "value", "")) for t in sub if isinstance(t, ft.Text))
            btn = next(
                (b for b in sub if isinstance(b, ft.OutlinedButton) and str(getattr(b, "content", "")) == "Editar"),
                None,
            )
            if btn is None:
                continue
            if "CUSTOM-UI-TEST" in texts:
                custom_btn = btn
            elif builtin_btn is None:
                builtin_btn = btn

    assert builtin_btn is not None and custom_btn is not None

    builtin_btn.on_click(None)
    assert len(page.dialogs) == 1
    dlg_builtin = page.dialogs[-1]
    assert isinstance(dlg_builtin, ft.AlertDialog)
    page.pop_dialog()

    # Click Editar on CUSTOM-UI-TEST -> must expose regex field and save updated severity/title
    custom_btn.on_click(None)
    assert len(page.dialogs) == 1
    dlg_custom = page.dialogs[-1]
    dlg_ctrls = _walk_controls(dlg_custom.content)
    tfs = {getattr(c, "label", ""): c for c in dlg_ctrls if isinstance(c, ft.TextField)}
    dds = {getattr(c, "label", ""): c for c in dlg_ctrls if isinstance(c, ft.Dropdown)}
    assert "Nome de Identificação da Regra" in tfs
    assert "Padrão Regex (validado antes de salvar)" in tfs
    tfs["Nome de Identificação da Regra"].value = "Regra UI Editada"
    tfs["Padrão Regex (validado antes de salvar)"].value = r"\bTCPListener\b"
    dds["Severidade Efetiva"].value = "High"

    save_btn = next(
        a for a in dlg_custom.actions if isinstance(a, ft.FilledButton) and "Salvar" in str(a.content)
    )
    save_btn.on_click(None)

    reloaded = {r.rule_id: r for r in state.list_rules()}
    assert reloaded["CUSTOM-UI-TEST"].display_name == "Regra UI Editada"
    assert reloaded["CUSTOM-UI-TEST"].effective_severity == "High"
    assert reloaded["CUSTOM-UI-TEST"].pattern == r"\bTCPListener\b"


def test_flet_results_md_pdf_drawer_collapsed_and_findings_highlight_scroll_restore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression test for bugs 1 and 2:
    1. PDF links start collapsed in Unified Reports tab so Markdown viewer keeps full height.
    2. Findings list highlights selected item, sets ScrollKey, and restores exact scroll on <- Voltar.
    """
    ft = pytest.importorskip("flet")
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "hc_home"))

    import sys
    flet_dir = str(REPO_ROOT / "frontend")
    if flet_dir not in sys.path:
        sys.path.insert(0, flet_dir)

    from flet_app.state import AuditAppState
    from flet_app.theme import palette
    from flet_app.views.results_view import build_results_view

    proj = _build_mini_webserv_fixture(tmp_path)
    # Add extra rules so there are multiple findings with evidences
    backend = AuditBackendService()
    backend.save_custom_rule(
        {
            "rule_id": "CUSTOM-FINDING-ONE",
            "title": "Finding Um",
            "pattern": r"\bMAX_EVENTS\b",
            "severity": "High",
            "applicable_extensions": ".cpp,.hpp",
            "enabled": True,
        }
    )
    backend.save_custom_rule(
        {
            "rule_id": "CUSTOM-FINDING-TWO",
            "title": "Finding Dois",
            "pattern": r"\bTCPListener\b",
            "severity": "Medium",
            "applicable_extensions": ".cpp,.hpp",
            "enabled": True,
        }
    )
    out_dir = tmp_path / "audit_out"
    audit = _run_scan_detail(backend, proj, out_dir)
    # Simulate 9 PDF files already present so drawer collapse is tested under realistic load
    audit.pdf_files = [str(out_dir / f"0{i}_sample.pdf") for i in range(1, 10)]

    page = _DummyPage()
    state = AuditAppState(backend)
    state.active_audit = audit

    view = build_results_view(page, state, file_picker=ft.FilePicker(), on_reload=lambda: None)
    all_ctrls = _walk_controls(view)
    tabs_ctrl = next(c for c in all_ctrls if isinstance(c, ft.Tabs))

    # Locate Reports tab index and switch to it
    tab_bar = next(c for c in _walk_controls(tabs_ctrl) if isinstance(c, ft.TabBar))
    labels = [str(getattr(t, "label", "")) for t in tab_bar.tabs]
    reports_idx = next(i for i, lbl in enumerate(labels) if "Relatórios" in lbl)
    findings_idx = next(i for i, lbl in enumerate(labels) if "Findings" in lbl)

    # 1. Check Reports tab: PDF drawer starts collapsed (visible=False) and toggles open on click
    tabs_ctrl.on_change(SimpleNamespace(control=SimpleNamespace(selected_index=reports_idx), data=str(reports_idx)))
    rep_ctrls = _walk_controls(view)
    pdf_toggle = next(
        c for c in rep_ctrls if isinstance(c, ft.OutlinedButton) and "PDFs gerados (9)" in str(c.content)
    )
    pdf_drawers = [
        c for c in rep_ctrls if isinstance(c, ft.Container) and getattr(c, "height", None) == 170
    ]
    assert len(pdf_drawers) == 1
    assert pdf_drawers[0].visible is False
    pdf_toggle.on_click(None)
    assert pdf_drawers[0].visible is True
    pdf_toggle.on_click(None)
    assert pdf_drawers[0].visible is False

    # 2. Check Findings tab: select second finding -> highlight applied -> Ver no Codigo -> <- Voltar restores scroll_key
    tabs_ctrl.on_change(SimpleNamespace(control=SimpleNamespace(selected_index=findings_idx), data=str(findings_idx)))
    find_ctrls = _walk_controls(view)
    finding_cards = [
        c
        for c in find_ctrls
        if isinstance(c, ft.Container)
        and isinstance(getattr(c, "key", None), ft.ScrollKey)
        and str(c.key.value).startswith("finding-row-")
    ]
    assert len(finding_cards) >= 2
    p = palette()
    target_card = finding_cards[1]
    target_skey = target_card.key.value

    # Click second finding card
    target_card.on_click(None)
    assert target_card.bgcolor == p.selected_bg
    assert finding_cards[0].bgcolor == p.bg_surface

    # Click "Ver no Código" inside detail panel
    find_ctrls_after = _walk_controls(view)
    code_btns = [
        c for c in find_ctrls_after if isinstance(c, ft.OutlinedButton) and str(c.content) == "Ver no Código"
    ]
    assert code_btns, "Expected 'Ver no Código' button in finding detail"
    code_btns[0].on_click(None)

    # Now in Code Explorer -> locate "← Voltar para Findings" button
    code_ctrls = _walk_controls(view)
    back_btn = next(
        c for c in code_ctrls if isinstance(c, ft.FilledButton) and "Voltar para Findings" in str(c.content)
    )
    scroll_calls: list[str] = []

    # Intercept scroll_to on the findings ScrollColumn
    findings_col = next(
        c
        for c in find_ctrls
        if isinstance(c, ft.Column)
        and getattr(c, "controls", None)
        and target_card in c.controls
    )

    async def _fake_scroll_to(*, scroll_key=None, **_kw):
        scroll_calls.append(str(scroll_key))

    findings_col.scroll_to = _fake_scroll_to  # type: ignore[method-assign]
    page.tasks.clear()

    back_btn.on_click(None)
    assert tabs_ctrl.selected_index == findings_idx
    assert target_card.bgcolor == p.selected_bg
    assert page.tasks, "Expected async scroll_to task scheduled on <- Voltar"
    coro_fn, args, kwargs = page.tasks[-1]
    asyncio.run(coro_fn(*args, **kwargs))
    assert scroll_calls == [target_skey]
