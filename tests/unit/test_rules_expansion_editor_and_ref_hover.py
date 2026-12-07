"""Tests for expanded JSON rules, editable rule-text dialog, redundancy cleanup, and hover reference popups."""

from __future__ import annotations

from pathlib import Path

import flet as ft
import pytest

from frontend.flet_app.state import AuditAppState
from frontend.flet_app.views.results_view import build_results_view
from frontend.flet_app.views.settings_view import build_settings_view
from hermitcore.knowledge.references import verify_reference_catalog_integrity
from hermitcore.rules import get_rule_references, list_all_builtin_rules
from hermitcore.service import AuditBackendService, ScanRequest


def _walk_controls(ctrl: object) -> list[object]:
    out: list[object] = [ctrl]
    for attr in ("content", "title", "subtitle", "leading", "trailing"):
        child = getattr(ctrl, attr, None)
        if child is not None and not isinstance(child, (str, int, float, bool)):
            out.extend(_walk_controls(child))
    for attr in ("controls", "tabs", "actions"):
        items = getattr(ctrl, attr, None)
        if isinstance(items, list):
            for item in items:
                out.extend(_walk_controls(item))
    return out


class _DummyPage:
    def __init__(self) -> None:
        self.dialogs: list[object] = []
        self.pop_count = 0

    def update(self) -> None:
        pass

    def show_dialog(self, d: object) -> None:
        self.dialogs.append(d)

    def pop_dialog(self) -> None:
        self.pop_count += 1
        if self.dialogs:
            self.dialogs.pop()

    def run_task(self, _coro_fn: object, *_a: object, **_kw: object) -> None:
        pass

    def run_thread(self, _fn: object, *_a: object, **_kw: object) -> None:
        pass


def test_expanded_rules_catalog_detects_new_cpp_c_and_misra_cert_patterns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "hc_home"))

    all_rules = list_all_builtin_rules()
    assert len(all_rules) >= 156

    ok, errs = verify_reference_catalog_integrity()
    assert ok is True and errs == []

    ws = tmp_path / "rules_ws"
    out = tmp_path / "rules_out"
    ws.mkdir()

    (ws / "modern_issues.cpp").write_text(
        "#include <stdexcept>\n"
        "#include <utility>\n"
        "#include <thread>\n"
        "#include <cstdlib>\n"
        "#include <cstring>\n"
        "using namespace std::rel_ops;\n"
        "const char* api_key = \"sk-secret-999999\";\n"
        "struct Worker {\n"
        "    void fail() {\n"
        "        try {\n"
        "            throw new std::runtime_error(\"boom\");\n"
        "        } catch (std::exception e) {\n"
        "        }\n"
        "        try { } catch (...) {}\n"
        "    }\n"
        "    void destroy(void* raw) {\n"
        "        delete static_cast<void*>(raw);\n"
        "        delete this;\n"
        "    }\n"
        "    void run() {\n"
        "        std::thread t([](){});\n"
        "        t.detach();\n"
        "        char* p = (char*)malloc(64);\n"
        "        char secret_token[32];\n"
        "        memset(secret_token, 0, sizeof(secret_token));\n"
        "        free(p);\n"
        "    }\n"
        "};\n",
        encoding="utf-8",
    )

    (ws / "legacy_c.c").write_text(
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "void f(size_t n) {\n"
        "    char* buf = malloc(16);\n"
        "    buf = realloc(buf, n);\n"
        "    memset(buf, 16, 0);\n"
        "    const char* env = getenv(\"APP_MODE\");\n"
        "    (void)env;\n"
        "}\n",
        encoding="utf-8",
    )

    backend = AuditBackendService()
    job = backend.run_scan(
        ScanRequest(
            root_path=str(ws),
            output_dir=str(out),
            target_standard="c++23",
            generate_pdf=False,
        )
    )
    assert job.success is True
    detail = backend.load_audit_detail(job.run_dir)
    found_ids = {f.rule_id for f in detail.findings}

    expected_new_ids = {
        "CPP-THROW-RAW-POINTER",
        "CPP-CATCH-BY-VALUE",
        "CPP-EMPTY-CATCH-ALL",
        "CPP-DELETE-THIS",
        "CPP-VOID-PTR-DELETE",
        "CPP20-STD-REL-OPS",
        "CPP-THREAD-DETACH",
        "C-UNCHECKED-REALLOC-OVERWRITE",
        "C-MEMSET-SWAPPED-ARGS",
        "C-UNSAFE-GETENV-USAGE",
        "MISRA-CPP-21.6-C-ALLOC-IN-CPP",
        "ISO-CERT-INSECURE-MEMSET-ZEROIZE",
        "ISO-CERT-HARDCODED-CREDENTIAL",
    }
    missing = expected_new_ids - found_ids
    assert not missing, f"Expected new rules to trigger, missing: {missing}"


def test_builtin_rule_editor_puts_text_in_editable_boxes_and_removes_redundant_wording(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "editor_home"))
    backend = AuditBackendService()
    state = AuditAppState(backend=backend)
    page = _DummyPage()
    sv = build_settings_view(page, state, file_picker=ft.FilePicker(), on_theme_changed=lambda _: None)

    sv_nodes = _walk_controls(sv)
    tabs_ctrl = next(n for n in sv_nodes if isinstance(n, ft.Tabs))
    tab_bar = next(n for n in _walk_controls(tabs_ctrl) if isinstance(n, ft.TabBar))
    tab_labels = [str(t.label) for t in tab_bar.tabs]
    assert "Editor de Regras" in tab_labels
    assert all("Editor Seguro" not in lbl for lbl in tab_labels)

    class _TabEvt:
        control = tabs_ctrl
        data = "2"

    tabs_ctrl.selected_index = 2
    tabs_ctrl.on_change(_TabEvt())

    rules_nodes = _walk_controls(sv)
    edit_btn = next(
        n for n in rules_nodes if isinstance(n, ft.OutlinedButton) and str(n.content) == "Editar"
    )
    edit_btn.on_click(None)
    assert len(page.dialogs) == 1
    dlg = page.dialogs[-1]
    assert isinstance(dlg, ft.AlertDialog)

    # Save button must be concise ("Salvar"), without redundant "com Segurança"
    save_btn = next(a for a in dlg.actions if isinstance(a, ft.FilledButton))
    assert str(save_btn.content) == "Salvar"
    assert "Segurança" not in str(save_btn.content)

    tfs = {getattr(c, "label", ""): c for c in _walk_controls(dlg.content) if isinstance(c, ft.TextField)}
    assert "Nome de Identificação da Regra" in tfs
    assert tfs["Nome de Identificação da Regra"].multiline is True
    assert "Descrição / Por que isso é um problema?" in tfs
    assert "Recomendação de Correção" in tfs
    assert str(tfs["Descrição / Por que isso é um problema?"].value or "").strip() != ""

    # Edit rule text directly inside the box and save -> persists across reload
    edited_why = "Descrição customizada pelo time de arquitetura."
    edited_rec = "Seguir padrão interno de ABI do projeto."
    tfs["Descrição / Por que isso é um problema?"].value = edited_why
    tfs["Recomendação de Correção"].value = edited_rec
    save_btn.on_click(None)

    reloaded_state = AuditAppState(backend=AuditBackendService())
    modified_rules = [r for r in reloaded_state.list_rules() if r.why_problem == edited_why]
    assert len(modified_rules) == 1
    assert modified_rules[0].recommendation == edited_rec
    assert modified_rules[0].is_modified is True


def test_code_viewer_reference_hover_shows_example_and_closes_with_x_button(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "ref_hover_home"))

    # Reference resolution includes offline code examples
    refs_null = get_rule_references("CPP-MODERNIZATION-NULL")
    assert any(r["ref_id"] == "CPP-CG:R.1" and r.get("example") for r in refs_null)

    ws = tmp_path / "hover_ws"
    out = tmp_path / "hover_out"
    ws.mkdir()
    src_file = ws / "sample.cpp"
    src_file.write_text(
        "#include <cstddef>\n"
        "void f() {\n"
        "    int* p = new int(1);\n"
        "    if (p != NULL) delete p;\n"
        "}\n",
        encoding="utf-8",
    )

    backend = AuditBackendService()
    job = backend.run_scan(ScanRequest(root_path=str(ws), output_dir=str(out), generate_pdf=False))
    assert job.success is True

    state = AuditAppState(backend=backend)
    state.load_audit(job.run_dir)
    sf = state.open_source_file(str(src_file), line=4)
    assert sf is not None
    assert any(a.standard_ref and a.references for a in sf.annotations)
    assert any(
        r.get("example")
        for a in sf.annotations
        for r in a.references
        if isinstance(r, dict)
    )

    page = _DummyPage()
    rv = build_results_view(page, state, file_picker=ft.FilePicker(), on_reload=lambda: None)
    tabs_ctrl = next(n for n in _walk_controls(rv) if isinstance(n, ft.Tabs))

    class _TabEvt:
        control = tabs_ctrl
        data = "2"

    tabs_ctrl.selected_index = 2
    tabs_ctrl.on_change(_TabEvt())

    # Click `sample.cpp` in the left file tree to open the annotated code viewer
    file_item = next(
        n
        for n in _walk_controls(rv)
        if isinstance(n, ft.Container)
        and callable(getattr(n, "on_click", None))
        and any(isinstance(t, ft.Text) and "sample.cpp" in str(t.value or "") for t in _walk_controls(n))
    )
    file_item.on_click(None)

    rv_nodes = _walk_controls(rv)
    ref_trigger = next(
        n
        for n in rv_nodes
        if isinstance(n, ft.Container)
        and callable(getattr(n, "on_hover", None))
        and any(
            isinstance(t, ft.Text) and str(t.value or "").startswith("Referência:")
            for t in _walk_controls(n)
        )
    )
    ref_popup = next(
        n
        for n in rv_nodes
        if isinstance(n, ft.Container)
        and getattr(n, "shadow", None) is not None
        and any(
            isinstance(t, ft.Text) and str(t.value or "").startswith("Detalhes da Referência")
            for t in _walk_controls(n)
        )
    )
    assert ref_popup.visible is False

    # Hover enter opens the reference details card with example
    class _HoverEvt:
        def __init__(self, val: object) -> None:
            self.data = val

    ref_trigger.on_hover(_HoverEvt(True))
    assert ref_popup.visible is True
    popup_texts = [str(t.value) for t in _walk_controls(ref_popup) if isinstance(t, ft.Text)]
    assert "Exemplo" in popup_texts

    # Hover leave keeps the card open so user can inspect/copy and click 'X'
    ref_trigger.on_hover(_HoverEvt(False))
    assert ref_popup.visible is True

    # Clicking the 'X' close IconButton closes the card cleanly
    close_btn = next(
        n
        for n in _walk_controls(ref_popup)
        if isinstance(n, ft.IconButton) and "Fechar" in str(getattr(n, "tooltip", ""))
    )
    close_btn.on_click(None)
    assert ref_popup.visible is False
