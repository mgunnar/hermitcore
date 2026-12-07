"""Tests for Wave C — Multi-language i18n engine (`pt-BR` / `en-US`), GUI live switching, CLI `--lang`, HTML, and Agent Tasks."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import flet as ft
import pytest

from frontend.flet_app.app import create_flet_app
from frontend.flet_app.state import AuditAppState
from frontend.flet_app.views.results_view import build_results_view
from hermitcore.cli import EXIT_OK, main as cli_main
from hermitcore.i18n import (
    DEFAULT_LOCALE,
    get_locale,
    get_locale_bundle,
    list_locales,
    normalize_locale,
    set_locale,
    t,
)
from hermitcore.service import AuditBackendService, ScanRequest
from hermitcore.session_log import reset_active_session


def _walk_controls(root: Any) -> list[Any]:
    out: list[Any] = []
    stack: list[Any] = [root]
    seen: set[int] = set()
    while stack:
        node = stack.pop()
        if node is None or id(node) in seen:
            continue
        seen.add(id(node))
        out.append(node)
        for attr in ("content", "title", "subtitle", "leading", "trailing"):
            child = getattr(node, attr, None)
            if child is not None:
                stack.append(child)
        for attr in ("controls", "tabs", "actions", "items", "destinations"):
            children = getattr(node, attr, None)
            if isinstance(children, (list, tuple)):
                stack.extend(children)
    return out


def test_i18n_catalog_key_parity_normalization_and_fallback() -> None:
    try:
        locales = list_locales()
        ids = [l["id"] for l in locales]
        assert ids[0] == "pt-BR"
        assert "en-US" in ids

        pt_bundle = get_locale_bundle("pt-BR")
        en_bundle = get_locale_bundle("en-US")
        assert set(pt_bundle.keys()) == set(en_bundle.keys())
        assert len(pt_bundle) >= 50

        assert normalize_locale("en") == "en-US"
        assert normalize_locale("en_us") == "en-US"
        assert normalize_locale("english") == "en-US"
        assert normalize_locale("pt_br") == "pt-BR"
        assert normalize_locale("invalid-locale-xyz") == DEFAULT_LOCALE
        assert normalize_locale(None) == DEFAULT_LOCALE

        assert t("nav.settings", locale="pt-BR") == "Config."
        assert t("nav.settings", locale="en-US") == "Settings"
        assert t("results.tab.code", locale="en-US", count=7) == "Files & Code (7)"
        assert t("nonexistent.key", default="Fallback Text") == "Fallback Text"
    finally:
        set_locale(DEFAULT_LOCALE)


def test_i18n_persistence_cli_html_and_english_agent_tasks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "i18n_home"))
    reset_active_session()
    try:
        ws = tmp_path / "en_ws"
        out = tmp_path / "en_out"
        ws.mkdir()
        (ws / "sample.cpp").write_text(
            "#include <memory>\nvoid f() { std::auto_ptr<int> p(new int(1)); }\n",
            encoding="utf-8",
        )

        # 1. CLI scan with --lang en-US generates English HTML + English agent_tasks prompts
        rc = cli_main(["scan", str(ws), "-o", str(out), "--lang", "en-US", "--quiet"])
        assert rc == EXIT_OK

        run_dirs = [p for p in out.rglob("analysis-*") if p.is_dir()]
        assert len(run_dirs) == 1
        run_dir = run_dirs[0]

        meta = json.loads((run_dir / "metadata" / "audit_metadata.json").read_text(encoding="utf-8"))
        assert meta["report_language"] == "en-US"

        html = (run_dir / "html" / "audit_report.html").read_text(encoding="utf-8")
        assert '<html lang="en-US">' in html
        assert '"report_language":"en-US"' in html or '"report_language": "en-US"' in html
        assert "http://" not in html and "https://" not in html
        scripts = re.findall(r"<script>(.*?)</script>", html, re.DOTALL)
        assert len(scripts) == 1
        node_exe = shutil.which("node")
        if node_exe:
            js_tmp = tmp_path / "check_i18n_html.js"
            js_tmp.write_text(scripts[0], encoding="utf-8")
            proc = subprocess.run([node_exe, "--check", str(js_tmp)], capture_output=True, text=True, check=False)
            assert proc.returncode == 0, f"Inline HTML JS SyntaxError:\n{proc.stderr}"

        at_mds = [p for p in (run_dir / "agent_tasks").glob("*.md") if p.name != "README.md"]
        assert at_mds
        first_prompt = at_mds[0].read_text(encoding="utf-8")
        assert "## 1. Execution Metadata" in first_prompt
        assert "## 2. Objective & Mandatory Guardrails" in first_prompt
        assert "Closed scope" in first_prompt

        # 2. Preferences persistence & invalid fallback
        prefs_file = tmp_path / "i18n_home" / "preferences.json"
        prefs_file.parent.mkdir(parents=True, exist_ok=True)
        prefs_file.write_text(json.dumps({"ui_language": "xx-INVALID"}), encoding="utf-8")
        backend = AuditBackendService()
        assert backend.get_workspace_preferences().ui_language == "pt-BR"

        # 3. Live GUI language switch (pt-BR -> en-US) without restarting
        class _FakeWindow:
            width = 0
            height = 0

        class _FakePage:
            def __init__(self) -> None:
                self.title = ""
                self.theme_mode = None
                self.bgcolor = None
                self.padding = None
                self.window = _FakeWindow()
                self.services: list[Any] = []
                self.controls: list[Any] = []
                self.on_error: Any = None

            def add(self, *ctrls: Any) -> None:
                self.controls.extend(ctrls)

            def update(self) -> None:
                return None

        page = _FakePage()
        app_entry = create_flet_app(backend=backend)
        app_entry(page)

        rail = next(n for n in _walk_controls(page.controls[0]) if isinstance(n, ft.NavigationRail))
        assert [d.label for d in rail.destinations] == ["Auditoria", "Resultados", "Progresso", "Config."]

        # Navigate to Settings (index 3) and change Active Language dropdown to en-US
        class _RailEvt:
            control = rail

        rail.selected_index = 3
        rail.on_change(_RailEvt())

        lang_dd = next(
            n for n in _walk_controls(page.controls[0]) if isinstance(n, ft.Dropdown) and getattr(n, "label", "") == "Idioma Ativo"
        )
        lang_dd.value = "en-US"

        class _DdEvt:
            control = lang_dd

        lang_dd.on_select(_DdEvt())
        assert get_locale() == "en-US"
        assert [d.label for d in rail.destinations] == ["Audit", "Results", "Progress", "Settings"]
        assert "Static Audit Platform" in page.title
        assert backend.get_workspace_preferences().ui_language == "en-US"

        # ResultsView also renders English tab headers under en-US
        state = AuditAppState(backend=backend)
        state.load_audit(str(run_dir))
        rv = build_results_view(page, state, file_picker=ft.FilePicker(), on_reload=lambda: None)
        tab_labels = [str(tb.label) for tb in _walk_controls(rv) if isinstance(tb, ft.Tab)]
        assert "Stack & Components" in tab_labels
        assert any(lbl.startswith("Files & Code") for lbl in tab_labels)
        assert any(lbl.startswith("Tasks & Hours") for lbl in tab_labels)
        assert any(lbl.startswith("Quality") for lbl in tab_labels)
        assert any(lbl.startswith("Security CWE") for lbl in tab_labels)
    finally:
        set_locale(DEFAULT_LOCALE)
