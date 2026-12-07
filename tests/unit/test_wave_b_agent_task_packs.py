"""Tests for Wave B — AI Agent Task Packs (`agent_tasks/`), parallelism graph, CLI, privacy anonymization, GUI, and HTML."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import flet as ft
import pytest

from frontend.flet_app.state import AuditAppState
from frontend.flet_app.views.results_view import build_results_view
from hermitcore.cli import EXIT_OK, main as cli_main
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
        for attr in ("controls", "tabs", "actions", "items"):
            children = getattr(node, attr, None)
            if isinstance(children, (list, tuple)):
                stack.extend(children)
    return out


class _DummyPage:
    def __init__(self) -> None:
        self.updates = 0
        self.dialogs: list[Any] = []
        self.services: list[Any] = []

    def update(self) -> None:
        self.updates += 1

    def show_dialog(self, dlg: Any) -> None:
        self.dialogs.append(dlg)

    def pop_dialog(self) -> None:
        if self.dialogs:
            self.dialogs.pop()

    def run_task(self, _coro_fn: Any, *_args: Any, **_kwargs: Any) -> None:
        return None


def test_wave_b_agent_task_packs_modes_parallelism_patches_cli_gui_and_html(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "wave_b_home"))
    reset_active_session()

    ws = tmp_path / "agent_pack_ws"
    out = tmp_path / "agent_pack_out"
    ws.mkdir()

    # File A: C++17 auto_ptr (generates mechanical patch!) + MISRA exit()
    (ws / "alpha.cpp").write_text(
        "#include <memory>\n"
        "#include <cstdlib>\n"
        "void f() {\n"
        "    std::auto_ptr<int> p(new int(1));\n"
        "    if (!p.get()) exit(1);\n"
        "}\n",
        encoding="utf-8",
    )
    # File B: independent file with register keyword + C++20 result_of
    (ws / "beta.cpp").write_text(
        "#include <type_traits>\n"
        "template<typename F>\n"
        "using OldR = std::result_of<F()>::type;\n"
        "int g() {\n"
        "    register int x = 42;\n"
        "    return x;\n"
        "}\n",
        encoding="utf-8",
    )

    backend = AuditBackendService()
    job = backend.run_scan(
        ScanRequest(
            root_path=str(ws),
            output_dir=str(out),
            source_language="cpp",
            target_standard="c++23",
            misra_profile="all",
            generate_pdf=False,
        )
    )
    assert job.success is True
    run_dir = Path(job.run_dir)

    # 1. Pipeline automatically emitted agent_tasks/ (mode=roadmap)
    at_dir = run_dir / "agent_tasks"
    assert (at_dir / "index.json").is_file()
    assert (at_dir / "agent_tasks_bundle.json").is_file()
    assert (at_dir / "README.md").is_file()
    idx_data = json.loads((at_dir / "index.json").read_text(encoding="utf-8"))
    assert idx_data["mode"] == "roadmap"
    assert idx_data["total_tasks"] >= 1
    assert any((at_dir / t["filename"]).is_file() for t in idx_data["tasks"])

    # 2. Export in `file` mode -> 100% parallel-safe with disjoint owned_files + embedded .diff patch on alpha.cpp
    file_pack = backend.export_agent_tasks(str(run_dir), mode="file")
    assert file_pack.mode == "file"
    assert file_pack.total_tasks == 2
    assert file_pack.parallel_safe_count == 2
    assert all(t.parallel_safe and not t.conflicts_with and len(t.owned_files) == 1 for t in file_pack.tasks)
    alpha_task = next(t for t in file_pack.tasks if "alpha.cpp" in t.owned_files)
    assert alpha_task.has_suggested_patch is True
    assert "```diff" in alpha_task.prompt_markdown
    assert "std::unique_ptr" in alpha_task.prompt_markdown
    assert "Escopo fechado" in alpha_task.prompt_markdown

    # 3. Export in `rule` mode -> one prompt per triggered rule
    rule_pack = backend.export_agent_tasks(str(run_dir), mode="rule")
    assert rule_pack.mode == "rule"
    assert any(t.task_id == "RULE-CPP-AUTO-PTR" for t in rule_pack.tasks)

    # 4. CLI `export-agent-tasks` works cleanly
    rc = cli_main(["export-agent-tasks", str(run_dir), "--mode", "roadmap"])
    assert rc == EXIT_OK

    # 5. GUI Tarefas & Horas tab renders Agent Pack card, exports `file` mode, and opens Prompt dialog
    state = AuditAppState(backend=backend)
    state.load_audit(str(run_dir))
    page = _DummyPage()
    rv = build_results_view(page, state, file_picker=ft.FilePicker(), on_reload=lambda: None)
    tabs_ctrl = next(n for n in _walk_controls(rv) if isinstance(n, ft.Tabs))

    class _TabEvt:
        control = tabs_ctrl
        data = "3"

    tabs_ctrl.selected_index = 3
    tabs_ctrl.on_change(_TabEvt())

    tasks_texts = [str(t.value) for t in _walk_controls(rv) if isinstance(t, ft.Text)]
    assert any("Pacote de Tarefas para Agentes de IA" in txt for txt in tasks_texts)

    # Switch dropdown to "file" and click Exportar Pacote
    mode_dd = next(
        n for n in _walk_controls(rv) if isinstance(n, ft.Dropdown) and getattr(n, "label", "") == "Granularidade para Agentes"
    )
    mode_dd.value = "file"

    class _DdEvt:
        control = mode_dd

    mode_dd.on_select(_DdEvt())
    export_btn = next(
        n
        for n in _walk_controls(rv)
        if isinstance(n, ft.FilledButton) and "Exportar Pacote" in str(getattr(n, "content", ""))
    )
    export_btn.on_click(None)
    assert state.active_audit is not None
    assert state.active_audit.agent_tasks_pack is not None
    assert state.active_audit.agent_tasks_pack.mode == "file"

    # Click a "Prompt p/ IA" button -> opens AlertDialog with selectable markdown prompt
    prompt_btn = next(
        n
        for n in _walk_controls(rv)
        if isinstance(n, ft.OutlinedButton) and str(getattr(n, "content", "")) == "Prompt p/ IA"
    )
    prompt_btn.on_click(None)
    assert len(page.dialogs) == 1
    dlg_texts = [str(t.value) for t in _walk_controls(page.dialogs[-1]) if isinstance(t, ft.Text)]
    assert any("# Agent Task:" in txt for txt in dlg_texts)

    # 6. HTML report embeds agent_tasks + Copiar Prompt button + zero external URLs + valid JS
    html_path = Path(backend.export_html(str(run_dir)))
    html = html_path.read_text(encoding="utf-8")
    assert "Pacote de Tarefas para Agentes de IA" in html
    assert "Copiar Prompt p/ IA" in html
    assert "http://" not in html and "https://" not in html

    scripts = re.findall(r"<script>(.*?)</script>", html, re.DOTALL)
    assert len(scripts) == 1
    node_exe = shutil.which("node")
    if node_exe:
        js_tmp = tmp_path / "check_wave_b.js"
        js_tmp.write_text(scripts[0], encoding="utf-8")
        proc = subprocess.run([node_exe, "--check", str(js_tmp)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"Inline HTML JS SyntaxError:\n{proc.stderr}"


def test_wave_b_agent_task_pack_respects_anonymize_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "anon_home"))
    reset_active_session()

    secret_folder = "SuperSecretCorpRepo_9912"
    ws = tmp_path / secret_folder
    out = tmp_path / "anon_out"
    ws.mkdir()
    (ws / "mod.cpp").write_text(
        "#include <memory>\nvoid f() { std::auto_ptr<int> p(new int(1)); }\n",
        encoding="utf-8",
    )

    backend = AuditBackendService()
    job = backend.run_scan(
        ScanRequest(
            root_path=str(ws),
            output_dir=str(out),
            anonymize_paths=True,
            generate_pdf=False,
        )
    )
    assert job.success is True
    at_dir = Path(job.run_dir) / "agent_tasks"
    for fpath in at_dir.iterdir():
        txt = fpath.read_text(encoding="utf-8")
        assert secret_folder not in txt, f"Root folder leaked in {fpath.name}"
