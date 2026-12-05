"""Unit & integration tests for history.py and new CLI commands (history, compare, doctor, init-config, plugins)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hermitcore.cli import EXIT_OK, EXIT_USAGE_OR_CONFIG_ERROR, main
from hermitcore.history import (
    UserPreferences,
    compare_audits,
    format_comparison,
    format_run_table,
    list_audit_runs,
    list_report_files,
    load_preferences,
    read_report_text,
    run_environment_diagnostics,
    save_preferences,
    summarize_audit_dir,
    write_sample_config,
)


def test_history_preferences_and_sample_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "prefs_home"))
    prefs = load_preferences()
    assert prefs.recent_roots == []
    prefs.remember_root(str(tmp_path / "r1"))
    prefs.remember_root(str(tmp_path / "r2"))
    prefs.remember_root(str(tmp_path / "r1"))  # deduplicates & moves to front
    assert len(prefs.recent_roots) == 2
    prefs.remember_output(str(tmp_path / "out"))
    saved_path = save_preferences(prefs)
    assert saved_path.is_file()
    reloaded = load_preferences()
    assert reloaded.default_output == str(tmp_path / "out")

    cfg_target = tmp_path / "starter.toml"
    write_sample_config(cfg_target)
    assert cfg_target.is_file()
    with pytest.raises(FileExistsError):
        write_sample_config(cfg_target, overwrite=False)
    write_sample_config(cfg_target, overwrite=True)


def test_cli_history_compare_doctor_init_config_and_plugin_disable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tmp_path / "repo"
    out = tmp_path / "out"
    root.mkdir()
    (root / "a.cpp").write_text("#include <boost/signals.hpp>\nvoid f() { std::auto_ptr<int> p; }\n", encoding="utf-8")

    # 1. init-config & doctor
    cfg_file = tmp_path / "my_config.toml"
    assert main(["init-config", str(cfg_file)]) == EXIT_OK
    assert main(["init-config", str(cfg_file)]) == EXIT_USAGE_OR_CONFIG_ERROR
    assert main(["init-config", str(cfg_file), "--force"]) == EXIT_OK
    assert main(["doctor"]) == EXIT_OK
    diag = run_environment_diagnostics()
    assert "python_version" in diag

    # 2. First scan (with boost enabled)
    assert main(["scan", str(root), "--output", str(out), "--quiet"]) == EXIT_OK
    # 3. Second scan (disabling boost plugin via CLI flag)
    assert main(["scan", str(root), "--output", str(out), "--disable-plugin", "boost", "--quiet"]) == EXIT_OK

    runs = list_audit_runs(out)
    assert len(runs) == 2
    assert format_run_table([]) == "(nenhuma auditoria encontrada)\n"
    table_txt = format_run_table(runs)
    assert "Auditoria" in table_txt

    # Report file listing & reading
    reports = list_report_files(Path(runs[0].path))
    assert reports
    snippet = read_report_text(reports[0], max_lines=3)
    assert "linha(s) restante(s)" in snippet

    # Compare the two runs: Boost finding disappeared when plugin was disabled
    run_old = Path(next(r.path for r in runs if r.findings_total == 2))
    run_new = Path(next(r.path for r in runs if r.findings_total == 1))
    comp = compare_audits(run_old, run_new)
    comp_txt = format_comparison(comp)
    assert "Comparação de Auditorias" in comp_txt
    assert any(fk.rule_id == "DEP-BOOST-SIGNALS" for fk in comp.resolved_findings)

    # CLI history & compare subcommands (text + JSON)
    capsys.readouterr()
    assert main(["history", str(out), "--json"]) == EXIT_OK
    hist_json = json.loads(capsys.readouterr().out)
    assert len(hist_json) == 2

    assert main(["history", str(tmp_path / "missing_dir")]) == EXIT_USAGE_OR_CONFIG_ERROR

    assert main(["compare", str(run_old), str(run_new), "--json"]) == EXIT_OK
    cmp_json = json.loads(capsys.readouterr().out)
    assert cmp_json["baseline_id"] == comp.baseline_id
    assert main(["compare", str(tmp_path / "nope"), str(run_new)]) == EXIT_USAGE_OR_CONFIG_ERROR

    # Missing metadata tolerance
    bad_audit = tmp_path / "audit_broken"
    (bad_audit / "metadata").mkdir(parents=True)
    bad_sum = summarize_audit_dir(bad_audit)
    assert bad_sum.valid_metadata is False
