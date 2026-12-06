"""Comprehensive pytest unit tests covering reporting/*, validator.py, pipeline.py, and cli.py."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from hermitcore.cli import (
    EXIT_FATAL_ERROR,
    EXIT_OK,
    EXIT_PARTIAL_AUDIT,
    EXIT_USAGE_OR_CONFIG_ERROR,
    build_parser,
    main,
)
from hermitcore.config import AuditConfig
from hermitcore.models.audit import AuditMetadata, AuditResult, CoverageStats
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.pipeline import create_unique_run_dir, run_audit_pipeline
from hermitcore.reporting.csv_report import _render_csv, write_csv_reports
from hermitcore.reporting.json_report import write_json_reports
from hermitcore.reporting.markdown import (
    _fmt_evidence,
    synthesize_roadmap_and_questions,
    write_markdown_reports,
)
from hermitcore.reporting.writer import write_all_reports
from hermitcore.rules import load_catalog
from hermitcore.validator import validate_audit_directory


class TestReportingAndValidator:
    def test_reporting_helpers_and_writers(self, tmp_path: Path) -> None:
        csv_text = _render_csv(["a", "b"], [[1, None], ["x,y", "z"]])
        assert 'a,b\n1,\n"x,y",z\n' == csv_text

        root = tmp_path / "root"
        out = tmp_path / "out"
        root.mkdir()

        f_no_ev = Finding("F1", "R1", "T", "D", "cat", "Low", "Low", "Unknown", evidence=[])
        assert "hipótese" in _fmt_evidence(f_no_ev, root, False)

        f_many_ev = Finding(
            "F2",
            "R2",
            "T2",
            "D2",
            "cat",
            "High",
            "High",
            "Confirmed",
            evidence=[
                EvidenceItem(path=str(root / f"f{i}.cpp"), line_start=i, snippet=f"s{i}", property_name="P")
                for i in range(1, 8)
            ],
        )
        fmt_str = _fmt_evidence(f_many_ev, root, True)
        assert "<AUDIT_ROOT>/f1.cpp:1" in fmt_str
        assert "+2 ocorrência(s)" in fmt_str

        audit_id, run_dir = create_unique_run_dir(out, [root], project_slug="ws")
        assert audit_id.startswith("analysis-")
        assert run_dir.parent == out / "ws"
        cfg = AuditConfig()
        cat = load_catalog(cfg)
        res = AuditResult(
            metadata=AuditMetadata(audit_id, "hermitcore", "0.1.0", "t0", "t1", 0.1, str(root), str(run_dir)),
            coverage=CoverageStats(),
            findings=[f_no_ev, f_many_ev],
        )
        synthesize_roadmap_and_questions(cfg, res)
        assert len(res.roadmap_tasks) == 7
        assert len(res.unresolved_questions) >= 6

        write_json_reports(run_dir, [root], cfg, cat, res)
        write_csv_reports(run_dir, [root], res)
        write_markdown_reports(run_dir, [root], cfg, cat, res)
        write_all_reports(run_dir, [root], cfg, cat, res, logging.getLogger("test"))

        ok, errs = validate_audit_directory(run_dir)
        assert ok and errs == []

    def test_validator_detects_all_corruption_cases(self, tmp_path: Path) -> None:
        # 1. Missing directory
        ok, errs = validate_audit_directory(tmp_path / "nope")
        assert not ok and any("does not exist" in e for e in errs)

        # 2. Generate valid directory then corrupt specific artifacts
        root = tmp_path / "repo"
        out = tmp_path / "out"
        root.mkdir()
        _, run_dir = run_audit_pipeline(root, out, AuditConfig(), quiet=True)

        # Missing required file
        (run_dir / "12_unresolved_questions.md").unlink()
        ok2, errs2 = validate_audit_directory(run_dir)
        assert not ok2 and any("12_unresolved_questions.md" in e for e in errs2)
        (run_dir / "12_unresolved_questions.md").write_text("# ok", encoding="utf-8")

        # Invalid JSON syntax
        (run_dir / "metadata/coverage.json").write_text("{broken", encoding="utf-8")
        ok3, errs3 = validate_audit_directory(run_dir)
        assert not ok3 and any("Invalid JSON" in e for e in errs3)

        # Non-object JSON
        (run_dir / "metadata/coverage.json").write_text("[1, 2]", encoding="utf-8")
        ok4, errs4 = validate_audit_directory(run_dir)
        assert not ok4 and any("Expected JSON object" in e for e in errs4)

        # Missing JSON key + finding invariant violation
        (run_dir / "metadata/coverage.json").write_text("{}", encoding="utf-8")
        (run_dir / "findings/findings.json").write_text(
            json.dumps(
                {
                    "findings_count": 2,
                    "findings": [
                        {"finding_id": "F1", "rule_id": "R1", "title": "T", "severity": "High", "confidence": "High", "status": "Confirmed", "evidence": []},
                        {"finding_id": "F2"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        ok5, errs5 = validate_audit_directory(run_dir)
        assert not ok5
        assert any("Missing required key" in e for e in errs5)
        assert any("violates evidence invariant" in e for e in errs5)
        assert any("missing field" in e for e in errs5)


class TestCliComprehensive:
    def test_cli_flags_errors_and_exit_codes(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        parser = build_parser()
        assert parser.prog == "hermitcore"

        # No subcommand -> exit 1
        assert main([]) == EXIT_USAGE_OR_CONFIG_ERROR
        # Unknown flag -> exit 1
        assert main(["--unknown-flag-xyz"]) == EXIT_USAGE_OR_CONFIG_ERROR
        # Missing config in show-config -> exit 1
        assert main(["show-config", "--config", str(tmp_path / "missing.toml")]) == EXIT_USAGE_OR_CONFIG_ERROR
        # Invalid audit_dir in validate -> exit 1
        assert main(["validate", str(tmp_path / "missing_audit")]) == EXIT_USAGE_OR_CONFIG_ERROR
        # Missing root in scan -> exit 1
        assert main(["scan", str(tmp_path / "missing_root"), "--output", str(tmp_path / "out")]) == EXIT_USAGE_OR_CONFIG_ERROR

        # Missing include-root -> exit 1
        root = tmp_path / "repo"
        inc_root = tmp_path / "sdk"
        out = tmp_path / "out"
        root.mkdir()
        inc_root.mkdir()
        assert (
            main(["scan", str(root), "--output", str(out), "--include-root", str(tmp_path / "bad_sdk")])
            == EXIT_USAGE_OR_CONFIG_ERROR
        )

        # Full scan with all optional flags
        rc = main(
            [
                "scan",
                str(root),
                "--output",
                str(out),
                "--include-root",
                str(inc_root),
                "--exclude",
                "CustomSkipDir",
                "--exclude",
                "*.bak",
                "--max-file-size",
                "4",
                "--hash-binaries",
                "--no-binary-inspection",
                "--anonymize-paths",
                "--verbose",
            ]
        )
        assert rc == EXIT_OK

        # Partial audit exit code 3
        (root / "corrupt.vcproj").write_text("<VisualStudioProject><broken>", encoding="utf-8")
        rc_partial = main(["scan", str(root), "--output", str(out), "--quiet"])
        assert rc_partial == EXIT_PARTIAL_AUDIT

        # Fatal unhandled exception -> exit code 2
        def _boom(**_kwargs: object) -> None:
            raise RuntimeError("simulated fatal error")

        monkeypatch.setattr("hermitcore.cli.run_audit_pipeline", _boom)
        assert main(["scan", str(root), "--output", str(out), "--quiet"]) == EXIT_FATAL_ERROR
