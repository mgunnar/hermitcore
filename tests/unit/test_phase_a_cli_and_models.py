"""Phase A unit tests: CLI arguments, safety boundaries, exit codes, config, models, and validator."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_SRC = Path(__file__).resolve().parents[2] / "src"
if str(ROOT_SRC) not in sys.path:
    sys.path.insert(0, str(ROOT_SRC))

from hermitcore.cli import (
    EXIT_OK,
    EXIT_USAGE_OR_CONFIG_ERROR,
    main,
)
from hermitcore.models.dependency import DependencyEdge
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.validator import validate_audit_directory


class TestPhaseACliAndModels(unittest.TestCase):
    def test_cli_help_and_version(self) -> None:
        self.assertEqual(main(["--help"]), EXIT_OK)
        self.assertEqual(main(["--version"]), EXIT_OK)

    def test_cli_show_config_toml_and_json(self) -> None:
        self.assertEqual(main(["show-config"]), EXIT_OK)
        self.assertEqual(main(["show-config", "--format", "json"]), EXIT_OK)

    def test_rejects_output_inside_audited_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "legacy_repo"
            root.mkdir()
            inside_out = root / "audit_out"
            rc = main(["scan", str(root), "--output", str(inside_out), "--quiet"])
            self.assertEqual(rc, EXIT_USAGE_OR_CONFIG_ERROR)
            self.assertFalse(inside_out.exists())

    def test_rejects_output_equal_to_audited_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "legacy_repo"
            root.mkdir()
            rc = main(["scan", str(root), "--output", str(root), "--quiet"])
            self.assertEqual(rc, EXIT_USAGE_OR_CONFIG_ERROR)

    def test_scan_minimal_empty_root_and_validate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "empty_repo"
            out = Path(tmp) / "external_out"
            root.mkdir()

            rc = main(["scan", str(root), "--output", str(out), "--quiet"])
            self.assertEqual(rc, EXIT_OK)
            # Root remains completely empty (strict read-only)
            self.assertEqual(list(root.iterdir()), [])

            runs = list((out / "empty_repo").glob("analysis-*"))
            self.assertEqual(len(runs), 1)
            self.assertTrue((out / "empty_repo" / "project_history.json").is_file())
            ok, errors = validate_audit_directory(runs[0])
            self.assertTrue(ok, msg=f"Validation errors: {errors}")
            self.assertEqual(main(["validate", str(runs[0])]), EXIT_OK)

    def test_finding_without_evidence_downgrades_confidence_to_hypothesis(self) -> None:
        f = Finding(
            finding_id="F-0001",
            rule_id="TEST-RULE",
            title="Test",
            description="Unproven claim",
            category="test",
            severity="High",
            confidence="High",
            status="Confirmed",
            evidence=[],
        )
        self.assertEqual(f.confidence, "Low")
        self.assertEqual(f.status, "NeedsReview")
        self.assertIn("[HIPÓTESE]", f.description)

        f_with_ev = Finding(
            finding_id="F-0002",
            rule_id="TEST-RULE",
            title="Proven",
            description="Proven claim",
            category="test",
            severity="High",
            confidence="High",
            status="Confirmed",
            evidence=[EvidenceItem(path="a.cpp", line_start=10, line_end=10, snippet="auto_ptr<int> p;")],
        )
        self.assertEqual(f_with_ev.confidence, "High")
        self.assertEqual(f_with_ev.status, "Confirmed")
        payload = json.loads(json.dumps(f_with_ev.to_dict()))
        self.assertEqual(payload["evidence"][0]["line_start"], 10)

    def test_dependency_edge_validation(self) -> None:
        with self.assertRaises(ValueError):
            DependencyEdge(
                edge_id="E1",
                source_id="P1",
                edge_type="invalid_type",
                evidence_path="x.sln",
                target_id="P2",
            )


if __name__ == "__main__":
    unittest.main()
