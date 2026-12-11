"""TDD verification of Interface Segregation Principle (ISP) across backend services."""

from __future__ import annotations

from pathlib import Path

import pytest

from hermitcore.service import (
    AuditBackendProtocol,
    AuditBackendService,
    AuditQueryProtocol,
    AuditQueryService,
    RuleCatalogProtocol,
    RuleCatalogService,
    ScanExecutionProtocol,
    ScanExecutionService,
    WorkspacePreferencesProtocol,
    WorkspacePreferencesService,
)
from hermitcore.service.contracts import ScanRequest
from tests.fixtures.workspace_harness import SyntheticWorkspaceBuilder


class TestBackendServiceInterfaceSegregation:
    """Verify each segregated service implements strictly its own narrow protocol."""

    def test_facade_satisfies_composite_and_all_four_segregated_protocols(self) -> None:
        facade = AuditBackendService()

        assert isinstance(facade, AuditBackendProtocol)
        assert isinstance(facade, ScanExecutionProtocol)
        assert isinstance(facade, AuditQueryProtocol)
        assert isinstance(facade, RuleCatalogProtocol)
        assert isinstance(facade, WorkspacePreferencesProtocol)

    def test_individual_services_do_not_expose_unrelated_protocol_methods(self) -> None:
        prefs = WorkspacePreferencesService()
        scanner = ScanExecutionService(preferences_service=prefs)
        catalog = RuleCatalogService()
        queries = AuditQueryService()

        assert isinstance(prefs, WorkspacePreferencesProtocol)
        assert not isinstance(prefs, ScanExecutionProtocol)
        assert not isinstance(prefs, AuditQueryProtocol)
        assert not isinstance(prefs, RuleCatalogProtocol)

        assert isinstance(scanner, ScanExecutionProtocol)
        assert not isinstance(scanner, AuditQueryProtocol)
        assert not isinstance(scanner, RuleCatalogProtocol)
        assert not isinstance(scanner, WorkspacePreferencesProtocol)

        assert isinstance(catalog, RuleCatalogProtocol)
        assert not isinstance(catalog, ScanExecutionProtocol)
        assert not isinstance(catalog, AuditQueryProtocol)
        assert not isinstance(catalog, WorkspacePreferencesProtocol)

        assert isinstance(queries, AuditQueryProtocol)
        assert not isinstance(queries, ScanExecutionProtocol)
        assert not isinstance(queries, RuleCatalogProtocol)
        assert not isinstance(queries, WorkspacePreferencesProtocol)

    def test_backend_facade_file_is_compact_and_delegates_cleanly(self) -> None:
        backend_file = Path(__file__).resolve().parents[2] / "src" / "hermitcore" / "service" / "backend.py"
        line_count = len(backend_file.read_text(encoding="utf-8").splitlines())
        assert line_count < 260, f"Expected slim Facade under 260 LOC, got {line_count}"

    def test_standalone_segregated_services_execute_full_scan_and_query_flow(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "hermit_home"))
        workspace = (
            SyntheticWorkspaceBuilder(tmp_path / "cpp_repo")
            .add_utf8_file("src/main.cpp", "#include <memory>\nvoid f() { std::auto_ptr<int> p; }\n")
            .build()
        )
        out_dir = tmp_path / "audit_out"

        prefs = WorkspacePreferencesService()
        scanner = ScanExecutionService(preferences_service=prefs)
        queries = AuditQueryService()
        catalog = RuleCatalogService()

        assert len(catalog.list_rule_definitions()) > 0
        job = scanner.run_scan(ScanRequest(root_path=str(workspace), output_dir=str(out_dir)))
        assert job.success is True

        history = queries.list_history(str(out_dir))
        assert len(history) == 1
        detail = queries.load_audit_detail(job.run_dir)
        assert detail.findings_total >= 1
        assert prefs.get_workspace_preferences().last_root_path == str(workspace)
