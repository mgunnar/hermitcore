"""Segregate AuditBackendService (1,553 LOC) into 4 ISP-compliant domain services and facade.

Updates:
- src/hermitcore/service/contracts.py
- src/hermitcore/service/backend.py
- src/hermitcore/service/__init__.py

Creates:
- src/hermitcore/service/_shared.py
- src/hermitcore/service/preferences_service.py
- src/hermitcore/service/scan_service.py
- src/hermitcore/service/catalog_service.py
- src/hermitcore/service/query_service.py
- tests/unit/test_tdd_service_isp_segregation.py
"""

from __future__ import annotations

import ast
import textwrap
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
SERVICE_DIR: Path = PROJECT_ROOT / "src" / "hermitcore" / "service"
CONTRACTS_PATH: Path = SERVICE_DIR / "contracts.py"
BACKEND_PATH: Path = SERVICE_DIR / "backend.py"

SEGREGATED_PROTOCOLS_BLOCK = '''@runtime_checkable
class ScanExecutionProtocol(Protocol):
    """Segregated contract for validating scan inputs and executing audit runs."""

    def validate_scan_request(self, request: ScanRequest) -> ScanValidationResult: ...

    def run_scan(
        self,
        request: ScanRequest,
        on_progress: ProgressCallback | None = None,
    ) -> ScanJobResult: ...


@runtime_checkable
class RuleCatalogProtocol(Protocol):
    """Segregated contract for inspecting rule catalogs, overrides, and custom rules."""

    def get_catalog_info(self) -> CatalogInfoDTO: ...

    def list_rule_definitions(self) -> list[RuleCatalogEntryDTO]: ...

    def save_rule_override(
        self,
        rule_id: str,
        *,
        enabled: bool,
        severity_override: str = "",
        display_name: str = "",
        justification: str = "",
        why_problem: str = "",
        recommendation: str = "",
    ) -> tuple[bool, str, list[RuleCatalogEntryDTO]]: ...

    def reset_rule_override(self, rule_id: str | None = None) -> list[RuleCatalogEntryDTO]: ...

    def save_custom_rule(
        self, rule_data: dict[str, Any]
    ) -> tuple[bool, str, list[RuleCatalogEntryDTO]]: ...

    def delete_custom_rule(self, rule_id: str) -> list[RuleCatalogEntryDTO]: ...


@runtime_checkable
class WorkspacePreferencesProtocol(Protocol):
    """Segregated contract for environment diagnostics, workspace preferences, and TOML/JSON settings."""

    def get_environment_info(self) -> EnvironmentInfoDTO: ...

    def preview_effective_config_toml(self, request: ScanRequest) -> str: ...

    def get_workspace_preferences(self) -> WorkspacePreferencesDTO: ...

    def save_workspace_preferences(self, root_path: str, output_dir: str) -> None: ...

    def save_app_settings(self, settings: WorkspacePreferencesDTO) -> WorkspacePreferencesDTO: ...

    def export_settings_json(self, target_path: str) -> str: ...

    def import_settings_json(self, source_path: str) -> WorkspacePreferencesDTO: ...


@runtime_checkable
class AuditQueryProtocol(Protocol):
    """Segregated contract for querying audit history, findings, annotated source, and session logs."""

    def list_history(self, output_dir: str) -> list[AuditRunOverview]: ...

    def load_audit_detail(self, audit_dir: str) -> AuditDetailView: ...

    def filter_findings(
        self,
        detail: AuditDetailView,
        *,
        severity: str = "ALL",
        component: str = "ALL",
        search: str = "",
    ) -> list[FindingItemDTO]: ...

    def read_markdown_report(self, audit_dir: str, relative_name: str) -> str: ...

    def export_pdf(
        self,
        audit_dir: str,
        *,
        mode: str = "all",
        view: str = "full",
    ) -> list[str]: ...

    def export_html(self, audit_dir: str) -> str: ...

    def compare_runs(self, baseline_dir: str, current_dir: str) -> ComparisonDeltaDTO: ...

    def get_project_progress(
        self,
        output_dir: str,
        *,
        project_slug: str = "",
        profile_hash: str = "",
    ) -> ProjectProgressSummaryDTO: ...

    def list_affected_files(self, audit_dir: str) -> list[AffectedFileSummaryDTO]: ...

    def read_source_file_annotated(
        self,
        audit_dir: str,
        file_path: str,
        *,
        max_mb: float = 16.0,
    ) -> SourceFileViewDTO: ...

    def validate_audit_dir(self, audit_dir: str) -> tuple[bool, list[str]]: ...

    def start_session(self, mode: str = "service", details: dict[str, Any] | None = None) -> str: ...

    def log_activity(
        self,
        event: str,
        message: str = "",
        details: dict[str, Any] | None = None,
        level: str = "INFO",
    ) -> None: ...

    def log_error(
        self,
        event: str,
        message: str = "",
        error_type: str = "",
        details: dict[str, Any] | None = None,
    ) -> None: ...

    def get_session_log_path(self) -> str: ...


@runtime_checkable
class AuditBackendProtocol(
    ScanExecutionProtocol,
    AuditQueryProtocol,
    RuleCatalogProtocol,
    WorkspacePreferencesProtocol,
    Protocol,
):
    """Composite backend protocol preserving full compatibility for legacy consumers."""
'''

FACADE_BACKEND_CODE = '''"""Slim backward-compatible Facade delegating to ISP-segregated backend services."""

from __future__ import annotations

from typing import Any

from hermitcore.config import AuditConfig
from hermitcore.core.registry import ComponentRegistry
from hermitcore.service._shared import _read_json_dict, build_config_from_request
from hermitcore.service.catalog_service import RuleCatalogService
from hermitcore.service.contracts import (
    AffectedFileSummaryDTO,
    AuditDetailView,
    AuditRunOverview,
    CatalogInfoDTO,
    ComparisonDeltaDTO,
    EnvironmentInfoDTO,
    FindingItemDTO,
    ProgressCallback,
    ProjectProgressSummaryDTO,
    RuleCatalogEntryDTO,
    ScanJobResult,
    ScanRequest,
    ScanValidationResult,
    SourceFileViewDTO,
    WorkspacePreferencesDTO,
)
from hermitcore.service.preferences_service import WorkspacePreferencesService
from hermitcore.service.query_service import AuditQueryService
from hermitcore.service.scan_service import ScanExecutionService

__all__ = ["AuditBackendService", "_read_json_dict"]


class AuditBackendService:
    """Composite Facade preserving the 30-method contract while delegating to focused services."""

    def __init__(self, registry: ComponentRegistry | None = None) -> None:
        self._registry = registry
        self.preferences = WorkspacePreferencesService()
        self.scanner = ScanExecutionService(registry=registry, preferences_service=self.preferences)
        self.catalog = RuleCatalogService(registry=registry)
        self.queries = AuditQueryService()

    def _build_config_from_request(self, request: ScanRequest) -> AuditConfig:
        return build_config_from_request(request)

    # --- RuleCatalogProtocol ---

    def get_catalog_info(self) -> CatalogInfoDTO:
        return self.catalog.get_catalog_info()

    def list_rule_definitions(self) -> list[RuleCatalogEntryDTO]:
        return self.catalog.list_rule_definitions()

    def save_rule_override(
        self,
        rule_id: str,
        *,
        enabled: bool,
        severity_override: str = "",
        display_name: str = "",
        justification: str = "",
        why_problem: str = "",
        recommendation: str = "",
    ) -> tuple[bool, str, list[RuleCatalogEntryDTO]]:
        return self.catalog.save_rule_override(
            rule_id,
            enabled=enabled,
            severity_override=severity_override,
            display_name=display_name,
            justification=justification,
            why_problem=why_problem,
            recommendation=recommendation,
        )

    def reset_rule_override(self, rule_id: str | None = None) -> list[RuleCatalogEntryDTO]:
        return self.catalog.reset_rule_override(rule_id)

    def save_custom_rule(
        self, rule_data: dict[str, Any]
    ) -> tuple[bool, str, list[RuleCatalogEntryDTO]]:
        return self.catalog.save_custom_rule(rule_data)

    def delete_custom_rule(self, rule_id: str) -> list[RuleCatalogEntryDTO]:
        return self.catalog.delete_custom_rule(rule_id)

    # --- WorkspacePreferencesProtocol ---

    def get_environment_info(self) -> EnvironmentInfoDTO:
        return self.preferences.get_environment_info()

    def preview_effective_config_toml(self, request: ScanRequest) -> str:
        return self.preferences.preview_effective_config_toml(request)

    def get_workspace_preferences(self) -> WorkspacePreferencesDTO:
        return self.preferences.get_workspace_preferences()

    def save_workspace_preferences(self, root_path: str, output_dir: str) -> None:
        self.preferences.save_workspace_preferences(root_path, output_dir)

    def save_app_settings(self, settings: WorkspacePreferencesDTO) -> WorkspacePreferencesDTO:
        return self.preferences.save_app_settings(settings)

    def export_settings_json(self, target_path: str) -> str:
        return self.preferences.export_settings_json(target_path)

    def import_settings_json(self, source_path: str) -> WorkspacePreferencesDTO:
        return self.preferences.import_settings_json(source_path)

    # --- ScanExecutionProtocol ---

    def validate_scan_request(self, request: ScanRequest) -> ScanValidationResult:
        return self.scanner.validate_scan_request(request)

    def run_scan(
        self,
        request: ScanRequest,
        on_progress: ProgressCallback | None = None,
    ) -> ScanJobResult:
        return self.scanner.run_scan(request, on_progress=on_progress)

    # --- AuditQueryProtocol ---

    def list_history(self, output_dir: str) -> list[AuditRunOverview]:
        return self.queries.list_history(output_dir)

    def load_audit_detail(self, audit_dir: str) -> AuditDetailView:
        return self.queries.load_audit_detail(audit_dir)

    def filter_findings(
        self,
        detail: AuditDetailView,
        *,
        severity: str = "ALL",
        component: str = "ALL",
        search: str = "",
    ) -> list[FindingItemDTO]:
        return self.queries.filter_findings(
            detail,
            severity=severity,
            component=component,
            search=search,
        )

    def read_markdown_report(self, audit_dir: str, relative_name: str) -> str:
        return self.queries.read_markdown_report(audit_dir, relative_name)

    def export_pdf(
        self,
        audit_dir: str,
        *,
        mode: str = "all",
        view: str = "full",
    ) -> list[str]:
        return self.queries.export_pdf(audit_dir, mode=mode, view=view)

    def export_html(self, audit_dir: str) -> str:
        return self.queries.export_html(audit_dir)

    def compare_runs(self, baseline_dir: str, current_dir: str) -> ComparisonDeltaDTO:
        return self.queries.compare_runs(baseline_dir, current_dir)

    def validate_audit_dir(self, audit_dir: str) -> tuple[bool, list[str]]:
        return self.queries.validate_audit_dir(audit_dir)

    def start_session(self, mode: str = "service", details: dict[str, Any] | None = None) -> str:
        return self.queries.start_session(mode=mode, details=details)

    def log_activity(
        self,
        event: str,
        message: str = "",
        details: dict[str, Any] | None = None,
        level: str = "INFO",
    ) -> None:
        self.queries.log_activity(event, message=message, details=details, level=level)

    def log_error(
        self,
        event: str,
        message: str = "",
        error_type: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        self.queries.log_error(event, message=message, error_type=error_type, details=details)

    def get_session_log_path(self) -> str:
        return self.queries.get_session_log_path()

    def list_affected_files(self, audit_dir: str) -> list[AffectedFileSummaryDTO]:
        return self.queries.list_affected_files(audit_dir)

    def read_source_file_annotated(
        self,
        audit_dir: str,
        file_path: str,
        *,
        max_mb: float = 16.0,
    ) -> SourceFileViewDTO:
        return self.queries.read_source_file_annotated(audit_dir, file_path, max_mb=max_mb)

    def get_project_progress(
        self,
        output_dir: str,
        *,
        project_slug: str = "",
        profile_hash: str = "",
    ) -> ProjectProgressSummaryDTO:
        return self.queries.get_project_progress(
            output_dir,
            project_slug=project_slug,
            profile_hash=profile_hash,
        )
'''

SERVICE_INIT_CODE = '''"""Service layer exposing segregated ISP protocols, domain services, and composite Facade."""

from __future__ import annotations

from hermitcore.service.backend import AuditBackendService
from hermitcore.service.catalog_service import RuleCatalogService
from hermitcore.service.contracts import (
    AuditBackendProtocol,
    AuditQueryProtocol,
    RuleCatalogProtocol,
    ScanExecutionProtocol,
    WorkspacePreferencesProtocol,
)
from hermitcore.service.preferences_service import WorkspacePreferencesService
from hermitcore.service.query_service import AuditQueryService
from hermitcore.service.scan_service import ScanExecutionService

__all__ = [
    "AuditBackendProtocol",
    "AuditBackendService",
    "AuditQueryProtocol",
    "AuditQueryService",
    "RuleCatalogProtocol",
    "RuleCatalogService",
    "ScanExecutionProtocol",
    "ScanExecutionService",
    "WorkspacePreferencesProtocol",
    "WorkspacePreferencesService",
]
'''

ISP_TDD_TEST_CODE = '''"""TDD verification of Interface Segregation Principle (ISP) across backend services."""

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
            .add_utf8_file("src/main.cpp", "#include <memory>\\nvoid f() { std::auto_ptr<int> p; }\\n")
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
'''


def _collect_top_level_symbols(tree: ast.Module, max_lineno: int) -> set[str]:
    symbols: set[str] = set()
    for node in tree.body:
        if node.lineno >= max_lineno:
            break
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                symbols.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            symbols.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    symbols.add(target.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            symbols.add(node.target.id)
    return symbols


def _collect_referenced_names(code_snippet: str) -> set[str]:
    parsed = ast.parse(code_snippet)
    return {node.id for node in ast.walk(parsed) if isinstance(node, ast.Name)}


def _update_contracts_with_isp_protocols() -> None:
    source = CONTRACTS_PATH.read_text(encoding="utf-8")
    if "class ScanExecutionProtocol(Protocol):" in source:
        print("contracts.py already contains segregated ISP protocols.")
        return

    if "runtime_checkable" not in source:
        if "from typing import " in source:
            source = source.replace("from typing import ", "from typing import runtime_checkable, ", 1)
        else:
            source = "from typing import runtime_checkable\n" + source

    anchor = "class AuditBackendProtocol(Protocol):"
    idx = source.find(anchor)
    if idx == -1:
        raise RuntimeError("Could not locate AuditBackendProtocol in contracts.py")

    updated = source[:idx] + SEGREGATED_PROTOCOLS_BLOCK
    CONTRACTS_PATH.write_text(updated, encoding="utf-8")
    print(f"Updated -> {CONTRACTS_PATH.relative_to(PROJECT_ROOT)}")


def _extract_backend_services() -> None:
    backend_source = BACKEND_PATH.read_text(encoding="utf-8")
    if "class AuditBackendService:" not in backend_source or len(backend_source.splitlines()) < 400:
        print("backend.py is already refactored into a slim Facade; skipping re-extraction.")
        return

    lines = backend_source.splitlines(keepends=True)
    tree = ast.parse(backend_source, filename=str(BACKEND_PATH))

    backend_cls = next(
        node
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "AuditBackendService"
    )
    methods_by_name: dict[str, ast.FunctionDef] = {
        node.name: node
        for node in backend_cls.body
        if isinstance(node, ast.FunctionDef)
    }

    def get_method_block(name: str) -> str:
        fn = methods_by_name[name]
        return "".join(lines[fn.lineno - 1 : fn.end_lineno])

    shared_symbols = _collect_top_level_symbols(tree, backend_cls.lineno)
    header_code = "".join(lines[: backend_cls.lineno - 1]).rstrip() + "\n"

    # Extract _build_config_from_request as a pure module-level function in _shared.py
    build_cfg_block = textwrap.dedent(get_method_block("_build_config_from_request"))
    build_cfg_block = build_cfg_block.replace(
        "def _build_config_from_request(self, request: ScanRequest) -> AuditConfig:",
        "def build_config_from_request(request: ScanRequest) -> AuditConfig:",
        1,
    )

    shared_code = f"{header_code}\n\n{build_cfg_block}\n"
    shared_path = SERVICE_DIR / "_shared.py"
    shared_path.write_text(shared_code, encoding="utf-8")
    print(f"Wrote -> {shared_path.relative_to(PROJECT_ROOT)}")

    all_shared_exports = shared_symbols | {"build_config_from_request"}

    def build_service_module(
        docstring: str,
        class_header: str,
        method_names: list[str],
        transform_fn=None,
    ) -> str:
        blocks = [get_method_block(name) for name in method_names]
        joined_methods = "\n".join(block.rstrip() + "\n" for block in blocks)
        if transform_fn is not None:
            joined_methods = transform_fn(joined_methods)

        module_body = f"{class_header}\n{joined_methods}"
        referenced = _collect_referenced_names(module_body)
        needed_imports = sorted(referenced & all_shared_exports)

        import_block = ""
        if needed_imports:
            formatted_names = ",\n    ".join(needed_imports)
            import_block = f"from hermitcore.service._shared import (\n    {formatted_names},\n)\n\n"

        return f'"""{docstring}"""\n\nfrom __future__ import annotations\n\n{import_block}{module_body}'

    # 1. WorkspacePreferencesService
    prefs_class_header = (
        "class WorkspacePreferencesService:\n"
        '    """Service managing environment diagnostics, workspace preferences, and JSON/TOML settings."""\n'
    )
    prefs_methods = [
        "get_environment_info",
        "preview_effective_config_toml",
        "get_workspace_preferences",
        "save_workspace_preferences",
        "save_app_settings",
        "export_settings_json",
        "import_settings_json",
    ]
    prefs_code = build_service_module(
        "Segregated service for workspace preferences, app settings, and environment diagnostics.",
        prefs_class_header,
        prefs_methods,
        transform_fn=lambda src: src.replace(
            "self._build_config_from_request(", "build_config_from_request("
        ),
    )
    (SERVICE_DIR / "preferences_service.py").write_text(prefs_code, encoding="utf-8")
    print("Wrote -> src\\hermitcore\\service\\preferences_service.py")

    # 2. ScanExecutionService
    scan_class_header = (
        "class ScanExecutionService:\n"
        '    """Service validating scan requests and executing read-only audit runs."""\n\n'
        "    def __init__(\n"
        "        self,\n"
        "        registry: ComponentRegistry | None = None,\n"
        "        preferences_service: WorkspacePreferencesProtocol | None = None,\n"
        "    ) -> None:\n"
        "        self._registry = registry\n"
        "        self._preferences = preferences_service or WorkspacePreferencesService()\n"
    )
    scan_methods = [
        "validate_scan_request",
        "run_scan",
    ]

    def _transform_scan(src: str) -> str:
        updated = src.replace("self._build_config_from_request(", "build_config_from_request(")
        updated = updated.replace(
            "self.save_workspace_preferences(",
            "self._preferences.save_workspace_preferences(",
        )
        return updated

    scan_code = build_service_module(
        "Segregated service for scan validation and audit pipeline execution.",
        scan_class_header,
        scan_methods,
        transform_fn=_transform_scan,
    )
    scan_code = scan_code.replace(
        "from __future__ import annotations\n\n",
        (
            "from __future__ import annotations\n\n"
            "from hermitcore.service.contracts import WorkspacePreferencesProtocol\n"
            "from hermitcore.service.preferences_service import WorkspacePreferencesService\n"
        ),
        1,
    )
    (SERVICE_DIR / "scan_service.py").write_text(scan_code, encoding="utf-8")
    print("Wrote -> src\\hermitcore\\service\\scan_service.py")

    # 3. RuleCatalogService
    catalog_class_header = (
        "class RuleCatalogService:\n"
        '    """Service managing built-in rule definitions, overrides, and custom lexical rules."""\n\n'
        "    def __init__(self, registry: ComponentRegistry | None = None) -> None:\n"
        "        self._registry = registry\n"
    )
    catalog_methods = [
        "get_catalog_info",
        "_origin_label",
        "list_rule_definitions",
        "save_rule_override",
        "reset_rule_override",
        "save_custom_rule",
        "delete_custom_rule",
    ]
    catalog_code = build_service_module(
        "Segregated service for rule catalog inspection, overrides, and custom rule persistence.",
        catalog_class_header,
        catalog_methods,
    )
    (SERVICE_DIR / "catalog_service.py").write_text(catalog_code, encoding="utf-8")
    print("Wrote -> src\\hermitcore\\service\\catalog_service.py")

    # 4. AuditQueryService
    query_class_header = (
        "class AuditQueryService:\n"
        '    """Service querying audit history, findings, annotated source code, and session logs."""\n'
    )
    query_methods = [
        "list_history",
        "load_audit_detail",
        "filter_findings",
        "read_markdown_report",
        "export_pdf",
        "export_html",
        "compare_runs",
        "validate_audit_dir",
        "start_session",
        "log_activity",
        "log_error",
        "get_session_log_path",
        "_build_affected_files",
        "list_affected_files",
        "read_source_file_annotated",
        "get_project_progress",
    ]
    query_code = build_service_module(
        "Segregated service for read-only audit queries, report exports, comparisons, and session logs.",
        query_class_header,
        query_methods,
    )
    (SERVICE_DIR / "query_service.py").write_text(query_code, encoding="utf-8")
    print("Wrote -> src\\hermitcore\\service\\query_service.py")

    # 5. Replace backend.py with slim Facade
    BACKEND_PATH.write_text(FACADE_BACKEND_CODE, encoding="utf-8")
    print(f"Updated -> {BACKEND_PATH.relative_to(PROJECT_ROOT)}")


def main() -> None:
    _update_contracts_with_isp_protocols()
    _extract_backend_services()

    init_path = SERVICE_DIR / "__init__.py"
    init_path.write_text(SERVICE_INIT_CODE, encoding="utf-8")
    print(f"Wrote -> {init_path.relative_to(PROJECT_ROOT)}")

    test_path = PROJECT_ROOT / "tests" / "unit" / "test_tdd_service_isp_segregation.py"
    test_path.write_text(ISP_TDD_TEST_CODE, encoding="utf-8")
    print(f"Wrote -> {test_path.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()