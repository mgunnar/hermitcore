"""Qt framework technology plugin orchestrating modular scanners, readiness scoring, and reporting."""

from __future__ import annotations

from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.plugins.qt.constants import QT_STRATEGY_LABELS, VALID_QT_STRATEGIES
from hermitcore.plugins.qt.parsers import _match_qt_lib, load_qt_knowledge
from hermitcore.plugins.qt.readiness import (
    compute_qt_removal_readiness,
    emit_qt_findings_and_section,
)
from hermitcore.plugins.qt.scanners import (
    scan_qt_artifacts_and_versions,
    scan_qt_binaries_and_fanin,
    scan_qt_cpp_symbols,
    scan_qt_includes,
)
from hermitcore.plugins.qt.state import QtAuditSession
from hermitcore.rules import RuleDefinition, get_rules_for_owner

QT_RULES: list[RuleDefinition] = get_rules_for_owner("qt")

__all__ = [
    "QT_RULES",
    "QT_STRATEGY_LABELS",
    "QtPlugin",
    "VALID_QT_STRATEGIES",
    "_match_qt_lib",
    "load_qt_knowledge",
]


class QtPlugin:
    """Version-agnostic Qt (4/5/6) technology plugin with configurable strategy (`remove_framework`, `upgrade`, `audit_only`)."""

    component_id = "qt"
    display_name = "Qt Framework"
    supported_languages = ("cpp",)

    def get_rules(self) -> list[RuleDefinition]:
        return list(QT_RULES)

    def analyze(self, context: AnalysisContext, consolidator: AuditConsolidator) -> None:
        consolidator.register_rules(self.get_rules())
        session = QtAuditSession.from_context(context)
        scan_qt_artifacts_and_versions(session)
        scan_qt_includes(session)
        scan_qt_cpp_symbols(session)
        scan_qt_binaries_and_fanin(session, consolidator)
        compute_qt_removal_readiness(session, consolidator)
        emit_qt_findings_and_section(session, consolidator)
