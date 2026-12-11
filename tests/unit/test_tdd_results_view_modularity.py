"""TDD verification of modular decomposition for `frontend.flet_app.views.results_view`."""

from __future__ import annotations

from pathlib import Path

from frontend.flet_app.views import results_view as rv
from frontend.flet_app.views.results_helpers import (
    _classify_issue_domain,
    _domain_badge,
    _fmt_hours_short,
    _fmt_kpi_hours,
    _parse_unified_diff_blocks,
    _split_dir_and_name,
)


class TestResultsViewModularity:
    """Ensure `results_view.py` delegates heavy builders and preserves public/test exports."""

    def test_results_view_orchestrator_reduced_below_2000_loc(self) -> None:
        rv_path = (
            Path(__file__).resolve().parents[2]
            / "frontend"
            / "flet_app"
            / "views"
            / "results_view.py"
        )
        loc = len(rv_path.read_text(encoding="utf-8").splitlines())
        assert loc < 2000, f"Expected slim results_view.py under 2000 LOC, got {loc}"

    def test_backward_compatible_helper_reexports(self) -> None:
        assert rv._classify_issue_domain is _classify_issue_domain
        assert rv._domain_badge is _domain_badge
        assert callable(rv.build_results_view)

    def test_pure_results_helpers_behave_deterministically(self) -> None:
        assert isinstance(_fmt_hours_short(0.0, 0.0), str)
        assert isinstance(_fmt_kpi_hours(0.0, 0.0), str)
        assert _classify_issue_domain("SEC-CWE120-BUFFER") == "security"
        assert _classify_issue_domain("QUAL-COMPLEXITY") == "quality"
        assert _split_dir_and_name("src/core/engine.cpp") == ("src/core", "engine.cpp")

        sample_diff = '--- a/src/app.cpp\n+++ b/src/app.cpp\n@@ -1,3 +1,3 @@\n int main() {\n-    return 1;\n+    return 0;\n }\n'
        blocks = _parse_unified_diff_blocks(sample_diff)
        assert isinstance(blocks, list) and len(blocks) == 1
        assert _parse_unified_diff_blocks("plain text without diff markers") == []
        assert "return 0" in str(blocks[0]) and "return 1" in str(blocks[0])
