"""Wave 3 tests: Code Quality (AST complexity), Security (CWE), Inline/Baseline Suppressions & Read-Only `.diff` Patches."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hermitcore.ast_engine import parse_c_family_ast
from hermitcore.config import AuditConfig
from hermitcore.pipeline import run_audit_pipeline

_COMPLEX_FUNCTION_SRC = """
int giant_complex_fn(int a, int b, int c, int d, int e) {
    int total = 0;
    if (a > 0 && b > 0) {
        if (c > 0 || d > 0) {
            for (int i = 0; i < 10; ++i) {
                while (e > 0) {
                    if (i % 2 == 0) {
                        total += (a > b ? a : b);
                    }
                    e--;
                }
            }
        }
    }
    switch (a) {
        case 1: total += 1; break;
        case 2: total += 2; break;
        case 3: total += 3; break;
        case 4: total += 4; break;
        case 5: total += 5; break;
        case 6: total += 6; break;
        case 7: total += 7; break;
        default: break;
    }
    return total;
}
"""


def _build_oversized_and_god_class_src() -> str:
    body_lines = ["    acc += 1;" for _ in range(125)]
    god_fields = [f"    int field_{i};" for i in range(22)]
    return (
        _COMPLEX_FUNCTION_SRC
        + "\nint very_long_fn() {\n    int acc = 0;\n"
        + "\n".join(body_lines)
        + "\n    return acc;\n}\n\n"
        + "class MonolithManager {\n"
        + "\n".join(god_fields)
        + "\n};\n"
    )


_INSECURE_SRC = """
#include <cstdio>
#include <cstdlib>
#include <cstring>

struct Node { int val; };

void insecure_examples(const char* user_in, const char* cmd, size_t count) {
    char buf[64];
    strcpy(buf, user_in);                       // CWE-120
    printf(user_in);                            // CWE-134
    system(cmd);                                // CWE-78
    Node* arr = (Node*)malloc(count * sizeof(Node)); // CWE-190
    MD5_Init(nullptr);                          // CWE-327
    int session_token = rand();                 // CWE-338
    free(arr);
    int leaked = arr->val;                      // CWE-416 Use-After-Free
    (void)leaked;
    (void)session_token;
}
"""

_CLEAN_SAFE_SRC = """
#include <cstdio>
#include <cstdlib>

struct Item { int v; };

int safe_helper(const char* msg) {
    char buf[64];
    snprintf(buf, sizeof(buf), "%s", msg);
    system("echo ok");
    Item* fixed = (Item*)malloc(4 * sizeof(Item));
    int dice_roll = rand();
    if (fixed) {
        int val = fixed->v;
        free(fixed);
        fixed = nullptr;
        return val + dice_roll;
    }
    return dice_roll;
}
"""


@pytest.mark.parametrize("force_fallback", [False, True])
def test_ast_engine_function_complexity_and_nesting_in_both_modes(force_fallback: bool) -> None:
    """Verify both tree-sitter and stdlib_fallback compute cyclomatic complexity & nesting depth accurately."""
    model = parse_c_family_ast(_COMPLEX_FUNCTION_SRC, "cpp", "complex.cpp", force_fallback=force_fallback)
    assert len(model.function_metrics) == 1
    fm = model.function_metrics[0]
    assert fm.name == "giant_complex_fn"
    assert fm.cyclomatic_complexity >= 15
    assert fm.max_nesting_depth >= 5
    assert fm.line_count >= 20


def test_wave3_quality_and_security_cwe_detects_all_10_rules_and_clean_has_zero_fp(tmp_path: Path) -> None:
    """End-to-end Wave 3 audit fires all 4 QUAL-* and 6 SEC-CWE* rules, with zero FPs on clean code."""
    ws = tmp_path / "wave3_risky"
    ws.mkdir()
    out_dir = tmp_path / "out_wave3"
    (ws / "quality.cpp").write_text(_build_oversized_and_god_class_src(), encoding="utf-8")
    (ws / "security.cpp").write_text(_INSECURE_SRC, encoding="utf-8")

    result, run_dir = run_audit_pipeline(ws, out_dir, AuditConfig(), quiet=True)
    found = {f.rule_id for f in result.findings}

    expected = {
        "QUAL-HIGH-CYCLOMATIC-COMPLEXITY",
        "QUAL-DEEP-NESTING-DEPTH",
        "QUAL-OVERSIZED-FUNCTION",
        "QUAL-GOD-CLASS-SURFACE",
        "SEC-CWE120-UNBOUNDED-COPY",
        "SEC-CWE134-FORMAT-STRING",
        "SEC-CWE78-COMMAND-INJECTION",
        "SEC-CWE416-USE-AFTER-FREE-PATTERN",
        "SEC-CWE190-ALLOC-INTEGER-OVERFLOW",
        "SEC-CWE327-WEAK-CRYPTO-OR-PRNG",
    }
    missing = expected - found
    assert not missing, f"Missing Wave 3 rules: {sorted(missing)} (found: {sorted(found)})"

    sec_by_id = {s.component_id: s for s in result.component_sections}
    assert "core.code_quality" in sec_by_id
    assert "core.security_cwe" in sec_by_id

    readiness_targets = {
        t["target_id"] for t in sec_by_id["core.compile_risk_readiness"].raw_data["readiness_matrix"]
    }
    assert "security_quality" in readiness_targets

    # Baseline snapshot emitted automatically inside run_dir/inventory/
    baseline_file = run_dir / "inventory" / "baseline_snapshot.json"
    assert baseline_file.is_file()
    bdata = json.loads(baseline_file.read_text(encoding="utf-8"))
    assert bdata["entries_count"] >= 10

    # Clean workspace must trigger ZERO Wave 3 QUAL-* or SEC-* findings
    clean_ws = tmp_path / "wave3_clean"
    clean_ws.mkdir()
    (clean_ws / "safe.cpp").write_text(_CLEAN_SAFE_SRC, encoding="utf-8")
    clean_res, _ = run_audit_pipeline(clean_ws, tmp_path / "out_clean", AuditConfig(), quiet=True)
    w3_fps = [f.rule_id for f in clean_res.findings if f.rule_id.startswith(("QUAL-", "SEC-"))]
    assert w3_fps == [], f"Unexpected Wave 3 false positives on clean code: {w3_fps}"


def test_wave3_inline_suppressions_and_baseline_filtering(tmp_path: Path) -> None:
    """Verify `// hermitcore-ignore:` and `--baseline` filter transparently without modifying source files."""
    ws = tmp_path / "sup_ws"
    ws.mkdir()
    src_file = ws / "app.cpp"
    src_file.write_text(
        "#include <cstdio>\n"
        "#include <cstring>\n"
        "void f(const char* s) {\n"
        "    char b[32];\n"
        "    strcpy(b, s); // hermitcore-ignore: SEC-CWE120-UNBOUNDED-COPY -- buffer validado\n"
        "    // hermitcore-ignore-next-line: SEC-CWE134-FORMAT-STRING\n"
        "    printf(s);\n"
        "    system(s);\n"
        "}\n",
        encoding="utf-8",
    )

    # Run 1: inline comments suppress CWE-120 & CWE-134, leaving CWE-78 active
    res1, run_dir1 = run_audit_pipeline(ws, tmp_path / "out1", AuditConfig(), quiet=True)
    rids1 = {f.rule_id for f in res1.findings}
    assert "SEC-CWE120-UNBOUNDED-COPY" not in rids1
    assert "SEC-CWE134-FORMAT-STRING" not in rids1
    assert "SEC-CWE78-COMMAND-INJECTION" in rids1

    sup_sec1 = next((s for s in res1.component_sections if s.component_id == "core.suppressions"), None)
    assert sup_sec1 is not None
    assert sup_sec1.metrics["inline_evidence_suppressed"] >= 2

    # Run 2: apply run 1's baseline_snapshot.json -> CWE-78 is also suppressed cleanly!
    baseline_path = run_dir1 / "inventory" / "baseline_snapshot.json"
    cfg2 = AuditConfig(baseline_path=str(baseline_path))
    res2, _ = run_audit_pipeline(ws, tmp_path / "out2", cfg2, quiet=True)
    rids2 = {f.rule_id for f in res2.findings}
    assert "SEC-CWE78-COMMAND-INJECTION" not in rids2

    sup_sec2 = next((s for s in res2.component_sections if s.component_id == "core.suppressions"), None)
    assert sup_sec2 is not None
    assert sup_sec2.metrics["baseline_evidence_suppressed"] >= 1


def test_wave3_readonly_diff_patch_suggestions_and_anonymization(tmp_path: Path) -> None:
    """Suggested `.diff` patches are written strictly inside run_dir, never mutate <ROOT>, and obey anonymize_paths."""
    ws = tmp_path / "secret_client_repo"
    (ws / "sub").mkdir(parents=True)
    (ws / "sub" / "util.h").write_text("#pragma once\nint x = 1;\n", encoding="utf-8")

    hdr = ws / "legacy.hpp"
    orig_hdr_content = (
        "#pragma once\n"
        '#include "sub\\util.h"\n'
        "#include <memory>\n"
        "class Box {\n"
        "public:\n"
        "    Box(int n);\n"
        "};\n"
        "int helper_odr(int v) { return v + 1; }\n"
        "#pragma pack(push, 1)\n"
        "struct Packed { int a; };\n"
    )
    hdr.write_text(orig_hdr_content, encoding="utf-8")

    cpp = ws / "main.cpp"
    orig_cpp_content = (
        '#include "legacy.hpp"\n'
        "void main() {\n"
        "    register int idx = 0;\n"
        "    std::auto_ptr<int> p(new int(idx));\n"
        "}\n"
    )
    cpp.write_text(orig_cpp_content, encoding="utf-8")

    cfg = AuditConfig(anonymize_paths=True)
    _res, run_dir = run_audit_pipeline(ws, tmp_path / "out_patches", cfg, quiet=True)

    # Strictly read-only: source files in <ROOT> must be byte-for-byte identical
    assert hdr.read_text(encoding="utf-8") == orig_hdr_content
    assert cpp.read_text(encoding="utf-8") == orig_cpp_content

    diff_file = run_dir / "patches" / "suggested_fixes.diff"
    readme_file = run_dir / "patches" / "README.md"
    assert diff_file.is_file()
    assert readme_file.is_file()

    diff_text = diff_file.read_text(encoding="utf-8")
    assert '#include "sub/util.h"' in diff_text
    assert "std::unique_ptr<int>" in diff_text
    assert "+int main()" in diff_text
    assert "+inline int helper_odr" in diff_text
    assert "+    explicit Box(int n);" in diff_text
    assert "+#pragma pack(pop)" in diff_text

    # Anonymization guarantee: folder name `secret_client_repo` must NEVER leak in diff or baseline
    assert "secret_client_repo" not in diff_text
    assert "secret_client_repo" not in (run_dir / "inventory" / "baseline_snapshot.json").read_text(encoding="utf-8")
