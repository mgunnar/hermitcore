"""Tests for modular MISRA C/C++ & ISO CERT plugin, enriched ISO C/C++ rules, task hour estimates, and progress callbacks."""

from __future__ import annotations

import ast
from pathlib import Path

from hermitcore.config import AuditConfig, MigrationProfile
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.service import AuditBackendService, ScanProgressEvent, ScanRequest

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_misra_iso_plugin_is_isolated_from_other_plugins() -> None:
    src_file = REPO_ROOT / "src" / "hermitcore" / "plugins" / "misra_iso" / "plugin.py"
    tree = ast.parse(src_file.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            for forbidden in ("boost", "codejock", "qt"):
                assert f"plugins.{forbidden}" not in node.module


def test_misra_iso_and_enriched_iso_c_cpp_rules_and_hour_estimates(tmp_path: Path) -> None:
    ws = tmp_path / "safety_ws"
    ws.mkdir()

    # C file exercising ISO C + MISRA C:2012 + ISO CERT
    (ws / "driver.c").write_text(
        """
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>

static jmp_buf env;

void risky_c(const char* input, ...) {
    char buf[32];
    char* tmp = tmpnam(NULL);
    void* mem = malloc(64);
    void* stk = alloca(32);
    int n = atoi(input);
    scanf("%s", buf);
    char* tok = strtok(buf, ",");
    signal(SIGINT, SIG_IGN);
    va_list args;
    va_start(args, input);
    va_end(args);
    if (n < 0) goto fail;
    if (n == 99) system("dir");
    longjmp(env, 1);
fail:
    free(mem);
    (void)tmp; (void)stk; (void)tok;
}
""",
        encoding="utf-8",
    )

    # C++ header + source exercising ISO C++ Core Guidelines + MISRA C++:2023
    (ws / "service.hpp").write_text(
        """
#pragma once
using namespace std;

union RawPacket {
    int i;
    float f;
};

struct Guard {
    ~Guard() { throw 1; }
};
""",
        encoding="utf-8",
    )
    (ws / "service.cpp").write_text(
        """
#include "service.hpp"
int cast_demo(const int* p) {
    int* mut = const_cast<int*>(p);
    long addr = reinterpret_cast<long>(mut);
    return (int)addr;
}
""",
        encoding="utf-8",
    )

    backend = AuditBackendService()
    events: list[ScanProgressEvent] = []
    req = ScanRequest(
        root_path=str(ws),
        output_dir=str(tmp_path / "out_misra"),
        source_language="auto",
        target_standard="c++23",
        misra_profile="all",
        generate_pdf=False,
    )
    job = backend.run_scan(req, on_progress=events.append)
    assert job.success is True

    # Real granular progress events emitted across pipeline stages
    stages_seen = [e.stage for e in events]
    assert "discovery" in stages_seen
    assert "languages" in stages_seen
    assert "plugins" in stages_seen
    assert "reports" in stages_seen
    assert events[-1].stage == "done" and events[-1].percent == 1.0

    # Explicit hour estimates aggregated on ScanJobResult and AuditDetailView
    assert job.tasks_count >= 7
    assert job.total_estimated_hours_min > 0
    assert job.total_estimated_hours_max >= job.total_estimated_hours_min

    detail = backend.load_audit_detail(job.run_dir)
    rids = {f.rule_id for f in detail.findings}

    # Enriched ISO C rules
    assert "C-SCANF-UNBOUNDED" in rids
    assert "C-UNSAFE-TEMP-FILE" in rids
    assert "C-ALLOCA-STACK-OVERFLOW" in rids

    # Enriched ISO C++ rules
    assert "CPP-USING-NAMESPACE-HEADER" in rids
    assert "CPP-THROW-IN-DESTRUCTOR" in rids

    # Modular MISRA C:2012 / MISRA C++:2023 / ISO CERT rules
    assert "MISRA-C-21.3-DYNAMIC-MEMORY" in rids
    assert "MISRA-C-15.1-GOTO" in rids
    assert "MISRA-C-21.4-SETJMP" in rids
    assert "MISRA-C-21.5-SIGNAL" in rids
    assert "MISRA-C-21.8-SYSTEM-ABORT-EXIT" in rids
    assert "MISRA-C-17.1-STDARG-VARARGS" in rids
    assert "MISRA-CPP-8.2-REINTERPRET-CONST-CAST" in rids
    assert "MISRA-CPP-12.3-UNION-USAGE" in rids
    assert "ISO-CERT-NON-REENTRANT-C" in rids
    assert "ISO-CERT-UNCHECKED-CONVERSION" in rids

    # Dedicated MISRA/ISO section + dynamic MISRA roadmap task with numeric hours
    misra_sec = next(s for s in detail.component_sections if s.component_id == "plugin.misra_iso")
    assert misra_sec.detected is True
    assert misra_sec.tables and "MISRA" in misra_sec.tables[0]["title"]
    assert any(t.task_id == "TASK-04-02" and t.estimated_hours_max > 0 for t in detail.roadmap_tasks)
    assert all(t.estimated_hours_min > 0 and t.estimated_hours_max >= t.estimated_hours_min for t in detail.roadmap_tasks)
    assert all(f.estimated_hours_max > 0 for f in detail.findings)

    # Modularity proof: disabling `misra_iso` cleanly suppresses all MISRA/ISO CERT findings
    cfg_disabled = AuditConfig(disabled_plugins=["misra_iso"])
    res_no_misra, _ = run_audit_pipeline(ws, tmp_path / "out_no_misra", cfg_disabled, quiet=True)
    assert not any(f.origin_component == "plugin.misra_iso" for f in res_no_misra.findings)

    # Profile filtering: `iso_cert` emits CERT rules and skips pure advisory `MISRA-C-15.1-GOTO`
    cfg_cert = AuditConfig(
        migration=MigrationProfile(source_language="auto", target_standard="c++23"),
        plugin_config={"misra_iso": {"profile": "iso_cert"}},
    )
    res_cert, _ = run_audit_pipeline(ws, tmp_path / "out_cert_only", cfg_cert, quiet=True)
    cert_rids = {f.rule_id for f in res_cert.findings}
    assert "ISO-CERT-UNCHECKED-CONVERSION" in cert_rids
    assert "MISRA-C-15.1-GOTO" not in cert_rids
