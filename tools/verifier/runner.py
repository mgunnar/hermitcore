"""Wave 4 Companion Sandbox Verifier orchestrator: A/B testing of recommendations in an isolated copy outside <ROOT>."""

from __future__ import annotations

import json
import shutil
import tempfile
import time
import uuid
from datetime import datetime
from pathlib import Path

from hermitcore.analyzers.risk_readiness import extract_upgrade_verdict_from_result
from hermitcore.config import AuditConfig
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.util.safe_paths import anonymize_path_str, validate_output_outside_roots
from tools.verifier.compiler_runner import run_clang_tidy_phase, run_compiler_phase, run_sandbox_command
from tools.verifier.models import StaticReauditDelta, VerificationConfig, VerificationReport
from tools.verifier.patch_applier import apply_unified_diff_to_directory
from tools.verifier.sandbox import create_isolated_sandbox_copy, snapshot_tree_hashes, verify_root_untouched


def _run_static_audit_on_sandbox(
    sandbox_workspace: Path,
    audit_out_parent: Path,
    *,
    anonymize_paths: bool = False,
) -> tuple[int, int, set[str], int, str]:
    """Run read-only HermitCore static audit on the sandbox copy and return summary metrics."""
    cfg = AuditConfig(anonymize_paths=anonymize_paths)
    res, _rdir = run_audit_pipeline(sandbox_workspace, audit_out_parent, cfg, quiet=True)
    f_count = len(res.findings)
    ev_count = sum(max(1, len(f.evidence)) for f in res.findings)
    rule_ids = {f.rule_id for f in res.findings}
    verdict = extract_upgrade_verdict_from_result(res)
    readiness = int(verdict.get("readiness_score", 0) or 0)
    v_status = str(verdict.get("status", ""))
    return f_count, ev_count, rule_ids, readiness, v_status


def _render_markdown_report(report: VerificationReport) -> str:
    lines = [
        f"# Relatório de Verificação em Sandbox — `{report.verification_id}`",
        "",
        f"- **Status Geral:** `{report.overall_status}` — {report.headline}",
        f"- **Integridade de `<ROOT>` (SHA-256):** {'OK' if report.root_integrity_verified else 'FALHOU'} — {report.root_integrity_details}",
        f"- **Duração:** {report.duration_seconds:.2f}s",
        f"- **Sandbox removida:** {'Sim' if report.sandbox_cleaned else f'Não (`{report.sandbox_dir}`)'}",
        "",
    ]

    if report.patch_report is not None:
        pr = report.patch_report
        lines.extend(
            [
                "## 1. Aplicação do Patch `.diff` na Cópia Sandbox",
                "",
                f"- **Arquivo:** `{pr.patch_path}`",
                f"- **Arquivos aplicados:** {pr.files_applied}/{pr.files_total}",
                f"- **Hunks aplicados:** {pr.hunks_applied}/{pr.hunks_total} (falhas: {pr.hunks_failed})",
                "",
            ]
        )

    if report.static_delta.executed:
        sd = report.static_delta
        lines.extend(
            [
                "## 2. Re-Auditoria Estática A/B (Antes vs. Depois do Patch)",
                "",
                "| Métrica | Antes (Baseline) | Depois (Pós-Patch) | Delta |",
                "|---|---:|---:|---:|",
                f"| Findings | {sd.before_findings_count} | {sd.after_findings_count} | {sd.after_findings_count - sd.before_findings_count:+d} |",
                f"| Evidências | {sd.before_evidence_count} | {sd.after_evidence_count} | {sd.after_evidence_count - sd.before_evidence_count:+d} |",
                f"| Prontidão (%) | {sd.before_readiness_score}% | {sd.after_readiness_score}% | {sd.after_readiness_score - sd.before_readiness_score:+d}% |",
                f"| Veredito | `{sd.before_verdict_status or '-'}` | `{sd.after_verdict_status or '-'}` | - |",
                "",
                f"- **Regras eliminadas:** {', '.join(sd.resolved_rules) or 'nenhuma'}",
                f"- **Novas regras introduzidas:** {', '.join(sd.new_rules) or 'nenhuma'}",
                "",
            ]
        )

    if report.compiler_before or report.compiler_after:
        lines.extend(["## 3. Compilação & Instrumentação (ASan/UBSan)", ""])
        for label, cph in (("Antes do Patch", report.compiler_before), ("Depois do Patch", report.compiler_after)):
            if cph is None:
                continue
            lines.append(
                f"- **{label}:** status=`{cph.status}`, compilador=`{cph.compiler_family or 'indisponível'}`, "
                f"modo=`{cph.mode}`, passaram={cph.files_passed}/{cph.files_checked}, "
                f"erros={cph.total_errors}, warnings={cph.total_warnings}"
            )
        lines.append("")

    if report.clang_tidy_before or report.clang_tidy_after:
        lines.extend(["## 3b. Análise Semântica `clang-tidy` (Sandbox)", ""])
        for label, ct in (("Antes do Patch", report.clang_tidy_before), ("Depois do Patch", report.clang_tidy_after)):
            if ct is None:
                continue
            lines.append(
                f"- **{label}:** status=`{ct.status}`, arquivos={ct.files_checked}, "
                f"diagnósticos={ct.diagnostics_count} (erros={ct.errors_count}, warnings={ct.warnings_count}), "
                f"checks=`{ct.checks}`"
            )
            for diag in ct.diagnostics_sample[:10]:
                lines.append(
                    f"  - `{diag.file}:{diag.line}:{diag.column}` [{diag.severity}] `{diag.check_name or 'clang-tidy'}` — {diag.message}"
                )
        lines.append("")

    if report.test_before or report.test_after:
        lines.extend(["## 4. Comando de Teste / Validação Customizado", ""])
        for label, tr in (("Antes do Patch", report.test_before), ("Depois do Patch", report.test_after)):
            if tr is None:
                continue
            lines.append(
                f"- **{label}:** {'PASSOU' if tr.passed else 'FALHOU'} "
                f"(exit={tr.returncode}, timeout={tr.timed_out}, {tr.duration_seconds:.2f}s)"
            )
        lines.append("")

    if report.observed_facts:
        lines.extend(["## Fatos Observados", ""])
        for fact in report.observed_facts:
            lines.append(f"- {fact}")
        lines.append("")

    if report.limitations:
        lines.extend(["## Limitações & Itens Não Executados", ""])
        for lim in report.limitations:
            lines.append(f"- {lim}")
        lines.append("")

    return "\n".join(lines)


def verify_recommendations_in_sandbox(config: VerificationConfig) -> tuple[VerificationReport, Path]:
    """Run full A/B recommendation verification in a disposable sandbox copy strictly outside `<ROOT>`."""
    t0 = time.perf_counter()
    started_at = datetime.now().astimezone().isoformat(timespec="seconds")

    root = Path(config.root_dir).resolve(strict=False)
    out_parent = Path(config.output_dir).resolve(strict=False)
    validate_output_outside_roots(out_parent, [root])

    verif_id = f"verify-{datetime.now().strftime('%Y-%m-%d-%H%M%S')}_{uuid.uuid4().hex[:8]}"
    run_out_dir = out_parent / verif_id
    validate_output_outside_roots(run_out_dir, [root])
    run_out_dir.mkdir(parents=True, exist_ok=False)

    if config.sandbox_parent:
        sandbox_parent = Path(config.sandbox_parent).resolve(strict=False)
        validate_output_outside_roots(sandbox_parent, [root])
        sandbox_dir = sandbox_parent / verif_id
    else:
        # Use a short OS temp path to avoid Windows 260-char MAX_PATH issues on deep repositories
        sandbox_dir = Path(tempfile.mkdtemp(prefix="hc_sbx_")).resolve(strict=False)
        validate_output_outside_roots(sandbox_dir, [root])

    # 1. Cryptographic SHA-256 baseline of <ROOT> BEFORE any operation
    root_hashes_before = snapshot_tree_hashes(root)

    # 2. Isolated copy strictly outside <ROOT>
    sandbox_ws = create_isolated_sandbox_copy(root, sandbox_dir)

    observed_facts: list[str] = []
    limitations: list[str] = []
    patch_report = None
    comp_before = None
    comp_after = None
    ct_before = None
    ct_after = None
    test_before = None
    test_after = None
    static_delta = StaticReauditDelta()

    try:
        # 3. BEFORE phase (baseline static audit, compiler check, custom test)
        before_rules: set[str] = set()
        if config.run_static_reaudit:
            bf_cnt, bev_cnt, before_rules, b_ready, b_verdict = _run_static_audit_on_sandbox(
                sandbox_ws,
                sandbox_dir / "a0",
                anonymize_paths=config.anonymize_paths,
            )
            static_delta.executed = True
            static_delta.before_findings_count = bf_cnt
            static_delta.before_evidence_count = bev_cnt
            static_delta.before_readiness_score = b_ready
            static_delta.before_verdict_status = b_verdict

        comp_before = run_compiler_phase(
            sandbox_ws,
            phase="before",
            compiler=config.compiler,
            mode=config.mode,
            target_standard=config.target_standard,
            extra_flags=config.extra_compiler_flags,
            timeout_seconds=config.timeout_seconds,
        )
        if comp_before.status == "compiler_unavailable":
            limitations.extend(comp_before.notes)

        if config.run_clang_tidy:
            ct_before = run_clang_tidy_phase(
                sandbox_ws,
                phase="before",
                enabled=True,
                checks=config.clang_tidy_checks,
                target_standard=config.target_standard,
                extra_flags=config.extra_compiler_flags,
                timeout_seconds=config.timeout_seconds,
            )
            if ct_before.status == "tool_unavailable":
                limitations.extend(ct_before.notes)
            elif ct_before.status in ("passed", "findings"):
                observed_facts.append(
                    f"clang-tidy baseline: {ct_before.diagnostics_count} diagnóstico(s) "
                    f"(erros={ct_before.errors_count}, warnings={ct_before.warnings_count}) em {ct_before.files_checked} arquivo(s)."
                )

        if config.test_command:
            test_before = run_sandbox_command(
                config.test_command,
                cwd=sandbox_ws,
                label="before:test_command",
                timeout_seconds=config.timeout_seconds,
            )

        # 4. Apply `.diff` patch strictly inside the sandbox copy
        if config.patch_file:
            patch_report = apply_unified_diff_to_directory(Path(config.patch_file), sandbox_ws, dry_run=False)
            observed_facts.append(
                f"Patch aplicado na sandbox: {patch_report.hunks_applied}/{patch_report.hunks_total} hunk(s) "
                f"em {patch_report.files_applied}/{patch_report.files_total} arquivo(s)."
            )
        else:
            limitations.append("Nenhum arquivo `.diff` fornecido; executada apenas verificação baseline na sandbox.")

        # 5. AFTER phase (post-patch compiler, test command, and static re-audit)
        if config.patch_file and patch_report and patch_report.hunks_applied > 0:
            if config.run_static_reaudit:
                af_cnt, aev_cnt, after_rules, a_ready, a_verdict = _run_static_audit_on_sandbox(
                    sandbox_ws,
                    sandbox_dir / "a1",
                    anonymize_paths=config.anonymize_paths,
                )
                static_delta.after_findings_count = af_cnt
                static_delta.after_evidence_count = aev_cnt
                static_delta.resolved_rules = sorted(before_rules - after_rules)
                static_delta.new_rules = sorted(after_rules - before_rules)
                static_delta.after_readiness_score = a_ready
                static_delta.after_verdict_status = a_verdict
                observed_facts.append(
                    f"Re-auditoria estática pós-patch: findings {static_delta.before_findings_count} -> "
                    f"{static_delta.after_findings_count} (resolvidas: {len(static_delta.resolved_rules)} regra(s))."
                )

            comp_after = run_compiler_phase(
                sandbox_ws,
                phase="after",
                compiler=config.compiler,
                mode=config.mode,
                target_standard=config.target_standard,
                extra_flags=config.extra_compiler_flags,
                timeout_seconds=config.timeout_seconds,
            )
            if comp_after.status in ("passed", "failed"):
                observed_facts.append(
                    f"Compilação ({comp_after.compiler_family}, modo={comp_after.mode}): "
                    f"erros {comp_before.total_errors if comp_before else 0} -> {comp_after.total_errors}, "
                    f"passaram {comp_after.files_passed}/{comp_after.files_checked} arquivo(s)."
                )

            if config.run_clang_tidy:
                ct_after = run_clang_tidy_phase(
                    sandbox_ws,
                    phase="after",
                    enabled=True,
                    checks=config.clang_tidy_checks,
                    target_standard=config.target_standard,
                    extra_flags=config.extra_compiler_flags,
                    timeout_seconds=config.timeout_seconds,
                )
                if ct_after.status in ("passed", "findings"):
                    observed_facts.append(
                        f"clang-tidy pós-patch: diagnósticos {ct_before.diagnostics_count if ct_before else 0} -> "
                        f"{ct_after.diagnostics_count} (erros={ct_after.errors_count}, warnings={ct_after.warnings_count})."
                    )

            if config.test_command:
                test_after = run_sandbox_command(
                    config.test_command,
                    cwd=sandbox_ws,
                    label="after:test_command",
                    timeout_seconds=config.timeout_seconds,
                )
                observed_facts.append(
                    f"Teste customizado: antes={'PASSOU' if (test_before and test_before.passed) else 'FALHOU'} -> "
                    f"depois={'PASSOU' if test_after.passed else 'FALHOU'}."
                )
        elif config.run_static_reaudit:
            static_delta.after_findings_count = static_delta.before_findings_count
            static_delta.after_evidence_count = static_delta.before_evidence_count
            static_delta.after_readiness_score = static_delta.before_readiness_score
            static_delta.after_verdict_status = static_delta.before_verdict_status

    finally:
        # 6. Cleanup disposable sandbox unless `--keep-sandbox` requested
        sandbox_cleaned = False
        if not config.keep_sandbox and sandbox_dir.exists():
            shutil.rmtree(sandbox_dir, ignore_errors=True)
            sandbox_cleaned = not sandbox_dir.exists()

    # 7. Post-run cryptographic SHA-256 verification of <ROOT>
    root_hashes_after = snapshot_tree_hashes(root)
    root_ok, root_msg = verify_root_untouched(root_hashes_before, root_hashes_after)
    observed_facts.append(root_msg)

    # 8. Determine honest overall status
    overall_status = "INCONCLUSIVE"
    headline = "Verificação concluída sem sinais conclusivos de melhoria ou regressão."

    if patch_report is not None and not patch_report.success and patch_report.hunks_applied == 0:
        overall_status = "PATCH_FAILED"
        headline = "Falha ao aplicar o patch `.diff` na cópia sandbox."
    elif (test_before and test_before.passed and test_after and not test_after.passed) or (
        comp_before and comp_before.status == "passed" and comp_after and comp_after.status == "failed"
    ) or static_delta.new_rules:
        overall_status = "REGRESSION"
        headline = "Regressão detectada pós-patch na cópia sandbox — revisar antes de aplicar."
    elif (
        (test_after and test_after.passed)
        or (comp_after and comp_after.status == "passed")
    ) and (static_delta.after_findings_count < static_delta.before_findings_count or static_delta.after_evidence_count < static_delta.before_evidence_count):
        overall_status = "VERIFIED"
        headline = "Patch verificado com sucesso na sandbox: reduziu apontamentos sem quebrar compilação/testes."
    elif static_delta.after_findings_count < static_delta.before_findings_count or (
        comp_before and comp_after and comp_after.total_errors < comp_before.total_errors
    ) or (test_before and not test_before.passed and test_after and test_after.passed):
        overall_status = "IMPROVED"
        headline = "Patch produziu melhoria comprovada na cópia sandbox."

    dur = time.perf_counter() - t0
    completed_at = datetime.now().astimezone().isoformat(timespec="seconds")

    disp_root = anonymize_path_str(str(root), root, True) if config.anonymize_paths else str(root)
    report = VerificationReport(
        verification_id=verif_id,
        started_at=started_at,
        completed_at=completed_at,
        duration_seconds=dur,
        root_dir=disp_root,
        sandbox_dir=str(sandbox_dir),
        sandbox_cleaned=sandbox_cleaned,
        root_integrity_verified=root_ok,
        root_integrity_details=root_msg,
        overall_status=overall_status,
        headline=headline,
        patch_report=patch_report,
        compiler_before=comp_before,
        compiler_after=comp_after,
        clang_tidy_before=ct_before,
        clang_tidy_after=ct_after,
        test_before=test_before,
        test_after=test_after,
        static_delta=static_delta,
        observed_facts=observed_facts,
        limitations=limitations,
    )

    json_path = run_out_dir / "verification_report.json"
    md_path = run_out_dir / "VERIFICATION_REPORT.md"
    validate_output_outside_roots(json_path, [root])
    json_path.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    md_path.write_text(_render_markdown_report(report), encoding="utf-8")

    return report, run_out_dir
