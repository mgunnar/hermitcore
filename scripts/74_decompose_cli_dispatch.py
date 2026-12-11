"""Wave 13 (Script 74): Decompose cli.py:_dispatch_cli_command into a handler dispatch table.

Idempotent refactoring script validated with ast.parse, compile(), and symtable.
"""

from __future__ import annotations

import ast
import symtable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI_PATH = ROOT / "src" / "hermitcore" / "cli.py"

DECOMPOSED_DISPATCH_BLOCK = '''def _cmd_show_config(args: argparse.Namespace, sess: SessionActivityLogger) -> int:
    try:
        cfg = load_config(args.config)
    except ConfigError as exc:
        sess.log_error("cli.show_config_error", exc)
        print(f"Configuration error: {exc}", file=sys.stderr)
        return EXIT_USAGE_OR_CONFIG_ERROR
    sess.log_activity("cli.show_config", details={"format": args.format})
    if args.format == "json":
        print(json.dumps(cfg.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(cfg.to_toml_string(), end="")
    return EXIT_OK


def _cmd_validate(args: argparse.Namespace, sess: SessionActivityLogger) -> int:
    ok, errors = validate_audit_directory(args.audit_dir)
    sess.log_activity(
        "cli.validate",
        details={"ok": ok, "errors_count": len(errors)},
        level="INFO" if ok else "WARNING",
    )
    if ok:
        print(f"VALID: {args.audit_dir}")
        return EXIT_OK
    print(f"INVALID: {args.audit_dir}", file=sys.stderr)
    for err in errors:
        print(f"  - {err}", file=sys.stderr)
    return EXIT_USAGE_OR_CONFIG_ERROR


def _cmd_history(args: argparse.Namespace, sess: SessionActivityLogger) -> int:
    if not args.output_dir.exists() or not args.output_dir.is_dir():
        sess.log_error("cli.history_error", message=f"output directory not found: {args.output_dir}")
        print(f"Usage error: output directory not found: {args.output_dir}", file=sys.stderr)
        return EXIT_USAGE_OR_CONFIG_ERROR
    runs = list_audit_runs(args.output_dir)
    sess.log_activity("cli.history", details={"runs_count": len(runs), "as_json": bool(args.as_json)})
    if args.as_json:
        print(json.dumps([r.to_dict() for r in runs], indent=2, ensure_ascii=False))
    else:
        print(format_run_table(runs), end="")
    return EXIT_OK


def _cmd_compare(args: argparse.Namespace, sess: SessionActivityLogger) -> int:
    for label, dpath in (("baseline", args.baseline_dir), ("current", args.current_dir)):
        if not dpath.exists() or not dpath.is_dir():
            sess.log_error("cli.compare_error", message=f"{label} audit directory not found: {dpath}")
            print(f"Usage error: {label} audit directory not found: {dpath}", file=sys.stderr)
            return EXIT_USAGE_OR_CONFIG_ERROR
    comp = compare_audits(args.baseline_dir, args.current_dir)
    sess.log_activity(
        "cli.compare",
        details={
            "baseline_id": comp.baseline_id,
            "current_id": comp.current_id,
            "new_count": len(comp.new_findings),
            "resolved_count": len(comp.resolved_findings),
        },
    )
    if args.as_json:
        payload = {
            "baseline_id": comp.baseline_id,
            "current_id": comp.current_id,
            "solutions_delta": comp.solutions_delta,
            "projects_delta": comp.projects_delta,
            "severity_delta": comp.severity_delta,
            "new_findings": [f.__dict__ for f in comp.new_findings],
            "resolved_findings": [f.__dict__ for f in comp.resolved_findings],
            "persisting_findings_count": len(comp.persisting_findings),
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(format_comparison(comp), end="")
    return EXIT_OK


def _cmd_doctor(args: argparse.Namespace, sess: SessionActivityLogger) -> int:
    del args
    diag = run_environment_diagnostics()
    sess.log_activity("cli.doctor", details={"python_ok": diag.get("python_ok", "")})
    for k, v in diag.items():
        print(f"{k}: {v}")
    return EXIT_OK


def _cmd_init_config(args: argparse.Namespace, sess: SessionActivityLogger) -> int:
    try:
        written = write_sample_config(args.target, overwrite=args.force)
    except FileExistsError as exc:
        sess.log_error("cli.init_config_error", exc)
        print(f"Error: {exc} (use --force to overwrite)", file=sys.stderr)
        return EXIT_USAGE_OR_CONFIG_ERROR
    except OSError as exc:
        sess.log_error("cli.init_config_error", exc)
        print(f"Error writing config: {exc}", file=sys.stderr)
        return EXIT_FATAL_ERROR
    sess.log_activity("cli.init_config", details={"file": written.name})
    print(f"Starter configuration written to: {written}")
    return EXIT_OK


def _cmd_export_pdf(args: argparse.Namespace, sess: SessionActivityLogger) -> int:
    from hermitcore.reporting.pdf_report import (
        PdfDependencyError,
        export_pdfs_for_audit_dir,
    )

    try:
        pdfs = export_pdfs_for_audit_dir(
            audit_dir=args.audit_dir,
            mode=args.mode,
            view=args.view,
        )
    except (FileNotFoundError, ValueError, PdfDependencyError, UnsafePathError) as exc:
        sess.log_error("cli.export_pdf_error", exc, details={"mode": args.mode, "view": args.view})
        print(f"PDF export error: {exc}", file=sys.stderr)
        return EXIT_USAGE_OR_CONFIG_ERROR
    except Exception as exc:
        sess.log_error("cli.export_pdf_fatal", exc, details={"mode": args.mode, "view": args.view})
        print(f"Fatal PDF export error: {exc}", file=sys.stderr)
        return EXIT_FATAL_ERROR
    sess.log_activity("cli.export_pdf", details={"mode": args.mode, "view": args.view, "files_count": len(pdfs)})
    print(f"Exported {len(pdfs)} PDF report(s) into {args.audit_dir / 'pdf'}")
    return EXIT_OK


def _cmd_export_html(args: argparse.Namespace, sess: SessionActivityLogger) -> int:
    from hermitcore.reporting.html_report import export_html_for_audit_dir

    try:
        html_path = export_html_for_audit_dir(args.audit_dir)
    except (FileNotFoundError, ValueError, UnsafePathError) as exc:
        sess.log_error("cli.export_html_error", exc)
        print(f"HTML export error: {exc}", file=sys.stderr)
        return EXIT_USAGE_OR_CONFIG_ERROR
    except Exception as exc:
        sess.log_error("cli.export_html_fatal", exc)
        print(f"Fatal HTML export error: {exc}", file=sys.stderr)
        return EXIT_FATAL_ERROR
    sess.log_activity("cli.export_html", details={"file": html_path.name})
    print(f"Exported interactive HTML report to: {html_path}")
    return EXIT_OK


def _extend_unique(target: list[str], items: list[str] | None) -> None:
    if not items:
        return
    for item in items:
        if item not in target:
            target.append(item)


def _apply_scan_cli_overrides(cfg, args: argparse.Namespace) -> None:
    if args.excludes:
        for pat in args.excludes:
            if "*" in pat or "?" in pat or "/" in pat or "\\\\" in pat:
                if pat not in cfg.excluded_globs:
                    cfg.excluded_globs.append(pat)
            elif pat not in cfg.excluded_dirs:
                cfg.excluded_dirs.append(pat)

    if args.max_file_size is not None:
        cfg.max_file_size_mb = float(args.max_file_size)
    if args.hash_binaries:
        cfg.hash_binaries = True
    if args.no_binary_inspection:
        cfg.inspect_binaries = False
    if args.anonymize_paths:
        cfg.anonymize_paths = True
    if args.baseline is not None:
        cfg.baseline_path = str(args.baseline.resolve(strict=False))
    if getattr(args, "vuln_db_dir", None) is not None:
        cfg.vuln_db_dir = str(args.vuln_db_dir.resolve(strict=False))
    if args.pdf:
        cfg.generate_pdf = True
    if args.pdf_mode is not None:
        cfg.pdf_mode = args.pdf_mode
    if args.pdf_view is not None:
        cfg.pdf_view = args.pdf_view

    _extend_unique(cfg.enabled_plugins, args.enable_plugins)
    _extend_unique(cfg.disabled_plugins, args.disable_plugins)
    _extend_unique(cfg.enabled_languages, args.enable_languages)
    _extend_unique(cfg.disabled_languages, args.disable_languages)

    for attr_name, mig_field in (
        ("migration_mode", "mode"),
        ("source_language", "source_language"),
        ("target_language", "target_language"),
        ("source_standard", "source_standard"),
        ("target_standard", "target_standard"),
    ):
        val = getattr(args, attr_name)
        if val is not None:
            setattr(cfg.migration, mig_field, val.strip().lower())


def _cmd_scan(args: argparse.Namespace, sess: SessionActivityLogger) -> int:
    try:
        cfg = load_config(args.config)
        root = args.root.resolve(strict=False)
        if not root.exists() or not root.is_dir():
            print(
                f"Usage error: audited root does not exist or is not a directory: {args.root}",
                file=sys.stderr,
            )
            return EXIT_USAGE_OR_CONFIG_ERROR

        extra_roots: list[Path] = []
        for ir in [Path(p) for p in cfg.include_roots] + list(args.include_roots):
            ir_res = ir.resolve(strict=False)
            if not ir_res.exists() or not ir_res.is_dir():
                print(
                    f"Configuration error: include-root does not exist or is not a directory: {ir}",
                    file=sys.stderr,
                )
                return EXIT_USAGE_OR_CONFIG_ERROR
            if ir_res not in extra_roots:
                extra_roots.append(ir_res)
        cfg.include_roots = [str(p) for p in extra_roots]

        _apply_scan_cli_overrides(cfg, args)
        cfg.validate()

        all_audited_roots = [root] + extra_roots
        validate_output_outside_roots(args.output, all_audited_roots)
    except (ConfigError, UnsafePathError) as exc:
        sess.log_error("cli.scan_config_error", exc)
        print(f"Configuration/safety error: {exc}", file=sys.stderr)
        return EXIT_USAGE_OR_CONFIG_ERROR

    sess.log_activity(
        "cli.scan_start",
        details={
            "root": "<ROOT>" if cfg.anonymize_paths else root.name,
            "target_standard": cfg.migration.target_standard,
            "generate_pdf": bool(cfg.generate_pdf),
            "anonymize_paths": bool(cfg.anonymize_paths),
        },
    )
    logger = configure_logging(verbose=args.verbose, quiet=args.quiet)
    try:
        result, run_dir = run_audit_pipeline(
            root=root,
            output_parent=args.output.resolve(strict=False),
            config=cfg,
            logger=logger,
            verbose=args.verbose,
            quiet=args.quiet,
        )
    except UnsafePathError as exc:
        sess.log_error("cli.scan_safety_error", exc)
        logger.error("Safety boundary violation: %s", exc)
        return EXIT_USAGE_OR_CONFIG_ERROR
    except Exception as exc:
        sess.log_error("cli.scan_fatal", exc)
        logger.exception("Fatal audit failure: %s", exc)
        return EXIT_FATAL_ERROR

    exit_code = EXIT_PARTIAL_AUDIT if result.coverage.partial_audit else EXIT_OK
    sess.log_activity(
        "cli.scan_complete",
        details={
            "audit_id": result.metadata.audit_id,
            "exit_code": exit_code,
            "partial_audit": bool(result.coverage.partial_audit),
            "findings_total": len(result.findings),
            "projects_count": len(result.projects),
            "files_analyzed": result.coverage.files_analyzed,
            "duration_s": round(float(result.metadata.duration_seconds or 0.0), 2),
        },
    )
    print(
        f"Audit completed ({'PARTIAL' if exit_code == EXIT_PARTIAL_AUDIT else 'OK'}): "
        f"solutions={len(result.solutions)}, projects={len(result.projects)}, "
        f"findings={len(result.findings)} -> {run_dir}"
    )
    return exit_code


_CLI_COMMAND_HANDLERS = {
    "show-config": _cmd_show_config,
    "validate": _cmd_validate,
    "history": _cmd_history,
    "compare": _cmd_compare,
    "doctor": _cmd_doctor,
    "init-config": _cmd_init_config,
    "export-pdf": _cmd_export_pdf,
    "export-html": _cmd_export_html,
    "scan": _cmd_scan,
}


def _dispatch_cli_command(args: argparse.Namespace, sess: SessionActivityLogger) -> int:
    handler = _CLI_COMMAND_HANDLERS.get(args.command)
    if handler is None:
        return EXIT_USAGE_OR_CONFIG_ERROR
    return handler(args, sess)
'''


def validate_python_file(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    ast.parse(source, filename=str(path))
    compile(source, str(path), "exec")
    symtable.symtable(source, str(path), "exec")


def decompose_cli_dispatch() -> bool:
    text = CLI_PATH.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=str(CLI_PATH))

    top_funcs = {
        node.name: node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
    }
    if "_cmd_scan" in top_funcs and "_dispatch_cli_command" in top_funcs:
        return False

    dispatch_node = top_funcs.get("_dispatch_cli_command")
    if dispatch_node is None or dispatch_node.end_lineno is None:
        raise RuntimeError("Could not locate top-level `_dispatch_cli_command` in cli.py")

    lines = text.splitlines(keepends=True)
    start_idx = dispatch_node.lineno - 1
    end_idx = dispatch_node.end_lineno

    updated = "".join(lines[:start_idx]) + DECOMPOSED_DISPATCH_BLOCK + "".join(lines[end_idx:])
    CLI_PATH.write_text(updated, encoding="utf-8")
    return True


def main() -> None:
    changed = decompose_cli_dispatch()
    validate_python_file(CLI_PATH)

    if changed:
        print(f"Decomposed and validated: {CLI_PATH.relative_to(ROOT).as_posix()}")
    else:
        print("No changes needed (already idempotent). cli.py validated.")


if __name__ == "__main__":
    main()