"""CLI interface for hermitcore."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from hermitcore import __tool_name__, __version__
from hermitcore.config import ConfigError, load_config
from hermitcore.i18n import normalize_locale, set_locale
from hermitcore.history import (
    compare_audits,
    format_comparison,
    format_run_table,
    list_audit_runs,
    run_environment_diagnostics,
    write_sample_config,
)
from hermitcore.logging_config import configure_logging
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.session_log import (
    SessionActivityLogger,
    end_active_session,
    install_unhandled_exception_hooks,
    start_session,
)
from hermitcore.util.safe_paths import UnsafePathError, validate_output_outside_roots
from hermitcore.validator import validate_audit_directory

EXIT_OK = 0
EXIT_USAGE_OR_CONFIG_ERROR = 1
EXIT_FATAL_ERROR = 2
EXIT_PARTIAL_AUDIT = 3


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=__tool_name__,
        description=(
            "Offline, read-only modular static auditor for C/C++ ecosystems, dependencies, "
            "build configurations, platform portability, and modernization planning."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{__tool_name__} {__version__}",
    )
    parser.add_argument(
        "--lang",
        default=None,
        help="UI/report language locale (e.g. pt-BR, en-US).",
    )

    subparsers = parser.add_subparsers(dest="command")

    # scan
    scan_p = subparsers.add_parser(
        "scan",
        help="Run a read-only static audit on a root directory.",
    )
    scan_p.add_argument(
        "root",
        type=Path,
        help="Root directory of the project ecosystem to audit (read-only).",
    )
    scan_p.add_argument(
        "-o",
        "--output",
        type=Path,
        required=True,
        help="External output directory where a timestamped audit_<TIMESTAMP>_<ID> folder will be created.",
    )
    scan_p.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Optional TOML or JSON audit configuration file.",
    )
    scan_p.add_argument(
        "--include-root",
        dest="include_roots",
        action="append",
        default=[],
        type=Path,
        help="Authorized external directory for resolving shared/third-party headers or binaries (repeatable).",
    )
    scan_p.add_argument(
        "--exclude",
        dest="excludes",
        action="append",
        default=[],
        help="Additional directory name or glob pattern to exclude from deep text scanning (repeatable).",
    )
    scan_p.add_argument(
        "--max-file-size",
        type=float,
        default=None,
        metavar="MB",
        help="Maximum textual file size in MB to analyze.",
    )
    scan_p.add_argument(
        "--hash-binaries",
        action="store_true",
        default=False,
        help="Calculate SHA-256 checksums for discovered binary artifacts.",
    )
    scan_p.add_argument(
        "--no-binary-inspection",
        action="store_true",
        default=False,
        help="Disable PE/COFF header inspection of .exe, .dll, .ocx, .lib, and .obj files.",
    )
    scan_p.add_argument(
        "--anonymize-paths",
        action="store_true",
        default=False,
        help="Anonymize root/external path prefixes in human-readable Markdown and PDF reports.",
    )
    scan_p.add_argument(
        "--lang",
        dest="scan_lang",
        default=None,
        help="Report language locale for HTML/agent_tasks (e.g. pt-BR, en-US).",
    )
    scan_p.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Optional baseline_snapshot.json file to suppress previously accepted findings transparently.",
    )
    scan_p.add_argument(
        "--vuln-db-dir",
        type=Path,
        default=None,
        help="Optional directory containing offline SHA-256 verified `vuln_intel.sqlite` + `manifest.json`.",
    )
    scan_p.add_argument(
        "--pdf",
        action="store_true",
        default=False,
        help="Generate professional PDF reports in <audit_dir>/pdf/ (requires optional fpdf2).",
    )
    scan_p.add_argument(
        "--pdf-mode",
        choices=("all", "individual", "dossier"),
        default=None,
        help="PDF export mode: all, individual, or dossier (default from config: all).",
    )
    scan_p.add_argument(
        "--pdf-view",
        choices=("full", "executive", "technical"),
        default=None,
        help="PDF presentation scope: full, executive, or technical (default from config: full).",
    )
    scan_p.add_argument(
        "--enable-plugin",
        dest="enable_plugins",
        action="append",
        default=[],
        help="Explicitly restrict active technology plugins to the listed IDs (repeatable).",
    )
    scan_p.add_argument(
        "--disable-plugin",
        dest="disable_plugins",
        action="append",
        default=[],
        help="Disable a specific technology plugin by ID (e.g. boost, codejock, qt; repeatable).",
    )
    scan_p.add_argument(
        "--enable-language",
        dest="enable_languages",
        action="append",
        default=[],
        help="Explicitly restrict active language modules to the listed IDs (e.g. cpp, c, ada; repeatable).",
    )
    scan_p.add_argument(
        "--disable-language",
        dest="disable_languages",
        action="append",
        default=[],
        help="Disable a specific language module by ID (e.g. c, cpp, ada; repeatable).",
    )
    scan_p.add_argument(
        "--migration-mode",
        choices=("upgrade", "cross_language", "audit_only"),
        default=None,
        help="Migration direction mode: upgrade, cross_language, or audit_only.",
    )
    scan_p.add_argument(
        "--source-language",
        default=None,
        help="Source language identifier (e.g. auto, cpp, c, ada).",
    )
    scan_p.add_argument(
        "--target-language",
        default=None,
        help="Target language identifier (e.g. same, cpp, c, ada).",
    )
    scan_p.add_argument(
        "--source-standard",
        default=None,
        help="Source language standard (e.g. auto, c++98, c++11, c++14, c++17, ada83, ada95, ada2012).",
    )
    scan_p.add_argument(
        "--target-standard",
        default=None,
        help="Target language standard (e.g. c++17, c++20, c++23, ada2012, ada2022, c17).",
    )
    verbosity = scan_p.add_mutually_exclusive_group()
    verbosity.add_argument(
        "--verbose",
        action="store_true",
        default=False,
        help="Enable detailed debug logging.",
    )
    verbosity.add_argument(
        "--quiet",
        action="store_true",
        default=False,
        help="Log only errors and print final summary.",
    )

    # validate
    val_p = subparsers.add_parser(
        "validate",
        help="Validate structure and JSON contracts of a generated audit directory.",
    )
    val_p.add_argument(
        "audit_dir",
        type=Path,
        help="Path to a generated audit_YYYYMMDD_HHMMSS_<id> directory.",
    )

    # show-config
    cfg_p = subparsers.add_parser(
        "show-config",
        help="Display effective merged configuration (defaults + optional --config).",
    )
    cfg_p.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Optional TOML or JSON configuration file to merge and validate.",
    )
    cfg_p.add_argument(
        "--format",
        choices=("toml", "json"),
        default="toml",
        help="Output format for effective configuration (default: toml).",
    )

    # history
    hist_p = subparsers.add_parser(
        "history",
        help="List past audit runs stored in an output directory.",
    )
    hist_p.add_argument(
        "output_dir",
        type=Path,
        help="Parent directory containing audit_YYYYMMDD_HHMMSS_<id> folders.",
    )
    hist_p.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        default=False,
        help="Emit run summaries as JSON.",
    )

    # compare
    cmp_p = subparsers.add_parser(
        "compare",
        help="Compare findings and inventory deltas between two audit runs.",
    )
    cmp_p.add_argument("baseline_dir", type=Path, help="Baseline audit directory.")
    cmp_p.add_argument("current_dir", type=Path, help="Current/newer audit directory.")
    cmp_p.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        default=False,
        help="Emit comparison delta as JSON.",
    )

    # doctor
    subparsers.add_parser(
        "doctor",
        help="Run passive, offline environment diagnostics (Python, PDF backend, local toolchains).",
    )

    # init-config
    init_p = subparsers.add_parser(
        "init-config",
        help="Write a starter TOML configuration file.",
    )
    init_p.add_argument("target", type=Path, help="Destination .toml path.")
    init_p.add_argument(
        "--force",
        action="store_true",
        default=False,
        help="Overwrite target file if it already exists.",
    )

    # export-pdf
    pdf_p = subparsers.add_parser(
        "export-pdf",
        help="Export professional PDF reports from an existing audit directory.",
    )
    pdf_p.add_argument(
        "audit_dir",
        type=Path,
        help="Path to an existing audit_YYYYMMDD_HHMMSS_<id> directory.",
    )
    pdf_p.add_argument(
        "--mode",
        choices=("all", "individual", "dossier"),
        default="all",
        help="Export mode: all, individual, or dossier (default: all).",
    )
    pdf_p.add_argument(
        "--view",
        choices=("full", "executive", "technical"),
        default="full",
        help="Report view: full, executive, or technical (default: full).",
    )

    # export-html
    html_p = subparsers.add_parser(
        "export-html",
        help="Export a self-contained, offline SonarQube-style HTML report from an existing audit directory.",
    )
    html_p.add_argument(
        "audit_dir",
        type=Path,
        help="Path to an existing audit_YYYYMMDD_HHMMSS_<id> directory.",
    )

    # export-agent-tasks
    agent_p = subparsers.add_parser(
        "export-agent-tasks",
        help="Export self-contained Markdown prompts + index.json for independent AI coding agents.",
    )
    agent_p.add_argument(
        "audit_dir",
        type=Path,
        help="Path to an existing audit_YYYYMMDD_HHMMSS_<id> directory.",
    )
    agent_p.add_argument(
        "--mode",
        choices=["roadmap", "rule", "file"],
        default="roadmap",
        help="Task granularity: roadmap (default), rule (one task per rule), or file (100% parallel-safe per file).",
    )
    agent_p.add_argument(
        "--lang",
        dest="agent_lang",
        default=None,
        help="Language locale for generated agent prompts (e.g. pt-BR, en-US).",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        return EXIT_OK if code == 0 else EXIT_USAGE_OR_CONFIG_ERROR

    if not args.command:
        parser.print_help()
        return EXIT_USAGE_OR_CONFIG_ERROR

    eff_cli_lang = getattr(args, "scan_lang", None) or getattr(args, "agent_lang", None) or getattr(args, "lang", None)
    if eff_cli_lang:
        set_locale(normalize_locale(eff_cli_lang))

    install_unhandled_exception_hooks()
    sess = start_session(mode="cli", details={"command": args.command})
    exit_code = EXIT_FATAL_ERROR
    try:
        exit_code = _dispatch_cli_command(args, sess)
        return exit_code
    except Exception as exc:
        sess.log_error("cli.unhandled_error", exc, details={"command": args.command})
        raise
    finally:
        end_active_session(details={"command": args.command, "exit_code": exit_code})


def _dispatch_cli_command(args: argparse.Namespace, sess: SessionActivityLogger) -> int:
    if args.command == "show-config":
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

    if args.command == "validate":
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

    if args.command == "history":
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

    if args.command == "compare":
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

    if args.command == "doctor":
        diag = run_environment_diagnostics()
        sess.log_activity("cli.doctor", details={"python_ok": diag.get("python_ok", "")})
        for k, v in diag.items():
            print(f"{k}: {v}")
        return EXIT_OK

    if args.command == "init-config":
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

    if args.command == "export-pdf":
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

    if args.command == "export-html":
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

    if args.command == "export-agent-tasks":
        from hermitcore.reporting.agent_tasks import export_agent_tasks_for_audit_dir

        eff_lang = getattr(args, "agent_lang", None) or getattr(args, "lang", None)
        try:
            pack = export_agent_tasks_for_audit_dir(
                args.audit_dir,
                mode=args.mode,
                language=normalize_locale(eff_lang) if eff_lang else None,
            )
        except (FileNotFoundError, ValueError, UnsafePathError) as exc:
            sess.log_error("cli.export_agent_tasks_error", exc, details={"mode": args.mode})
            print(f"Agent tasks export error: {exc}", file=sys.stderr)
            return EXIT_USAGE_OR_CONFIG_ERROR
        except Exception as exc:
            sess.log_error("cli.export_agent_tasks_fatal", exc, details={"mode": args.mode})
            print(f"Fatal agent tasks export error: {exc}", file=sys.stderr)
            return EXIT_FATAL_ERROR
        sess.log_activity(
            "cli.export_agent_tasks",
            details={
                "mode": pack.mode,
                "total_tasks": pack.total_tasks,
                "parallel_safe_count": pack.parallel_safe_count,
            },
        )
        print(
            f"Exported {pack.total_tasks} AI agent task(s) ({pack.parallel_safe_count} parallel-safe, mode={pack.mode}) "
            f"into {pack.output_dir}"
        )
        return EXIT_OK

    if args.command == "scan":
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

            if args.excludes:
                for pat in args.excludes:
                    if "*" in pat or "?" in pat or "/" in pat or "\\" in pat:
                        if pat not in cfg.excluded_globs:
                            cfg.excluded_globs.append(pat)
                    else:
                        if pat not in cfg.excluded_dirs:
                            cfg.excluded_dirs.append(pat)

            if args.max_file_size is not None:
                cfg.max_file_size_mb = float(args.max_file_size)
            if args.hash_binaries:
                cfg.hash_binaries = True
            if args.no_binary_inspection:
                cfg.inspect_binaries = False
            if args.anonymize_paths:
                cfg.anonymize_paths = True
            eff_scan_lang = getattr(args, "scan_lang", None) or getattr(args, "lang", None)
            if eff_scan_lang:
                cfg.report_language = normalize_locale(eff_scan_lang)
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
            if args.enable_plugins:
                for pid in args.enable_plugins:
                    if pid not in cfg.enabled_plugins:
                        cfg.enabled_plugins.append(pid)
            if args.disable_plugins:
                for pid in args.disable_plugins:
                    if pid not in cfg.disabled_plugins:
                        cfg.disabled_plugins.append(pid)
            if args.enable_languages:
                for lid in args.enable_languages:
                    if lid not in cfg.enabled_languages:
                        cfg.enabled_languages.append(lid)
            if args.disable_languages:
                for lid in args.disable_languages:
                    if lid not in cfg.disabled_languages:
                        cfg.disabled_languages.append(lid)
            if args.migration_mode is not None:
                cfg.migration.mode = args.migration_mode.strip().lower()
            if args.source_language is not None:
                cfg.migration.source_language = args.source_language.strip().lower()
            if args.target_language is not None:
                cfg.migration.target_language = args.target_language.strip().lower()
            if args.source_standard is not None:
                cfg.migration.source_standard = args.source_standard.strip().lower()
            if args.target_standard is not None:
                cfg.migration.target_standard = args.target_standard.strip().lower()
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

    return EXIT_USAGE_OR_CONFIG_ERROR
