"""Standalone launcher for the Flet GUI (desktop native window by default, or --web)."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

if getattr(sys, "frozen", False):
    # Portable standalone bundle: store preferences/exports alongside the executable if writable
    _exe_dir = Path(sys.executable).resolve().parent
    if "HERMITCORE_HOME" not in os.environ:
        _portable_cfg = _exe_dir / "config"
        try:
            _portable_cfg.mkdir(parents=True, exist_ok=True)
            os.environ["HERMITCORE_HOME"] = str(_portable_cfg)
        except OSError:
            pass
else:
    # Ensure repository root and `src/` are importable even without `pip install -e .`
    REPO_ROOT = Path(__file__).resolve().parents[2]
    SRC_DIR = REPO_ROOT / "src"
    for _p in (str(REPO_ROOT), str(SRC_DIR)):
        if _p not in sys.path:
            sys.path.insert(0, _p)


def main() -> int:
    parser = argparse.ArgumentParser(description="Launch the Flet GUI for hermitcore.")
    parser.add_argument(
        "--web",
        action="store_true",
        default=False,
        help="Open the Flet interface in a local web browser instead of a native desktop window.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8550,
        help="Localhost port when running with --web (default: 8550).",
    )
    args = parser.parse_args()

    try:
        import flet as ft
    except ImportError:
        print(
            "Flet is not installed in this Python interpreter.\n"
            "Install it with:\n"
            "  py -3.11 -m pip install --user -r frontend/flet_app/requirements.txt",
            file=sys.stderr,
        )
        return 1

    from frontend.flet_app.app import create_flet_app
    from hermitcore.service import AuditBackendService

    backend = AuditBackendService()
    app_entry = create_flet_app(backend=backend)
    runner = getattr(ft, "run", None)
    try:
        if runner is not None:
            if args.web:
                runner(app_entry, view=ft.AppView.WEB_BROWSER, port=args.port)
            else:
                runner(app_entry)
        else:
            # Fallback for legacy Flet 0.2x
            if args.web:
                ft.app(target=app_entry, view=ft.AppView.WEB_BROWSER, port=args.port)
            else:
                ft.app(target=app_entry)
    except Exception as exc:
        backend.log_error(
            "gui.launch_error",
            message=str(exc),
            error_type=type(exc).__name__,
            details={"web": bool(args.web), "port": int(args.port)},
        )
        raise
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
