"""Module entry point for `python -m hermitcore`."""

from __future__ import annotations

import sys

from hermitcore.cli import main

if __name__ == "__main__":
    sys.exit(main())
