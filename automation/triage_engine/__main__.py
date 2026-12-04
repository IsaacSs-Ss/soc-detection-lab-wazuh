"""Ejecución como módulo: ``python -m automation.triage_engine``."""

from __future__ import annotations

import sys

from .main import cli

if __name__ == "__main__":
    sys.exit(cli())
