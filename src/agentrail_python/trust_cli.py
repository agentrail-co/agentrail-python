# Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
"""Opt-in CLI evidence for Actor Trust checkpoints."""

import hashlib
import os
import sys
from collections.abc import Mapping
from uuid import getnode

from .trust_types import TrustCliStartedBy


def detect_cli_started_by(*, environ: Mapping[str, str] | None = None, is_tty: bool | None = None) -> TrustCliStartedBy:
    """Classify the local invocation using agent markers, CI and stdin."""
    env = os.environ if environ is None else environ
    if any(env.get(key) for key in ("CLAUDECODE", "CODEX_THREAD_ID", "CURSOR_AGENT", "AGENTRAIL_AGENT")):
        return "agent"
    if env.get("CI", "").lower() not in ("", "0", "false", "no"):
        return "ci"
    return "terminal" if (sys.stdin.isatty() if is_tty is None else is_tty) else "script"


def get_cli_machine_id(*, namespace: str = "agentrail") -> str:
    """Return a hashed local machine identifier. Use a CLI-specific namespace."""
    return hashlib.sha256(f"{namespace}:{getnode():012x}".encode()).hexdigest()
