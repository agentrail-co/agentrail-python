# Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
"""Opt-in CLI evidence for Actor Trust checkpoints."""

import hmac
import os
import sys
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path
from secrets import token_bytes
from tempfile import NamedTemporaryFile

from .trust_types import TrustCliStartedBy


def detect_cli_started_by(*, environ: Mapping[str, str] | None = None, is_tty: bool | None = None) -> TrustCliStartedBy:
    """Classify the local invocation using agent markers, CI and stdin."""
    env = os.environ if environ is None else environ
    if any(env.get(key) for key in ("CLAUDECODE", "CODEX_THREAD_ID", "CURSOR_AGENT", "AGENTRAIL_AGENT")):
        return "agent"
    if env.get("CI", "").lower() not in ("", "0", "false", "no"):
        return "ci"
    return "terminal" if ((sys.stdin is not None and sys.stdin.isatty()) if is_tty is None else is_tty) else "script"


def get_cli_machine_id(namespace: str = "agentrail") -> str:
    """Derive a namespace-scoped ID from a private, persistent local seed."""
    directory = Path.home() / ".agentrail"
    seed_path = directory / "trust-machine-seed"
    try:
        seed = seed_path.read_bytes()
    except FileNotFoundError:
        directory.mkdir(mode=0o700, exist_ok=True)
        with NamedTemporaryFile(dir=directory, delete=False) as temporary:
            temporary.write(token_bytes(32))
            temporary_path = Path(temporary.name)
        try:
            # Another CLI process may have initialized the seed first.
            with suppress(FileExistsError):
                seed_path.hardlink_to(temporary_path)
        finally:
            temporary_path.unlink()
        seed = seed_path.read_bytes()
    if len(seed) != 32:
        raise ValueError("Invalid Agentrail CLI machine seed")
    return hmac.digest(seed, namespace.encode(), "sha256").hex()
