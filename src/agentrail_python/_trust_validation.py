# Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
"""Validation shared by the grant endpoint and revocation webhook."""

from datetime import datetime
from uuid import UUID

GRANT_STATES = ("provisional", "sandbox", "granted", "withheld", "revoked")


def non_empty(value: object) -> bool:
    return isinstance(value, str) and bool(value)


def nullable_text(value: object) -> bool:
    return value is None or non_empty(value)


def positive_int(value: object) -> bool:
    return type(value) is int and value > 0


def uuid_string(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return str(UUID(value)) == value.lower()
    except ValueError:
        return False


def timestamp(value: object) -> bool:
    if not isinstance(value, str) or "T" not in value or not value.endswith("Z"):
        return False
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return True
