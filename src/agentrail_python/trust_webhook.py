# Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
"""Authenticate and parse Actor Trust revocation webhooks."""

import hashlib
import hmac
import json
import re
import time
from collections.abc import Sequence
from typing import cast

from ._trust_validation import GRANT_STATES, non_empty, nullable_text, positive_int, timestamp, uuid_string
from .trust_types import TrustGrantRevokedWebhook, TrustHeaders


def verify_trust_webhook(
    raw_body: bytes | str,
    headers: TrustHeaders | str | None,
    secrets: str | Sequence[str],
    *,
    tolerance_sec: int = 300,
    now: float | None = None,
) -> bool:
    """Authenticate the exact received bytes with every configured rotation secret."""
    timestamps: list[int] = []
    signatures: list[bytes] = []
    if isinstance(headers, str) or headers is None:
        signature_header = headers
    else:
        values = next((value for name, value in headers.items() if name.lower() == "x-agentrail-trust-signature"), "")
        signature_header = values if isinstance(values, str) else ",".join(values)
    for part in (signature_header or "").split(","):
        key, _, value = part.strip().partition("=")
        if key == "t" and re.fullmatch(r"[0-9]{1,16}", value):
            timestamps.append(int(value))
        elif key == "v1" and re.fullmatch(r"[a-fA-F0-9]{64}", value):
            signatures.append(bytes.fromhex(value))
    if (
        len(timestamps) != 1
        or not signatures
        or abs(int(time.time() if now is None else now) - timestamps[0]) > tolerance_sec
    ):
        return False
    raw = raw_body.encode() if isinstance(raw_body, str) else raw_body
    message = str(timestamps[0]).encode("ascii") + b"." + raw
    matched = False
    for secret in (secrets,) if isinstance(secrets, str) else secrets:
        if secret:
            expected = hmac.new(secret.encode(), message, hashlib.sha256).digest()
            for candidate in signatures:
                matched |= hmac.compare_digest(expected, candidate)
    return matched


def parse_trust_grant_revoked_webhook(raw_body: bytes | str) -> TrustGrantRevokedWebhook:
    """Parse an authenticated body, raising ValueError for invalid payloads."""
    try:
        decoded: object = json.loads(raw_body)
    except RecursionError as error:
        raise ValueError("Actor Trust webhook exceeds JSON nesting limits") from error
    if not isinstance(decoded, dict):
        raise ValueError("Expected an Actor Trust grant revocation object")
    body = cast(dict[str, object], decoded)
    if not (
        body.keys()
        == {
            "type",
            "workspaceId",
            "accountHash",
            "accountKind",
            "previousState",
            "version",
            "reason",
            "checkpointId",
            "occurredAt",
        }
        and body["type"] == "trust.grant.revoked"
        and uuid_string(body["workspaceId"])
        and non_empty(body["accountHash"])
        and body["accountKind"] in ("user", "org")
        and body["previousState"] in GRANT_STATES
        and positive_int(body["version"])
        and nullable_text(body["reason"])
        and (body["checkpointId"] is None or uuid_string(body["checkpointId"]))
        and timestamp(body["occurredAt"])
    ):
        raise ValueError("Invalid Actor Trust grant revocation payload")
    return cast(TrustGrantRevokedWebhook, decoded)
