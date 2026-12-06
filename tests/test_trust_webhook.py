# Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.

import hmac
import json

import pytest

from agentrail_python import parse_trust_grant_revoked_webhook, verify_trust_webhook


def test_revocation_authenticates_rotating_headers_and_exact_bytes():
    event = {
        "type": "trust.grant.revoked",
        "workspaceId": "3f8df706-278f-44ea-9b41-2424b4650c96",
        "accountHash": "example",
        "accountKind": "org",
        "previousState": "granted",
        "version": 2,
        "reason": None,
        "checkpointId": None,
        "occurredAt": "2026-01-01T00:00:00.000Z",
    }
    raw = json.dumps(event).encode()
    signature = hmac.digest(b"old-example", b"123." + raw, "sha256").hex()
    headers = {"X-Agentrail-Trust-Signature": [f"t=123,v1={'0' * 64}", f"v1={signature}"]}
    assert verify_trust_webhook(raw, headers, ["new-example", "old-example"], now=423)
    assert not verify_trust_webhook(raw, headers, "old-example", now=424)
    assert not verify_trust_webhook(raw + b" ", headers, "old-example", now=123)
    assert not verify_trust_webhook(raw, {}, "old-example", now=123)
    assert parse_trust_grant_revoked_webhook(raw) == event
    with pytest.raises(ValueError, match="Invalid Actor Trust"):
        parse_trust_grant_revoked_webhook(json.dumps({**event, "version": True}))


def test_revocation_parser_rejects_excessive_nesting():
    with pytest.raises(ValueError, match="nesting limits"):
        parse_trust_grant_revoked_webhook(b"[" * 10000 + b"]" * 10000)
