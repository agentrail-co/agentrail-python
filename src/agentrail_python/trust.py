# Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
"""Server-side Actor Trust checkpoints and webhook authentication."""

from __future__ import annotations

import hmac
import ipaddress
import json
import math
import re
import time
from collections.abc import Callable, Mapping, Sequence
from types import TracebackType
from typing import Any, Literal, cast
from urllib.parse import parse_qs

import requests

from ._cli import read_cli_header
from ._options import CaptureCode, CaptureError, http_endpoint, report_capture_error
from ._suppression import reporting

DEFAULT_TRUST_ENDPOINT = "https://api.agentrail.co"

_MODES = frozenset({"active", "shadow"})
_ACTIONS = frozenset(
    {
        "allow",
        "allow_sandbox",
        "allow_with_owner_invite",
        "require_owner_claim",
        "step_up",
        "withhold_free_tier",
        "block",
    }
)
_ACTOR_CLASSES = frozenset({"human", "delegated_agent", "autonomous_agent", "crawler", "spoofed", "unknown"})
_ACCOUNTABILITIES = frozenset({"verified_operator", "claimed_owner", "anonymous_agent", "none"})
_DISPOSITIONS = frozenset(
    {
        "welcome_delegated_agent",
        "welcome_evaluating_agent",
        "crawler",
        "suspicious_scraper_or_prober",
        "malicious_spoofer",
        "unknown",
    }
)
_RISK_LEVELS = frozenset({"low", "medium", "high", "critical"})
_CONFIDENCES = frozenset({"low", "medium", "high"})
_MAX_SAFE_INT = 9_007_199_254_740_991
_CLI_STARTED_BY = {"agent": "agent", "ci": "ci", "interactive": "terminal", "non-interactive": "script"}


def _non_empty_str(value: object) -> bool:
    return type(value) is str and len(value) > 0


def _strict_int(value: object, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def _valid_rule(value: object) -> bool:
    if not isinstance(value, dict):
        return False
    rule = cast(dict[str, object], value)
    return (
        _non_empty_str(rule.get("ruleId"))
        and _non_empty_str(rule.get("ruleName"))
        and rule.get("mode") in _MODES
        and _strict_int(rule.get("rung"), 1, 3)
        and rule.get("recommendedAction") in _ACTIONS
    )


def _valid_reason(value: object) -> bool:
    if not isinstance(value, dict):
        return False
    reason = cast(dict[str, object], value)
    return _non_empty_str(reason.get("signal")) and _non_empty_str(reason.get("summary"))


def _parse_verdict(raw: bytes) -> dict[str, Any] | None:
    try:
        parsed: object = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(parsed, dict):
        return None
    body = cast(dict[str, Any], parsed)
    signals = body.get("signals")
    reasons = body.get("reasons")
    matched_rule = body.get("matchedRule")
    shadow_matches = body.get("shadowRuleMatches")
    cluster = body.get("cluster")
    p_agent = body.get("pAgent")
    if not (
        _non_empty_str(body.get("checkpointId"))
        and body.get("mode") in _MODES
        and type(body.get("enforced")) is bool
        and body.get("actorClass") in _ACTOR_CLASSES
        and body.get("accountability") in _ACCOUNTABILITIES
        and body.get("behavioralDisposition") in _DISPOSITIONS
        and _strict_int(body.get("rung"), 1, 3)
        and body.get("riskLevel") in _RISK_LEVELS
        and body.get("confidence") in _CONFIDENCES
        and body.get("recommendedAction") in _ACTIONS
        and isinstance(signals, list)
        and all(_non_empty_str(item) for item in cast(list[object], signals))
        and isinstance(reasons, list)
        and all(_valid_reason(item) for item in cast(list[object], reasons))
        and "matchedRule" in body
        and (matched_rule is None or _valid_rule(matched_rule))
        and isinstance(shadow_matches, list)
        and all(_valid_rule(item) for item in cast(list[object], shadow_matches))
        and isinstance(cluster, dict)
        and _non_empty_str(body.get("engineVersion"))
    ):
        return None
    cluster_dict = cast(dict[str, object], cluster)
    primary_id = cluster_dict.get("primaryClusterId")
    if not (
        "primaryClusterId" in cluster_dict
        and (primary_id is None or _non_empty_str(primary_id))
        and _strict_int(cluster_dict.get("linkedAccounts24h"), 0, _MAX_SAFE_INT)
    ):
        return None
    if p_agent is not None and (
        type(p_agent) not in (int, float) or not math.isfinite(p_agent) or not 0 <= p_agent <= 1
    ):
        return None
    return body


def _degraded(on_error: Callable[[CaptureError], None] | None, code: CaptureCode) -> dict[str, Any]:
    report_capture_error(on_error, CaptureError(code, "trust", 1))
    return dict(
        degraded=True,
        mode="active",
        enforced=False,
        actorClass="unknown",
        accountability="none",
        behavioralDisposition="unknown",
        rung=1,
        riskLevel="low",
        confidence="low",
        recommendedAction="allow",
        signals=[],
        reasons=[],
        matchedRule=None,
        shadowRuleMatches=[],
        cluster={"primaryClusterId": None, "linkedAccounts24h": 0},
        engineVersion="degraded",
    )


def _text(value: object, limit: int) -> str | None:
    if isinstance(value, bytes):
        value = value.decode("latin-1")
    if isinstance(value, str):
        value = value.strip()
        if value and len(value) <= limit and value.isprintable():
            return value
    return None


def extract_trust_request(
    incoming_request: Any,
    *,
    trusted_proxy_headers: bool = False,
    trust_peer_address: bool = False,
    ip: str | None = None,
) -> dict[str, Any]:
    """Extract checkpoint fields from an ASGI scope, WSGI environ or framework request.

    Client IP headers are read only when ``trusted_proxy_headers=True``. The TCP
    peer address (``REMOTE_ADDR`` / ASGI ``client``) is read only when
    ``trust_peer_address=True`` (safe only when no reverse proxy sits in front
    of the app). Prefer passing an explicit ``ip`` resolved by your framework.
    """
    raw = getattr(
        incoming_request,
        "scope",
        getattr(incoming_request, "environ", getattr(incoming_request, "META", incoming_request)),
    )
    if not isinstance(raw, Mapping):
        raise TypeError("Expected a framework request, WSGI environ or ASGI scope")
    scope = cast(Mapping[str, Any], raw)
    if "headers" in scope:
        pairs = scope["headers"]
        client = scope.get("client")
        peer = cast(Sequence[object], client)[0] if isinstance(client, (list, tuple)) and client else None
        query = scope.get("query_string", b"")
    else:
        pairs = [(k[5:].replace("_", "-"), v) for k, v in scope.items() if k.startswith("HTTP_")]
        pairs.extend((k.replace("_", "-"), scope[k]) for k in ("CONTENT_TYPE", "CONTENT_LENGTH") if k in scope)
        peer = scope.get("REMOTE_ADDR")
        query = scope.get("QUERY_STRING", "")
    headers: dict[str, str] = {}
    names: list[str] = []
    for key, raw_value in pairs:
        name = _text(key, 128)
        if name and re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            name = name.lower()
            names.append(name)
            value = raw_value.decode("latin-1") if isinstance(raw_value, bytes) else raw_value
            if isinstance(value, str):
                if name == "x-agentrail-cli" and name in headers:
                    headers[name] = ""
                else:
                    headers.setdefault(name, value)
    facts: dict[str, Any] = {}
    if names:
        facts["headerNames"] = names[:100]
    forwarded = (
        (headers.get("cf-connecting-ip"), headers.get("x-forwarded-for", "").split(",")[0], headers.get("x-real-ip"))
        if trusted_proxy_headers
        else ()
    )
    peer_candidates = (peer,) if trust_peer_address else ()
    for candidate in (ip,) if ip is not None else (*forwarded, *peer_candidates):
        address = _text(candidate, 64)
        if address and "%" not in address:
            try:
                facts["ip"] = str(ipaddress.ip_address(address))
            except ValueError:
                continue
            break
    for header, field, limit in (("user-agent", "userAgent", 1024), ("mcp-protocol-version", "mcpProtocolVersion", 64)):
        if value := _text(headers.get(header), limit):
            facts[field] = value
    cli = read_cli_header(headers.get("x-agentrail-cli"), trust=True)
    if cli:
        facts["cliStartedBy"] = _CLI_STARTED_BY[cli.mode]
        if cli.machine_id:
            facts["cliMachineId"] = cli.machine_id
    result: dict[str, Any] = {"request": facts} if facts else {}
    for cookie in headers.get("cookie", "").split(";"):
        name, _, value = cookie.strip().partition("=")
        if name == "agentrail_at" and (token := _text(value, 4096)):
            result["actorToken"] = token
            break
    params = parse_qs(query.decode("latin-1") if isinstance(query, bytes) else query)
    tokens = [
        headers.get("x-agentrail-self-test"),
        *params.get("agentrail_self_test", [])[:1],
        *params.get("agentrail_test", [])[:1],
    ]
    for value in tokens:
        if token := _text(value, 128):
            result["selfTestToken"] = token
            break
    return result


incoming_request = extract_trust_request


class TrustClientConfigError(ValueError):
    """Invalid server-side credentials or client configuration."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class TrustClient:
    def __init__(
        self,
        secret_key: str,
        *,
        endpoint: str = DEFAULT_TRUST_ENDPOINT,
        timeout: float = 0.4,
        trusted_proxy_headers: bool = False,
        trust_peer_address: bool = False,
        on_error: Callable[[CaptureError], None] | None = None,
        session: requests.Session | None = None,
    ):
        trimmed_key = secret_key.strip()
        if not trimmed_key:
            raise TrustClientConfigError("Expected a non-empty Agentrail server secret key")
        if http_endpoint(endpoint) is None or timeout <= 0:
            raise TrustClientConfigError("Expected an absolute HTTP(S) endpoint and a positive timeout")
        self._on_error = on_error
        self._secret_key = trimmed_key
        self._url = endpoint.rstrip("/") + "/v1/trust/checkpoints"
        self._timeout = timeout
        self._trusted_proxy_headers = trusted_proxy_headers
        self._trust_peer_address = trust_peer_address
        self._owns_session = session is None
        self._session = session if session is not None else requests.Session()

    def close(self) -> None:
        if self._owns_session:
            self._session.close()

    def __enter__(self) -> TrustClient:
        return self

    def __exit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc: BaseException | None,
        _tb: TracebackType | None,
    ) -> None:
        self.close()

    def checkpoint(
        self,
        payload: Mapping[str, Any],
        *,
        incoming_request: Any = None,
        trusted_proxy_headers: bool | None = None,
        trust_peer_address: bool | None = None,
        ip: str | None = None,
        mcp_protocol_version: str | None = None,
        mcp_capabilities: Sequence[str] | None = None,
        cli_started_by: Literal["agent", "ci", "terminal", "script"] | None = None,
        cli_machine_id: str | None = None,
        self_test_token: str | None = None,
    ) -> dict[str, Any]:
        body = dict(payload)
        if incoming_request is not None:
            extracted = extract_trust_request(
                incoming_request,
                trusted_proxy_headers=(
                    self._trusted_proxy_headers if trusted_proxy_headers is None else trusted_proxy_headers
                ),
                trust_peer_address=self._trust_peer_address if trust_peer_address is None else trust_peer_address,
                ip=ip,
            )
            if facts := extracted.get("request"):
                body["request"] = {**facts, **body.get("request", {})}
            body = {**extracted, **body}
        facts = dict(body.get("request", {}))
        if ip is not None:
            facts["ip"] = ip
        if mcp_protocol_version is not None:
            facts["mcpProtocolVersion"] = mcp_protocol_version
        if mcp_capabilities is not None:
            facts["mcpCapabilities"] = list(mcp_capabilities)
        if cli_started_by is not None:
            facts["cliStartedBy"] = cli_started_by
        if cli_machine_id is not None:
            facts["cliMachineId"] = cli_machine_id
        if facts:
            body["request"] = facts
        if self_test_token is not None:
            body["selfTestToken"] = self_test_token
        try:
            with reporting():
                response = self._session.post(
                    self._url,
                    json=body,
                    headers={"Authorization": f"Bearer {self._secret_key}"},
                    timeout=self._timeout,
                    allow_redirects=False,
                )
        except requests.RequestException:
            return _degraded(self._on_error, "trust_unavailable")
        if response.status_code in (401, 403):
            raise TrustClientConfigError(f"Server API key refused (HTTP {response.status_code})", response.status_code)
        if response.status_code != 200:
            return _degraded(self._on_error, "trust_unavailable")
        verdict = _parse_verdict(response.content)
        if verdict is None:
            return _degraded(self._on_error, "trust_invalid_response")
        return {**verdict, "degraded": False}


create_trust_client = TrustClient


def effective_trust_action(outcome: Mapping[str, Any]) -> str:
    if not outcome.get("enforced"):
        return "allow"
    return cast(str, outcome["recommendedAction"])


_GUIDANCE: dict[str, tuple[int, str, str]] = {
    "allow_sandbox": (
        200,
        "sandbox_access_granted",
        "Sandbox access granted. Ask a workspace owner to confirm full access.",
    ),
    "allow_with_owner_invite": (
        200,
        "owner_confirmation_requested",
        "Access granted while awaiting owner confirmation.",
    ),
    "require_owner_claim": (
        403,
        "owner_claim_required",
        "A human account owner must claim this agent before continuing.",
    ),
    "step_up": (
        403,
        "verification_required",
        "Additional account verification is required before completing this action.",
    ),
    "withhold_free_tier": (
        402,
        "free_tier_withheld",
        "Account created without complimentary credits. Add a payment method or verify ownership to unlock credits.",
    ),
    "block": (403, "access_blocked", "This request cannot be completed automatically."),
}


def format_agent_trust_response(
    outcome: Mapping[str, Any],
    claim_url: str | None = None,
    *,
    mcp_endpoint: str | None = None,
    docs_url: str | None = None,
) -> dict[str, Any] | None:
    action = effective_trust_action(outcome)
    if action == "allow":
        return None
    status, code, message = _GUIDANCE[action]
    if claim_url and action in ("require_owner_claim", "allow_with_owner_invite", "allow_sandbox"):
        message += " Share the claim URL with the account owner."
    body: dict[str, Any] = dict(action=action, code=code, message=message)
    for key, url in (("claimUrl", claim_url), ("mcpEndpoint", mcp_endpoint), ("docsUrl", docs_url)):
        if url:
            body[key] = url
    return {"status": status, "body": body}


def verify_trust_webhook(
    payload: bytes | str,
    signature_header: str | None,
    secrets: str | Sequence[str],
    *,
    tolerance_sec: int = 300,
    now: float | None = None,
) -> bool:
    """Authenticate the exact received bytes with every configured rotation secret."""
    timestamps: list[int] = []
    signatures: list[bytes] = []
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
    raw = payload.encode() if isinstance(payload, str) else payload
    message = str(timestamps[0]).encode("ascii") + b"." + raw
    matched = False
    for secret in (secrets,) if isinstance(secrets, str) else secrets:
        if secret:
            expected = hmac.digest(secret.encode(), message, "sha256")
            for candidate in signatures:
                matched |= hmac.compare_digest(expected, candidate)
    return matched
