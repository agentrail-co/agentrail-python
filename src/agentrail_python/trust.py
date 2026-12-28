# Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
"""Server-side Actor Trust checkpoints and webhook authentication."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import math
import re
import time
from collections import OrderedDict
from collections.abc import Callable, Generator, Mapping, Sequence
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
from threading import Lock
from types import TracebackType
from typing import TYPE_CHECKING, Any, Literal, cast
from urllib.parse import parse_qs, quote, urlsplit
from uuid import uuid4

import requests
from urllib3.exceptions import HTTPError as UrllibHTTPError
from urllib3.exceptions import ReadTimeoutError as UrllibReadTimeout

from ._cli import read_cli_header
from ._options import CaptureCode, CaptureError, http_endpoint, report_capture_error
from ._suppression import reporting
from ._trust_validation import GRANT_STATES, non_empty, nullable_text, positive_int, timestamp, uuid_string
from .trust_types import (
    TrustAccountKind,
    TrustCheckpointInput,
    TrustCheckpointOutcome,
    TrustDegradedReason,
    TrustGrant,
    TrustGrantOutcome,
    TrustHeaders,
)
from .trust_webhook import verify_trust_webhook as verify_trust_webhook  # noqa: PLC0414

if TYPE_CHECKING:
    import httpx

DEFAULT_TRUST_ENDPOINT = "https://api.agentrail.co"
_MAX_RESPONSE_BYTES = 256 * 1024


class _InvalidResponse(ValueError):
    """Response exceeded the supported size or used unexpected encoding."""


def _append_response(body: bytearray, chunk: bytes, deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise TimeoutError("Actor Trust request deadline exceeded")
    if len(body) + len(chunk) > _MAX_RESPONSE_BYTES:
        raise _InvalidResponse("Actor Trust response exceeded the size limit")
    body.extend(chunk)


def _check_response_encoding(encoding: str | None) -> None:
    if encoding is not None and encoding.lower() != "identity":
        raise _InvalidResponse("Expected an uncompressed Actor Trust response")


def _preserve_bearer(request: requests.PreparedRequest) -> requests.PreparedRequest:
    return request


def _refuse_redirect(response: requests.Response, **_kwargs: Any) -> requests.Response:
    # Requests otherwise drains redirect bodies even when allow_redirects is false.
    if response.is_redirect:
        response.headers.pop("Location", None)
    return response


_MODES = ("active", "shadow")
_ACTIONS = (
    "allow",
    "allow_sandbox",
    "allow_with_owner_invite",
    "require_owner_claim",
    "step_up",
    "withhold_free_tier",
    "block",
)
_ACTOR_CLASSES = ("human", "delegated_agent", "autonomous_agent", "crawler", "spoofed", "unknown")
_ACCOUNTABILITIES = ("verified_operator", "claimed_owner", "anonymous_agent", "none")
_DISPOSITIONS = (
    "welcome_delegated_agent",
    "welcome_evaluating_agent",
    "crawler",
    "suspicious_scraper_or_prober",
    "malicious_spoofer",
    "unknown",
)
_RISK_LEVELS = ("low", "medium", "high", "critical")
_CONFIDENCES = ("low", "medium", "high")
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
    parsed: object = json.loads(raw)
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
    if "pAgent" in body and (type(p_agent) not in (int, float) or not 0 <= cast(float, p_agent) <= 1):
        return None
    return body


def _degraded(on_error: Callable[[CaptureError], None] | None, code: CaptureCode) -> TrustCheckpointOutcome:
    report_capture_error(on_error, CaptureError(code, "trust", 1))
    return {
        "degraded": True,
        "mode": "active",
        "enforced": False,
        "actorClass": "unknown",
        "accountability": "none",
        "behavioralDisposition": "unknown",
        "rung": 1,
        "riskLevel": "low",
        "confidence": "low",
        "recommendedAction": "allow",
        "signals": [],
        "reasons": [],
        "matchedRule": None,
        "shadowRuleMatches": [],
        "cluster": {"primaryClusterId": None, "linkedAccounts24h": 0},
        "engineVersion": "degraded",
    }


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
    trusted_proxy_hops: int = 0,
    trust_cloudflare_header: bool = False,
    trust_peer_address: bool = False,
    ip: str | None = None,
) -> dict[str, Any]:
    """Extract checkpoint fields from an ASGI scope, WSGI environ or framework request.

    Client IP headers are read only when ``trusted_proxy_headers=True``.
    ``trusted_proxy_hops`` skips that many entries from the right of
    X-Forwarded-For. Trust CF-Connecting-IP only when a trusted Cloudflare edge
    overwrites it and direct traffic cannot reach the origin. The TCP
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
        if name == ":authority" or (name and re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name)):
            name = name.lower()
            names.append(name)
            value = raw_value.decode("latin-1") if isinstance(raw_value, bytes) else raw_value
            if isinstance(value, str):
                if name == "x-forwarded-for" and name in headers:
                    headers[name] += "," + value
                elif name == "x-agentrail-cli" and name in headers:
                    headers[name] = ""
                else:
                    headers.setdefault(name, value)
    facts: dict[str, Any] = {}
    if names:
        facts["headerNames"] = names[:100]
    if type(trusted_proxy_hops) is not int or trusted_proxy_hops < 0:
        raise ValueError("Expected trusted_proxy_hops to be a nonnegative integer")
    forwarded: tuple[str | None, ...] = ()
    if trusted_proxy_headers:
        chain = headers.get("x-forwarded-for", "").split(",")
        selected = chain[-1 - trusted_proxy_hops] if len(chain) > trusted_proxy_hops else None
        cloudflare = (headers.get("cf-connecting-ip"),) if trust_cloudflare_header else ()
        forwarded = (*cloudflare, selected)
    peer_candidates = (peer,) if trust_peer_address else ()
    for candidate in (ip,) if ip is not None else (*forwarded, *peer_candidates):
        address = _text(candidate, 64)
        if address and "%" not in address:
            try:
                facts["ip"] = str(ipaddress.ip_address(address))
            except ValueError:
                continue
            break
    for header, field, limit in (
        ("user-agent", "userAgent", 1024),
        ("mcp-protocol-version", "mcpProtocolVersion", 64),
        ("host", "authority", 255),
        (":authority", "authority", 255),
        ("signature", "signature", 4096),
        ("signature-input", "signatureInput", 2048),
        ("signature-agent", "signatureAgent", 512),
        ("x-agentrail-edge-attestation", "edgeAttestation", 4096),
        ("x-agentrail-cli-machine-id", "cliMachineId", 128),
    ):
        if value := _text(headers.get(header), limit):
            facts[field] = value
    started_by = _text(headers.get("x-agentrail-cli-started-by"), 16)
    if started_by in ("agent", "ci", "terminal", "script"):
        facts["cliStartedBy"] = started_by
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
        if (token := _text(value, 128)) and re.fullmatch(r"[a-zA-Z0-9._-]+", token):
            result["selfTestToken"] = token
            break
    return result


incoming_request = extract_trust_request


class TrustClientConfigError(ValueError):
    """Invalid server-side credentials or client configuration."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class _CachedGrant:
    grant: TrustGrant | None
    etag: str | None
    expires_at: float
    confirmed_at: float


def _wire_fields(fields: Mapping[str, Any]) -> dict[str, Any]:
    return {re.sub(r"_([a-z])", lambda match: match[1].upper(), key): value for key, value in fields.items()}


def _checked_status(status: int) -> None:
    if status in (401, 403):
        raise TrustClientConfigError(f"Server API key refused (HTTP {status})", status)


def _parse_grant(decoded: object, kind: TrustAccountKind) -> TrustGrant | None:
    if not isinstance(decoded, dict):
        return None
    body = cast(dict[str, object], decoded)
    clusters = body.get("evidenceClusterIds")
    fields = {
        "accountHash",
        "accountKind",
        "state",
        "version",
        "effectiveTier",
        "reason",
        "evidenceClusterIds",
        "lastCheckpointId",
        "createdAt",
    }
    if not (
        fields <= body.keys()
        and non_empty(body["accountHash"])
        and body["accountKind"] == kind
        and body["state"] in GRANT_STATES
        and positive_int(body["version"])
        and nullable_text(body["effectiveTier"])
        and nullable_text(body["reason"])
        and isinstance(clusters, list)
        and all(uuid_string(item) for item in cast(list[object], clusters))
        and (body["lastCheckpointId"] is None or uuid_string(body["lastCheckpointId"]))
        and timestamp(body["createdAt"])
    ):
        return None
    return cast(TrustGrant, {field: body[field] for field in fields})


class _TrustState:
    def __init__(
        self,
        secret_key: str,
        *,
        endpoint: str = DEFAULT_TRUST_ENDPOINT,
        timeout: float = 1.0,
        trusted_proxy_headers: bool = False,
        trusted_proxy_hops: int = 0,
        trust_cloudflare_header: bool = False,
        trust_peer_address: bool = False,
        on_error: Callable[[CaptureError], None] | None = None,
        on_degraded: Callable[[TrustDegradedReason, Exception], None] | None = None,
        max_pending_replays: int = 256,
        max_entries: int = 1024,
        cache_ttl: float = 60.0,
        max_stale_ttl: float = 300.0,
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
        self._trusted_proxy_hops = trusted_proxy_hops
        self._trust_cloudflare_header = trust_cloudflare_header
        for capacity in (max_pending_replays, max_entries, trusted_proxy_hops):
            if type(capacity) is not int or capacity < 0:
                raise TrustClientConfigError("Expected nonnegative integer replay, cache and proxy limits")
        for ttl in (cache_ttl, max_stale_ttl):
            if isinstance(ttl, bool) or math.isnan(ttl) or ttl < 0:
                raise TrustClientConfigError("Expected nonnegative replay and cache settings")
        self._grant_url = endpoint.rstrip("/") + "/v1/trust/grants"
        self._on_degraded = on_degraded
        self._max_pending_replays = max_pending_replays
        self._max_entries = max_entries
        self._cache_ttl = cache_ttl
        self._max_stale_ttl = max_stale_ttl
        self._lock = Lock()
        self._pending: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._grants: OrderedDict[tuple[TrustAccountKind, str], _CachedGrant] = OrderedDict()
        self._flushing = False
        self._grant_generation = 0

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._secret_key}", "Accept-Encoding": "identity"}

    def _notify(self, reason: TrustDegradedReason, error: Exception) -> None:
        if self._on_degraded is not None:
            try:
                with reporting():
                    self._on_degraded(reason, error)
            except Exception:  # noqa: BLE001 - diagnostic callback can raise arbitrary application errors
                # A diagnostic callback must not replace a fail-open result.
                pass

    def _checkpoint_failure(
        self,
        body: dict[str, Any],
        replay: bool,
        reason: TrustDegradedReason,
        error: Exception,
        *,
        retryable: bool = False,
    ) -> TrustCheckpointOutcome:
        retryable = retryable or reason in ("network_error", "timeout")
        key = cast(str, body["idempotencyKey"])
        if replay and not retryable:
            self._finish_replay(key, body)
        if not replay and retryable and self._max_pending_replays:
            with self._lock:
                self._pending.setdefault(key, deepcopy(body))
                if len(self._pending) > self._max_pending_replays:
                    self._pending.popitem(last=False)
        self._notify(reason, error)
        return _degraded(
            self._on_error, "trust_invalid_response" if reason.startswith("invalid_") else "trust_unavailable"
        )

    def _checkpoint_response(
        self, body: dict[str, Any], replay: bool, status: int, content: bytes
    ) -> TrustCheckpointOutcome:
        if status in (401, 403) and replay:
            self._finish_replay(cast(str, body["idempotencyKey"]), body)
        _checked_status(status)
        if status != 200:
            return self._checkpoint_failure(
                body,
                replay,
                "http_error",
                ValueError(f"HTTP {status}"),
                retryable=status in (408, 429) or 500 <= status < 600,
            )
        try:
            verdict = _parse_verdict(content)
        except (ValueError, RecursionError) as error:
            return self._checkpoint_failure(body, replay, "invalid_json", error)
        if verdict is None:
            return self._checkpoint_failure(body, replay, "invalid_response", ValueError("Invalid checkpoint verdict"))
        return cast(TrustCheckpointOutcome, {**verdict, "degraded": False})

    @contextmanager
    def _replay_batch(self) -> Generator[list[tuple[str, dict[str, Any]]]]:
        with self._lock:
            claimed = not self._flushing
            batch = list(self._pending.items()) if claimed else []
            if claimed:
                self._flushing = True
        try:
            yield batch
        finally:
            if claimed:
                with self._lock:
                    self._flushing = False

    def _still_queued(self, key: str, body: dict[str, Any]) -> bool:
        with self._lock:
            return self._pending.get(key) is body

    def _finish_replay(self, key: str, body: dict[str, Any]) -> None:
        with self._lock:
            if self._pending.get(key) is body:
                del self._pending[key]

    def invalidate_grant(self, account_id: str, *, account_kind: TrustAccountKind = "user") -> None:
        """Evict the cached standing decision for one account."""
        with self._lock:
            self._grants.pop((account_kind, account_id), None)
            self._grant_generation += 1

    def invalidate_grant_by_hash(self, account_hash: str) -> None:
        """Evict cached decisions named by a verified grant revocation webhook."""
        with self._lock:
            for key, entry in list(self._grants.items()):
                if entry.grant is not None and entry.grant["accountHash"] == account_hash:
                    del self._grants[key]
            self._grant_generation += 1

    def _cached_grant(self, key: tuple[TrustAccountKind, str]) -> tuple[_CachedGrant | None, int]:
        with self._lock:
            entry = self._grants.get(key)
            if entry is not None:
                self._grants.move_to_end(key)
            return entry, self._grant_generation

    def _grant_request(
        self, account_id: str, account_kind: TrustAccountKind, entry: _CachedGrant | None
    ) -> tuple[str, dict[str, str]]:
        # Dot segments would be normalized by HTTP clients before sending.
        if account_kind not in ("user", "org"):
            raise ValueError("Expected account_kind to be user or org")
        if account_id in ("", ".", ".."):
            raise ValueError("Expected an account ID that can be encoded as a path segment")
        url = f"{self._grant_url}/{quote(account_id, safe='')}?accountKind={account_kind}"
        headers = self._headers()
        if entry is not None and entry.etag is not None:
            headers["If-None-Match"] = entry.etag
        return url, headers

    def _grant_failure(
        self,
        key: tuple[TrustAccountKind, str],
        entry: _CachedGrant | None,
        generation: int,
        reason: TrustDegradedReason,
        error: Exception,
        *,
        retryable: bool = False,
    ) -> TrustGrantOutcome:
        self._notify(reason, error)
        retryable = retryable or reason in ("network_error", "timeout")
        if retryable and entry is not None:
            with self._lock:
                if (
                    self._grant_generation == generation
                    and self._grants.get(key) is entry
                    and time.monotonic() - entry.confirmed_at < self._max_stale_ttl
                ):
                    return {"grant": deepcopy(entry.grant), "from_cache": True, "degraded": True}
        return {"grant": None, "from_cache": False, "degraded": True}

    def _grant_response(
        self,
        key: tuple[TrustAccountKind, str],
        entry: _CachedGrant | None,
        status: int,
        content: bytes,
        etag: str | None,
        generation: int,
    ) -> TrustGrantOutcome:
        _checked_status(status)
        from_cache = status == 304 and entry is not None and entry.etag is not None
        if from_cache and entry is not None:
            grant = entry.grant
            etag = etag or entry.etag
        elif status == 404:
            grant = None
        elif status == 200:
            try:
                grant = _parse_grant(json.loads(content), key[0])
            except (ValueError, RecursionError) as error:
                return self._grant_failure(key, entry, generation, "invalid_json", error)
            if grant is None:
                return self._grant_failure(
                    key, entry, generation, "invalid_response", ValueError("Invalid trust grant")
                )
        else:
            return self._grant_failure(
                key,
                entry,
                generation,
                "http_error",
                ValueError(f"HTTP {status}"),
                retryable=status in (408, 429) or 500 <= status < 600,
            )
        with self._lock:
            current = self._grants.get(key)
            if generation == self._grant_generation and (current is entry or current is None):
                now = time.monotonic()
                self._grants[key] = _CachedGrant(grant, etag, now + self._cache_ttl, now)
                self._grants.move_to_end(key)
                if len(self._grants) > self._max_entries:
                    self._grants.popitem(last=False)
        return {"grant": deepcopy(grant), "from_cache": from_cache, "degraded": False}

    def _checkpoint_body(
        self,
        payload: TrustCheckpointInput | Mapping[str, Any],
        *,
        incoming_request: Any = None,
        trusted_proxy_headers: bool | None = None,
        trusted_proxy_hops: int | None = None,
        trust_cloudflare_header: bool | None = None,
        trust_peer_address: bool | None = None,
        ip: str | None = None,
        mcp_protocol_version: str | None = None,
        mcp_capabilities: Sequence[str] | None = None,
        cli_started_by: Literal["agent", "ci", "terminal", "script"] | None = None,
        cli_machine_id: str | None = None,
        self_test_token: str | None = None,
    ) -> dict[str, Any]:
        fields = dict(cast(Mapping[str, Any], payload))
        headers = cast(TrustHeaders | None, fields.pop("incoming_headers", None))
        url = cast(str | None, fields.pop("incoming_url", None))
        input_ip = fields.pop("incoming_ip", None)
        input_proxy = fields.pop("trusted_proxy_headers", None)
        input_hops = cast(int | None, fields.pop("trusted_proxy_hops", None))
        input_cloudflare = cast(bool | None, fields.pop("trust_cloudflare_header", None))
        if trusted_proxy_hops is None:
            trusted_proxy_hops = self._trusted_proxy_hops if input_hops is None else input_hops
        if trust_cloudflare_header is None:
            trust_cloudflare_header = self._trust_cloudflare_header if input_cloudflare is None else input_cloudflare
        if trusted_proxy_headers is None:
            trusted_proxy_headers = input_proxy
        if ip is None:
            ip = input_ip
        body = _wire_fields(fields)
        for key in ("request", "behaviour", "provenance"):
            if body.get(key) is None:
                body.pop(key, None)
            else:
                body[key] = _wire_fields(body[key])
        url_authority = None
        if headers is not None or url is not None:
            pairs = [
                (name, value if isinstance(value, str) else ", ".join(value))
                for name, value in (headers.items() if headers is not None else ())
            ]
            try:
                parsed_url = urlsplit(url) if url else None
                query = parsed_url.query if parsed_url else ""
                if parsed_url and parsed_url.hostname:
                    url_authority = _text(parsed_url.netloc.rsplit("@", 1)[-1], 255)
            except ValueError:
                query = ""
            incoming_request = {"headers": pairs, "query_string": query}
        if incoming_request is not None:
            extracted = extract_trust_request(
                incoming_request,
                trusted_proxy_headers=(
                    self._trusted_proxy_headers if trusted_proxy_headers is None else trusted_proxy_headers
                ),
                trusted_proxy_hops=trusted_proxy_hops,
                trust_cloudflare_header=trust_cloudflare_header,
                trust_peer_address=self._trust_peer_address if trust_peer_address is None else trust_peer_address,
                ip=ip,
            )
            facts = extracted.get("request", {})
            if url_authority is not None:
                facts.setdefault("authority", url_authority)
            if facts:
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
        if not body.get("idempotencyKey"):
            body["idempotencyKey"] = str(uuid4())
        return body


class TrustClient(_TrustState):
    """Synchronous Actor Trust client with a bounded in-memory replay queue."""

    def __init__(
        self,
        secret_key: str,
        *,
        endpoint: str = DEFAULT_TRUST_ENDPOINT,
        timeout: float = 1.0,
        trusted_proxy_headers: bool = False,
        trusted_proxy_hops: int = 0,
        trust_cloudflare_header: bool = False,
        trust_peer_address: bool = False,
        on_error: Callable[[CaptureError], None] | None = None,
        on_degraded: Callable[[TrustDegradedReason, Exception], None] | None = None,
        max_pending_replays: int = 256,
        max_entries: int = 1024,
        cache_ttl: float = 60.0,
        max_stale_ttl: float = 300.0,
        session: requests.Session | None = None,
    ):
        super().__init__(
            secret_key,
            endpoint=endpoint,
            timeout=timeout,
            trusted_proxy_headers=trusted_proxy_headers,
            trusted_proxy_hops=trusted_proxy_hops,
            trust_cloudflare_header=trust_cloudflare_header,
            trust_peer_address=trust_peer_address,
            on_error=on_error,
            on_degraded=on_degraded,
            max_pending_replays=max_pending_replays,
            max_entries=max_entries,
            cache_ttl=cache_ttl,
            max_stale_ttl=max_stale_ttl,
        )
        self._owns_session = session is None
        self._session = session if session is not None else requests.Session()

    def close(self) -> None:
        if self._owns_session:
            self._session.close()

    def __enter__(self) -> TrustClient:
        return self

    def __exit__(
        self, _exc_type: type[BaseException] | None, _exc: BaseException | None, _tb: TracebackType | None
    ) -> None:
        self.close()

    def checkpoint(
        self,
        payload: TrustCheckpointInput | Mapping[str, Any],
        *,
        incoming_request: Any = None,
        trusted_proxy_headers: bool | None = None,
        trusted_proxy_hops: int | None = None,
        trust_cloudflare_header: bool | None = None,
        trust_peer_address: bool | None = None,
        ip: str | None = None,
        mcp_protocol_version: str | None = None,
        mcp_capabilities: Sequence[str] | None = None,
        cli_started_by: Literal["agent", "ci", "terminal", "script"] | None = None,
        cli_machine_id: str | None = None,
        self_test_token: str | None = None,
    ) -> TrustCheckpointOutcome:
        body = self._checkpoint_body(
            payload,
            incoming_request=incoming_request,
            trusted_proxy_headers=trusted_proxy_headers,
            trusted_proxy_hops=trusted_proxy_hops,
            trust_cloudflare_header=trust_cloudflare_header,
            trust_peer_address=trust_peer_address,
            ip=ip,
            mcp_protocol_version=mcp_protocol_version,
            mcp_capabilities=mcp_capabilities,
            cli_started_by=cli_started_by,
            cli_machine_id=cli_machine_id,
            self_test_token=self_test_token,
        )
        return self._send_checkpoint(body, replay=False)

    def _request(
        self, send: Callable[..., requests.Response], url: str, headers: dict[str, str], **kwargs: Any
    ) -> tuple[int, bytes, str | None]:
        deadline = time.monotonic() + self._timeout
        with (
            reporting(),
            send(
                url,
                headers=headers,
                timeout=self._timeout,
                allow_redirects=False,
                stream=True,
                auth=_preserve_bearer,
                hooks={"response": _refuse_redirect},
                **kwargs,
            ) as response,
        ):
            if response.status_code != 200:
                return response.status_code, b"", response.headers.get("etag")
            _check_response_encoding(response.headers.get("content-encoding"))
            body = bytearray()
            # A buffered read1 returns after one underlying read, so a drip feed
            # cannot keep resetting the per-read timeout without a deadline check.
            read1 = getattr(response.raw, "read1", None)
            chunks = iter(lambda: cast(bytes, read1(8192)), b"") if callable(read1) else response.iter_content(1)
            _append_response(body, b"", deadline)
            for chunk in chunks:
                _append_response(body, chunk, deadline)
            _append_response(body, b"", deadline)
            return response.status_code, bytes(body), response.headers.get("etag")

    def _send_checkpoint(self, body: dict[str, Any], *, replay: bool) -> TrustCheckpointOutcome:
        try:
            status, content, _etag = self._request(self._session.post, self._url, self._headers(), json=body)
        except (requests.Timeout, TimeoutError, UrllibReadTimeout) as error:
            return self._checkpoint_failure(body, replay, "timeout", error)
        except (requests.RequestException, UrllibHTTPError) as error:
            return self._checkpoint_failure(body, replay, "network_error", error)
        except _InvalidResponse as error:
            return self._checkpoint_failure(body, replay, "invalid_response", error)
        return self._checkpoint_response(body, replay, status, content)

    def flush_pending_replays(self) -> int:
        """Retry each queued checkpoint once and return the number delivered."""
        delivered = 0
        with self._replay_batch() as batch:
            for key, body in batch:
                if not self._send_checkpoint(body, replay=True)["degraded"]:
                    self._finish_replay(key, body)
                    delivered += 1
                elif self._still_queued(key, body):
                    # A retryable failure: the service is still unavailable, so
                    # stop rather than wait out a timeout for every entry.
                    break
        return delivered

    def get_grant(
        self, account_id: str, *, account_kind: TrustAccountKind = "user", bypass_cache: bool = False
    ) -> TrustGrantOutcome:
        key = (account_kind, account_id)
        entry, generation = self._cached_grant(key)
        if entry and not bypass_cache and entry.expires_at > time.monotonic():
            return {"grant": deepcopy(entry.grant), "from_cache": True, "degraded": False}
        url, headers = self._grant_request(account_id, account_kind, entry)
        try:
            status, content, etag = self._request(self._session.get, url, headers)
        except (requests.Timeout, TimeoutError, UrllibReadTimeout) as error:
            return self._grant_failure(key, entry, generation, "timeout", error)
        except (requests.RequestException, UrllibHTTPError) as error:
            return self._grant_failure(key, entry, generation, "network_error", error)
        except _InvalidResponse as error:
            return self._grant_failure(key, entry, generation, "invalid_response", error)
        return self._grant_response(key, entry, status, content, etag, generation)


class AsyncTrustClient(_TrustState):
    """Asynchronous Actor Trust client. Install agentrail-python[httpx]."""

    def __init__(
        self,
        secret_key: str,
        *,
        endpoint: str = DEFAULT_TRUST_ENDPOINT,
        timeout: float = 1.0,
        trusted_proxy_headers: bool = False,
        trusted_proxy_hops: int = 0,
        trust_cloudflare_header: bool = False,
        trust_peer_address: bool = False,
        on_error: Callable[[CaptureError], None] | None = None,
        on_degraded: Callable[[TrustDegradedReason, Exception], None] | None = None,
        max_pending_replays: int = 256,
        max_entries: int = 1024,
        cache_ttl: float = 60.0,
        max_stale_ttl: float = 300.0,
        client: httpx.AsyncClient | None = None,
    ):
        try:
            import httpx
        except ModuleNotFoundError as error:
            if error.name != "httpx":
                raise
            raise ImportError("AsyncTrustClient requires httpx: install agentrail-python[httpx]") from error

        super().__init__(
            secret_key,
            endpoint=endpoint,
            timeout=timeout,
            trusted_proxy_headers=trusted_proxy_headers,
            trusted_proxy_hops=trusted_proxy_hops,
            trust_cloudflare_header=trust_cloudflare_header,
            trust_peer_address=trust_peer_address,
            on_error=on_error,
            on_degraded=on_degraded,
            max_pending_replays=max_pending_replays,
            max_entries=max_entries,
            cache_ttl=cache_ttl,
            max_stale_ttl=max_stale_ttl,
        )
        self._owns_client = client is None
        self._client = client if client is not None else httpx.AsyncClient()

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> AsyncTrustClient:
        return self

    async def __aexit__(
        self, _exc_type: type[BaseException] | None, _exc: BaseException | None, _tb: TracebackType | None
    ) -> None:
        await self.aclose()

    async def checkpoint(
        self,
        payload: TrustCheckpointInput | Mapping[str, Any],
        *,
        incoming_request: Any = None,
        trusted_proxy_headers: bool | None = None,
        trusted_proxy_hops: int | None = None,
        trust_cloudflare_header: bool | None = None,
        trust_peer_address: bool | None = None,
        ip: str | None = None,
        mcp_protocol_version: str | None = None,
        mcp_capabilities: Sequence[str] | None = None,
        cli_started_by: Literal["agent", "ci", "terminal", "script"] | None = None,
        cli_machine_id: str | None = None,
        self_test_token: str | None = None,
    ) -> TrustCheckpointOutcome:
        body = self._checkpoint_body(
            payload,
            incoming_request=incoming_request,
            trusted_proxy_headers=trusted_proxy_headers,
            trusted_proxy_hops=trusted_proxy_hops,
            trust_cloudflare_header=trust_cloudflare_header,
            trust_peer_address=trust_peer_address,
            ip=ip,
            mcp_protocol_version=mcp_protocol_version,
            mcp_capabilities=mcp_capabilities,
            cli_started_by=cli_started_by,
            cli_machine_id=cli_machine_id,
            self_test_token=self_test_token,
        )
        return await self._send_checkpoint(body, replay=False)

    async def _request(
        self, method: str, url: str, headers: dict[str, str], **kwargs: Any
    ) -> tuple[int, bytes, str | None]:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            # Not asyncio (trio): a cancelled scope cancels again at the caller's
            # next await, so a cancellation absorbed below is not lost.
            return await self._stream_request(method, url, headers, **kwargs)
        # asyncio delivers a cancellation once. httpcore bounds each read with an
        # anyio cancel scope, which turns a cancellation landing on that deadline
        # into ReadTimeout, and a timeout becomes a degraded result. The request
        # runs in its own task so the caller's cancellation always raises here.
        request = asyncio.ensure_future(self._stream_request(method, url, headers, **kwargs))
        try:
            return await asyncio.shield(request)
        except asyncio.CancelledError:
            request.cancel()
            await asyncio.wait((request,))
            if not request.cancelled():
                # Retrieve the request's own outcome so asyncio does not log it:
                # the caller's cancellation supersedes it and is re-raised.
                request.exception()
            raise

    async def _stream_request(
        self, method: str, url: str, headers: dict[str, str], **kwargs: Any
    ) -> tuple[int, bytes, str | None]:
        # No cancel scope here (see _request): httpx's per-operation timeout and
        # the per-chunk deadline bound the call, as in TrustClient.
        deadline = time.monotonic() + self._timeout
        with reporting():
            async with self._client.stream(
                method,
                url,
                headers=headers,
                timeout=self._timeout,
                follow_redirects=False,
                auth=None,
                **kwargs,  # pyright: ignore[reportArgumentType] - disables client auth
            ) as response:
                if response.status_code != 200:
                    return response.status_code, b"", response.headers.get("etag")
                _check_response_encoding(response.headers.get("content-encoding"))
                body = bytearray()
                _append_response(body, b"", deadline)
                async for chunk in response.aiter_bytes():
                    _append_response(body, chunk, deadline)
                _append_response(body, b"", deadline)
                return response.status_code, bytes(body), response.headers.get("etag")

    async def _send_checkpoint(self, body: dict[str, Any], *, replay: bool) -> TrustCheckpointOutcome:
        import httpx

        try:
            status, content, _etag = await self._request("POST", self._url, self._headers(), json=body)
        except (httpx.TimeoutException, TimeoutError) as error:
            return self._checkpoint_failure(body, replay, "timeout", error)
        except httpx.RequestError as error:
            return self._checkpoint_failure(body, replay, "network_error", error)
        except _InvalidResponse as error:
            return self._checkpoint_failure(body, replay, "invalid_response", error)
        return self._checkpoint_response(body, replay, status, content)

    async def flush_pending_replays(self) -> int:
        """Retry each queued checkpoint once and return the number delivered."""
        delivered = 0
        with self._replay_batch() as batch:
            for key, body in batch:
                if not (await self._send_checkpoint(body, replay=True))["degraded"]:
                    self._finish_replay(key, body)
                    delivered += 1
                elif self._still_queued(key, body):
                    # A retryable failure: the service is still unavailable, so
                    # stop rather than wait out a timeout for every entry.
                    break
        return delivered

    async def get_grant(
        self, account_id: str, *, account_kind: TrustAccountKind = "user", bypass_cache: bool = False
    ) -> TrustGrantOutcome:
        import httpx

        key = (account_kind, account_id)
        entry, generation = self._cached_grant(key)
        if entry and not bypass_cache and entry.expires_at > time.monotonic():
            return {"grant": deepcopy(entry.grant), "from_cache": True, "degraded": False}
        url, headers = self._grant_request(account_id, account_kind, entry)
        try:
            status, content, etag = await self._request("GET", url, headers)
        except (httpx.TimeoutException, TimeoutError) as error:
            return self._grant_failure(key, entry, generation, "timeout", error)
        except httpx.RequestError as error:
            return self._grant_failure(key, entry, generation, "network_error", error)
        except _InvalidResponse as error:
            return self._grant_failure(key, entry, generation, "invalid_response", error)
        return self._grant_response(key, entry, status, content, etag, generation)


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
