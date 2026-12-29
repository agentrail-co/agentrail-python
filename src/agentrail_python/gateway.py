# Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
"""Calls an Agent Gateway sends your server: who made them, and passing that on.

The gateway signs each call of a signed-in customer's agent. Check the signature
offline, against the keys the gateway publishes, then read the call and bind it
while you answer::

    verifier = GatewayVerifier(issuer="https://acme.agents.example.com", audience="https://api.example.com")

    claims = verifier.verify(request.headers)  # None: no signed-in caller
    with attached(read(request.headers, verified_claims=claims)):
        httpx.get(url, headers=outbound_headers())

Decide what a call may do by ``claims`` alone. Everything else a call says of
its caller (``ar.*`` in ``baggage`` or in an MCP message's ``_meta``) is
unsigned: it is read for logs, and never passed on unless the claims prove it.

Reading and passing on use only the OpenTelemetry API, so they work with no
OpenTelemetry SDK set up, and join the traces of one that is. Checking the
signature needs PyJWT: ``pip install "agentrail-python[gateway]"``.
"""

from __future__ import annotations

import base64
import importlib
import json
import math
import re
import time
from collections.abc import Callable, Generator, Iterable, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from threading import Lock
from typing import TYPE_CHECKING, Any, Literal, NamedTuple, cast
from urllib.parse import unquote, unquote_plus

from opentelemetry import baggage as otel_baggage
from opentelemetry import context as otel_context
from opentelemetry import trace
from opentelemetry.baggage.propagation import W3CBaggagePropagator
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

from ._handoff import format_traceparent, parse_traceparent
from ._options import ConfigurationError, http_endpoint, origin_of
from ._suppression import reporting
from ._text import valid_text

if TYPE_CHECKING:
    import requests
    from jwt import PyJWK

ASSERTION_HEADER = "x-agentrail-gateway-assertion"
JWKS_PATH = "/.well-known/gateway-jwks.json"
BAGGAGE_KEYS = ("ar.session", "ar.grant", "ar.agent", "ar.customer")

GatewayHeaders = Mapping[str, str | Sequence[str]] | Iterable[tuple[str | bytes, str | bytes]]
"""Request headers: a framework's own, a dictionary, or an ASGI scope's list of pairs."""

_ALGORITHM = "ES256"
_JWS_TYPE = "gw+jwt"
_SIGNATURE_BYTES = 64
_MAX_TOKEN_BYTES = 16 * 1024
_MAX_JWKS_BYTES = 64 * 1024
# What a key set's own Cache-Control may ask for.
_MIN_MAX_AGE, _MAX_MAX_AGE = 10, 300
# How long calls are refused, rather than each trying again, after a fetch failed.
_RETRY_SECONDS = 1.0
# As the gateway caps what it forwards of a caller's own context.
_MAX_CONTEXT_BYTES = 8192
_MAX_BAGGAGE_MEMBERS = 64

_BEARER = re.compile(r"bearer[ \t]+(.*)", re.IGNORECASE | re.DOTALL)
_MAX_AGE = re.compile(r"(?:^|[\s,])max-age=(\"?)([0-9]+)\1(?:$|[\s,])", re.IGNORECASE)
_VISIBLE_ASCII = re.compile(r"[\x21-\x7e]+")
_HEADER_TEXT = re.compile(r"[\t\x20-\x7e]*")
_NOT_ALPHANUMERIC = re.compile(rb"[^A-Za-z0-9]")
# Whitespace, control and zero-width characters, the byte order mark included.
_INVISIBLE = re.compile(r"[\s\x00-\x1f\x7f-\x9f\xad\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]+")

_CALL = otel_context.create_key("agentrail-gateway-call")


class GatewayVerificationError(Exception):
    """A call carries an assertion that is not valid for this server: refuse the call.

    ``reason`` names the first check it failed: ``malformed``, ``alg``, ``typ``,
    ``kid``, ``signature``, ``jwks`` (the gateway's keys could not be read, so
    nothing is known of the token), or the claim, such as ``iss``, ``aud`` or
    ``exp``. ``header`` is the header the assertion came in.
    """

    def __init__(self, reason: str, header: str = ASSERTION_HEADER) -> None:
        super().__init__(f"Agentrail gateway assertion refused: {reason}")
        self.reason = reason
        self.header = header


@dataclass(frozen=True)
class VerifiedGatewayClaims:
    """What the gateway signed. Load data by ``user_id``."""

    subject: str
    """The customer, as an id Agentrail makes for your workspace."""
    user_id: str
    """The same customer, by your sign-in provider's user id."""
    agent_id: str
    """The agent, by the client ID it signs in with."""
    agent_grade: str
    verification_method: str
    grant_id: str
    session_hash: str
    scopes: tuple[str, ...]
    jti: str
    issued_at: int
    expires_at: int
    agent_identity_id: str | None = None
    """The agent, as an id Agentrail makes for your workspace. None from an older gateway."""


@dataclass(frozen=True)
class GatewayCaller:
    """Who a call says it is from. An unproven one has only the ids its baggage names."""

    subject: str | None = None
    user_id: str | None = None
    agent_id: str | None = None
    agent_identity_id: str | None = None
    agent_grade: str | None = None
    verification_method: str | None = None
    grant_id: str | None = None
    session_hash: str | None = None
    scopes: tuple[str, ...] | None = None


@dataclass(frozen=True)
class GatewayCall:
    """One call, or one MCP message, as ``read`` takes it."""

    proven: bool
    """Whether ``caller`` is the verified claims. When False, use it for logs only."""
    mismatch: bool
    """Whether a proven call also carried an ``ar.*`` value that is not its claim's."""
    caller: GatewayCaller | None
    traceparent: str | None
    tracestate: str | None
    baggage: str | None
    """The caller's own baggage, as sent, without any ``ar.*`` member."""
    parent_from: Literal["http", "meta"] | None
    """``meta`` when the message names a parent the HTTP headers do not, as each of a batch does."""


@dataclass(frozen=True)
class GatewayKeySetResponse:
    """What a ``fetch`` of the gateway's key set answers. It must follow no redirect."""

    status: int
    body: bytes
    cache_control: str | None = None


class _KeySet(NamedTuple):
    keys: Mapping[str, PyJWK]
    expires_at: float


class GatewayVerifier:
    """Checks the gateway's signature on a call. Make one per process; it is thread-safe.

    ``issuer`` is your gateway's address and ``audience`` this server's own
    origin as the gateway calls it, both without a path. They come from your
    configuration, never from a token: every workspace's calls are signed with
    the same keys, so only ``issuer`` tells yours from another's.

    The keys are read from ``jwks_url`` (by default the gateway's own address)
    and held for as long as its ``Cache-Control`` says, between 10 and 300
    seconds, else ``cache_ttl_seconds``. A key they do not hold is looked for
    again at most once per ``refresh_cooldown_seconds``. While the keys have
    expired and cannot be read, every call is refused.

    ``verify`` blocks while it reads the keys. In a coroutine, call it with
    ``await asyncio.to_thread(verifier.verify, headers)``.

    For tests, ``jwks`` is a key set to use instead of fetching one, ``fetch``
    replaces the HTTP request, and ``now`` the clock, in Unix seconds.
    """

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        jwks_url: str | None = None,
        clock_skew_seconds: float = 30,
        cache_ttl_seconds: float = 60,
        refresh_cooldown_seconds: float = 10,
        timeout_seconds: float = 5.0,
        fetch: Callable[[str, float], GatewayKeySetResponse] | None = None,
        jwks: Mapping[str, object] | None = None,
        now: Callable[[], float] | None = None,
    ) -> None:
        if not _is_origin(issuer) or not issuer.startswith("https://"):
            raise ConfigurationError("Use the gateway's https origin as issuer: no path, slash, port 443 or capitals.")
        if not _is_origin(audience):
            raise ConfigurationError("Use this server's origin as audience: no path, slash, default port or capitals.")
        url = issuer + JWKS_PATH if jwks_url is None else jwks_url
        endpoint = http_endpoint(url)
        if endpoint is None or endpoint.scheme != "https":
            raise ConfigurationError("Use an absolute https jwks_url without credentials, query or fragment.")
        if isinstance(clock_skew_seconds, bool) or not 0 <= clock_skew_seconds < math.inf:
            raise ConfigurationError("Expected clock_skew_seconds to be zero or more.")
        for seconds in (cache_ttl_seconds, refresh_cooldown_seconds, timeout_seconds):
            if isinstance(seconds, bool) or not 0 < seconds < math.inf:
                raise ConfigurationError("Expected positive cache, cooldown and timeout seconds.")
        self._issuer = issuer
        self._audience = audience
        self._url = url
        self._skew = clock_skew_seconds
        self._ttl = cache_ttl_seconds
        self._cooldown = refresh_cooldown_seconds
        self._timeout = timeout_seconds
        self._fetch = fetch or _fetch
        self._jwks = jwks
        self._now = now or time.time
        self._lock = Lock()
        # Replaced whole, so a call whose key is held reads it without the lock.
        self._held: _KeySet | None = None
        self._refresh_at = self._retry_at = -math.inf

    def verify(self, headers: GatewayHeaders) -> VerifiedGatewayClaims | None:
        """The claims of a signed-in call, or None when it carries no assertion.

        ``Authorization: Bearer`` is read only when the assertion header is
        absent, and only for a token whose type says it is an assertion: any
        other is your application's own, for your own check. Raises
        ``GatewayVerificationError`` for an assertion that is not valid for this
        server, and for anything else in the assertion header.
        """
        _require_pyjwt()
        found = _token(headers)
        if found is None:
            return None
        token, header = found
        try:
            return self._claims(self._payload(token))
        except GatewayVerificationError as error:
            error.header = header
            raise

    def _payload(self, token: str) -> dict[str, Any]:
        """The payload of a token this gateway signed."""
        import jwt

        parts = token.split(".", 3) if len(token) <= _MAX_TOKEN_BYTES else []
        segments = [raw for raw in map(_segment, parts) if raw is not None]
        header = _json_object(segments[0]) if len(parts) == len(segments) == 3 else None
        if header is None:
            raise GatewayVerificationError("malformed")
        if header.get("alg") != _ALGORITHM:
            raise GatewayVerificationError("alg")
        if header.get("typ") != _JWS_TYPE:
            raise GatewayVerificationError("typ")
        # Extensions this reader does not know, so must not ignore.
        if "crit" in header or header.get("b64") is False:
            raise GatewayVerificationError("malformed")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid or not valid_text(kid, _MAX_TOKEN_BYTES):
            raise GatewayVerificationError("kid")
        # Before the key is looked up, which may ask the gateway for its keys.
        if len(segments[2]) != _SIGNATURE_BYTES:
            raise GatewayVerificationError("signature")
        key = self._key(kid)
        try:
            jwt.PyJWS().decode_complete(token, key, algorithms=[_ALGORITHM])
        except jwt.InvalidTokenError as error:
            raise GatewayVerificationError("signature") from error
        claims = _json_object(segments[1])
        if claims is None:
            raise GatewayVerificationError("malformed")
        return claims

    def _claims(self, claims: Mapping[str, Any]) -> VerifiedGatewayClaims:
        if claims.get("iss") != self._issuer:
            raise GatewayVerificationError("iss")
        if claims.get("aud") != self._audience:
            raise GatewayVerificationError("aud")
        now = self._now()
        times = {name: claims.get(name) for name in ("exp", "iat", "nbf") if name != "nbf" or name in claims}
        for name, value in times.items():
            if type(value) is not int or (value <= now - self._skew if name == "exp" else value > now + self._skew):
                raise GatewayVerificationError(name)
        if claims["exp"] <= claims["iat"]:
            raise GatewayVerificationError("exp")

        def text(name: str) -> str:
            value = claims.get(name)
            # A customer may have agreed to no scope; every other claim says something.
            if not isinstance(value, str) or not valid_text(value, _MAX_TOKEN_BYTES) or not (value or name == "scope"):
                raise GatewayVerificationError(name)
            return value

        return VerifiedGatewayClaims(
            subject=text("sub"),
            user_id=text("user_id"),
            agent_id=text("agent_id"),
            agent_identity_id=text("agent_identity_id") if "agent_identity_id" in claims else None,
            agent_grade=text("agent_grade"),
            verification_method=text("verification_method"),
            grant_id=text("grant_id"),
            session_hash=text("session_hash"),
            scopes=tuple(scope for scope in text("scope").split(" ") if scope),
            jti=text("jti"),
            issued_at=claims["iat"],
            expires_at=claims["exp"],
        )

    def _key(self, kid: str) -> PyJWK:
        held = self._held
        if held is None or kid not in held.keys or time.monotonic() >= held.expires_at:
            with self._lock:
                held = self._key_set(kid)
        key = held.keys.get(kid)
        if key is None:
            raise GatewayVerificationError("kid")
        return key

    def _key_set(self, kid: str) -> _KeySet:
        """The keys to look for ``kid`` in, read again when they must be. Holds the lock."""
        held, now = self._held, time.monotonic()
        if held is not None and now < held.expires_at:
            if kid in held.keys or now < self._refresh_at:
                return held
            # Before the fetch, so that one that fails counts too: anyone can
            # send a key ID nobody has.
            self._refresh_at = now + self._cooldown
        elif now < self._retry_at:
            raise GatewayVerificationError("jwks")
        try:
            self._held = held = self._load()
        except GatewayVerificationError:
            self._retry_at = time.monotonic() + _RETRY_SECONDS
            raise
        return held

    def _load(self) -> _KeySet:
        if self._jwks is not None:
            return _KeySet(_usable_keys(self._jwks), math.inf)
        try:
            response = self._fetch(self._url, self._timeout)
        except Exception as error:  # an application's fetch raises whatever its HTTP client does
            raise GatewayVerificationError("jwks") from error
        document = _json_object(response.body) if len(response.body) <= _MAX_JWKS_BYTES else None
        if response.status != 200 or document is None:
            raise GatewayVerificationError("jwks")
        asked = _MAX_AGE.search(response.cache_control or "")
        # Not int(), which refuses thousands of digits.
        ttl = min(max(float(asked[2]), _MIN_MAX_AGE), _MAX_MAX_AGE) if asked else self._ttl
        return _KeySet(_usable_keys(document), time.monotonic() + ttl)


create_gateway_verifier = GatewayVerifier


def read(
    headers: GatewayHeaders,
    meta: Mapping[str, object] | None = None,
    verified_claims: VerifiedGatewayClaims | None = None,
) -> GatewayCall:
    """What a call says of its caller and its trace.

    ``meta`` is an MCP message's own ``params._meta``: each message of a batch
    has its own. Its ``traceparent``, with the ``tracestate`` and ``baggage``
    beside it, comes before the headers'. ``verified_claims`` is what
    ``GatewayVerifier.verify`` returned for these headers; without it, or from a
    gateway too old to sign ``agent_identity_id``, nothing is proven.
    """
    fields = meta or {}
    parents = _values(headers, "traceparent")
    http = _Carrier.of(
        parents[0] if len(parents) == 1 else None,  # two parents name none
        ",".join(_values(headers, "tracestate")),
        ",".join(_values(headers, "baggage")),
    )
    message = _Carrier.of(fields.get("traceparent"), fields.get("tracestate"), fields.get("baggage"))
    carrier = http if message.traceparent is None else message
    parent_from = None
    if carrier.traceparent is not None:
        # The gateway writes a single message's parent in both: that is the request's.
        parent_from = "http" if carrier.traceparent == http.traceparent else "meta"
    proven = verified_claims is not None and bool(verified_claims.agent_identity_id)
    if verified_claims is not None and proven:
        caller = GatewayCaller(
            subject=verified_claims.subject,
            user_id=verified_claims.user_id,
            agent_id=verified_claims.agent_id,
            agent_identity_id=verified_claims.agent_identity_id,
            agent_grade=verified_claims.agent_grade,
            verification_method=verified_claims.verification_method,
            grant_id=verified_claims.grant_id,
            session_hash=verified_claims.session_hash,
            scopes=verified_claims.scopes,
        )
        trusted = _trusted(caller)
    else:
        # The gateway writes its own members after the caller's: the last one stands.
        said = dict(carrier.reserved)
        session, grant, agent, customer = (said.get(key) or None for key in BAGGAGE_KEYS)
        caller = GatewayCaller(subject=customer, agent_identity_id=agent, grant_id=grant, session_hash=session)
        trusted = {}
    repeated = [*http.reserved, *message.reserved, *((_name(key), value) for key, value in fields.items())]
    return GatewayCall(
        proven=proven,
        mismatch=any(name in trusted and value != trusted[name] for name, value in repeated),
        caller=None if caller == GatewayCaller() else caller,
        traceparent=carrier.traceparent,
        tracestate=carrier.tracestate,
        baggage=_own_baggage(carrier, trusted),
        parent_from=parent_from,
    )


@contextmanager
def attached(call: GatewayCall) -> Generator[GatewayCall]:
    """Bind ``call`` to the OpenTelemetry context for the block, asyncio tasks started in it included.

    Its parent becomes the current span and its baggage the current baggage, so
    an OpenTelemetry SDK's spans and clients continue it. The span your
    framework's instrumentation started for the same HTTP request stays current,
    unless ``call`` is a message with a parent of its own: it only shares that
    span's trace. Any ``ar.*`` baggage already there is dropped.
    """
    context = otel_context.set_value(_CALL, call)
    for key in otel_baggage.get_all(context):
        if _name(key).startswith("ar."):
            context = otel_baggage.remove_baggage(key, context)
    context = W3CBaggagePropagator().extract(_baggage(call), context)
    if call.parent_from == "meta" or _local_span(call) is None:
        context = TraceContextTextMapPropagator().extract(_stored_trace(call), context)
    token = otel_context.attach(context)
    try:
        yield call
    finally:
        otel_context.detach(token)


def current() -> GatewayCall | None:
    """The call ``attached`` bound here, or None."""
    call = otel_context.get_value(_CALL)
    return call if isinstance(call, GatewayCall) else None


def outbound_headers(call: GatewayCall | None = None) -> dict[str, str]:
    """The headers that continue ``call``, by default the current one, on a request of yours.

    The parent is your active OpenTelemetry span when that is part of ``call``,
    else the call's own. The gateway's ``ar.*`` baggage goes with a proven call
    only. The assertion and ``Authorization`` never do. Send these to your own
    services, not to others'.
    """
    call = current() if call is None else call
    headers = {} if call is None else _stored_trace(call)
    span = _local_span(call)
    if span is not None:
        state = span.trace_state.to_header()
        headers = {
            "traceparent": format_traceparent(span.trace_id, span.span_id, span.trace_flags),
            **({"tracestate": state} if state else {}),
        }
    return headers if call is None else {**headers, **_baggage(call)}


def outbound_meta(call: GatewayCall | None = None) -> dict[str, str]:
    """As ``outbound_headers``, for the ``params._meta`` of an MCP message you send."""
    call = current() if call is None else call
    return {**outbound_headers(call), **({} if call is None else _proven(call))}


class _Carrier(NamedTuple):
    """The trace context of the HTTP headers, or of one message's ``_meta``."""

    traceparent: str | None
    tracestate: str | None
    own: list[str]
    """The caller's own baggage members, as sent."""
    reserved: list[tuple[str, str]]
    """The ``ar.*`` members, decoded, whoever wrote them."""

    @classmethod
    def of(cls, traceparent: object, tracestate: object, baggage: object) -> _Carrier:
        parent = parse_traceparent(traceparent) if isinstance(traceparent, str) else None
        state = None
        if (
            parent is not None
            and isinstance(tracestate, str)
            and tracestate.strip()
            and len(tracestate) <= _MAX_CONTEXT_BYTES
            and _HEADER_TEXT.fullmatch(tracestate)
        ):
            state = tracestate
        own: list[str] = []
        reserved: list[tuple[str, str]] = []
        for sent in baggage.split(",") if isinstance(baggage, str) else ():
            member = sent.strip()
            key, equals, value = member.partition("=")
            name = _name(key)
            if equals and name.startswith("ar."):
                reserved.append((name, unquote(value.partition(";")[0].strip())))
            # A JSON string can hold what a header cannot, such as a line break.
            elif equals and _HEADER_TEXT.fullmatch(member):
                own.append(member)
        traceparent = None if parent is None else format_traceparent(parent.trace_id, parent.span_id, parent.flags)
        return cls(traceparent, state, own, reserved)


def _name(key: str) -> str:
    """A baggage key as the loosest reader downstream takes it.

    OpenTelemetry's Python and JavaScript propagators percent-decode and trim a
    key, and Python's reads ``+`` as a space: ``%61r.agent`` is ``ar.agent`` to them.
    """
    return _INVISIBLE.sub("", unquote_plus(key)).lower()


def _trusted(caller: GatewayCaller) -> dict[str, str]:
    """The ``ar.*`` values of a proven caller."""
    values = (caller.session_hash, caller.grant_id, caller.agent_identity_id, caller.subject)
    return {key: value for key, value in zip(BAGGAGE_KEYS, values, strict=True) if value is not None}


def _proven(call: GatewayCall) -> dict[str, str]:
    return _trusted(call.caller) if call.proven and call.caller is not None else {}


def _member(key: str, value: str) -> str:
    """One baggage member, all but ASCII letters and digits percent-encoded, as the gateway writes it."""
    return f"{key}={_NOT_ALPHANUMERIC.sub(lambda byte: b'%%%02X' % byte[0][0], value.encode()).decode()}"


def _own_baggage(carrier: _Carrier, trusted: Mapping[str, str]) -> str | None:
    """The caller's own members, as many as fit beside the gateway's."""
    size = sum(len(_member(key, value)) + 1 for key, value in trusted.items())
    kept: list[str] = []
    for member in carrier.own[: _MAX_BAGGAGE_MEMBERS - len(trusted)]:
        size += len(member) + 1
        if size > _MAX_CONTEXT_BYTES:
            break
        kept.append(member)
    return ",".join(kept) or None


def _baggage(call: GatewayCall) -> dict[str, str]:
    members = [call.baggage] if call.baggage else []
    members += [_member(key, value) for key, value in _proven(call).items()]
    return {"baggage": ",".join(members)} if members else {}


def _local_span(call: GatewayCall | None) -> trace.SpanContext | None:
    """The active span, when it is one of this process's own and part of ``call``.

    A remote one is only a parent that some call came with. The spans of the HTTP
    request and of a batch's other messages share a message's trace, so when it
    has a parent of its own, only spans started while it is bound are part of it.
    """
    active = trace.get_current_span().get_span_context()
    if not active.is_valid or active.is_remote:
        return None
    bound = current() is call
    parent = None if call is None else parse_traceparent(call.traceparent)
    if call is None or parent is None:
        return active if bound else None
    return active if active.trace_id == parent.trace_id and (bound or call.parent_from == "http") else None


def _stored_trace(call: GatewayCall) -> dict[str, str]:
    if call.traceparent is None:
        return {}
    return {"traceparent": call.traceparent, **({"tracestate": call.tracestate} if call.tracestate else {})}


def _values(headers: GatewayHeaders, name: str) -> list[str]:
    """Every value of one header, in order."""
    # A Mapping is Iterable too, of its keys, which the type checker cannot rule out here.
    pairs = cast(
        Iterable[tuple[str | bytes, str | bytes | Sequence[str]]],
        headers.items() if isinstance(headers, Mapping) else headers,
    )
    values: list[str] = []
    for key, value in pairs:
        if (key.decode("latin-1") if isinstance(key, bytes) else key).lower() == name:
            lines = (value,) if isinstance(value, (str, bytes)) else value
            values += (line.decode("latin-1") if isinstance(line, bytes) else line for line in lines)
    return values


def _token(headers: GatewayHeaders) -> tuple[str, str] | None:
    """The token to check and the header it came in. Two of one header name none, and are refused."""
    assertions = _values(headers, ASSERTION_HEADER)
    if assertions:
        return assertions[0] if len(assertions) == 1 else "", ASSERTION_HEADER
    credentials = _values(headers, "authorization")
    bearers = [match[1] for value in credentials if (match := _BEARER.fullmatch(value.strip()))]
    assertions = [token for token in bearers if _says_it_is_an_assertion(token)]
    if assertions:
        return assertions[0] if len(credentials) == 1 else "", "authorization"
    return None


def _says_it_is_an_assertion(token: str) -> bool:
    """Whether a bearer token is the gateway's to check, by its type alone, in any case."""
    head = token.partition(".")[0]
    raw = _segment(head) if len(head) <= _MAX_TOKEN_BYTES else None
    header = None if raw is None else _json_object(raw)
    kind = None if header is None else header.get("typ")
    return isinstance(kind, str) and kind.lower() == _JWS_TYPE


def _is_origin(value: str) -> bool:
    """Whether ``value`` is an origin exactly as the gateway writes one, so that it can equal a claim."""
    parts = http_endpoint(value) if _VISIBLE_ASCII.fullmatch(value) else None
    return parts is not None and parts.port != 0 and origin_of(parts) == value


def _segment(text: str) -> bytes | None:
    """The bytes of a JWS segment, or None when it is not base64url as JWS writes it."""
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        return None
    # The decoder skips what is not base64url and ignores unused bits, so only what reads back is.
    return raw if base64.urlsafe_b64encode(raw).rstrip(b"=") == text.encode() else None


def _json_object(raw: bytes) -> dict[str, Any] | None:
    """The JSON object ``raw`` holds, or None when it holds none, or one that readers take differently."""

    def fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
        found = dict(pairs)
        if len(found) != len(pairs):
            raise ValueError("A JSON object names a key twice")
        return found

    def refuse(constant: str) -> object:
        raise ValueError(f"{constant} is not JSON")

    try:
        decoded: object = json.loads(raw.decode(), object_pairs_hook=fields, parse_constant=refuse)
    except (ValueError, RecursionError):
        return None
    return cast(dict[str, Any], decoded) if isinstance(decoded, dict) else None


def _require_pyjwt() -> None:
    for module in ("jwt", "cryptography"):
        try:
            importlib.import_module(module)
        except ModuleNotFoundError as error:
            if error.name != module:
                raise
            raise ImportError(
                'Checking a gateway assertion needs PyJWT: pip install "agentrail-python[gateway]"'
            ) from error


def _usable_keys(document: Mapping[str, object]) -> dict[str, PyJWK]:
    """The ES256 signing keys of a key set, by key ID."""
    import jwt

    entries = document.get("keys")
    if not isinstance(entries, list):
        raise GatewayVerificationError("jwks")
    keys: dict[str, PyJWK] = {}
    for entry in cast(list[object], entries):
        if not isinstance(entry, dict):
            continue
        key = cast(dict[str, object], entry)
        kid, x, y = key.get("kid"), key.get("x"), key.get("y")
        if (
            key.get("kty") == "EC"
            and key.get("crv") == "P-256"
            and key.get("use") in (None, "sig")
            and key.get("alg") in (None, _ALGORITHM)
            and isinstance(kid, str)
            and isinstance(x, str)
            and isinstance(y, str)
        ):
            try:
                keys[kid] = jwt.PyJWK({"kty": "EC", "crv": "P-256", "x": x, "y": y}, _ALGORITHM)
            except (jwt.PyJWTError, ValueError):
                continue  # not a point on the curve: no token can be checked with it
    return keys


def _without_location(response: requests.Response, **_: object) -> requests.Response:
    # requests reads a redirect's whole body, even one it is told not to follow.
    response.headers.pop("Location", None)
    return response


def _fetch(url: str, timeout: float) -> GatewayKeySetResponse:
    """GET the key set, following no redirect and reading no more than it may hold."""
    import requests

    deadline = time.monotonic() + timeout
    with (
        reporting(),
        requests.get(
            url,
            headers={"Accept": "application/json", "Accept-Encoding": "identity"},
            timeout=timeout,
            allow_redirects=False,
            stream=True,
            auth=lambda request: request,  # the keys are public: send no .netrc credentials
            hooks={"response": _without_location},
        ) as response,
    ):
        if response.status_code != 200:
            return GatewayKeySetResponse(response.status_code, b"")
        body = bytearray()
        # read1 returns after one read, so a drip feed cannot outlast the deadline
        # by resetting the per-read timeout. urllib3 1 has none. Either decodes a
        # body that a proxy compressed all the same.
        read1 = getattr(response.raw, "read1", None)
        chunks = (
            iter(lambda: cast(bytes, read1(8192, decode_content=True)), b"")
            if callable(read1)
            else response.iter_content(1)
        )
        for chunk in chunks:
            body += chunk
            if time.monotonic() >= deadline:
                raise TimeoutError("The gateway's key set took too long")
            if len(body) > _MAX_JWKS_BYTES:
                break  # the verifier refuses it for its size
        return GatewayKeySetResponse(response.status_code, bytes(body), response.headers.get("cache-control"))
