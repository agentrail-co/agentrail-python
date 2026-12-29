# Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
"""Calls an Agent Gateway sends: the assertion, what a call says, and what goes on."""

from __future__ import annotations

import asyncio
import json
import ssl
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import asdict, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import jwt
import pytest
import trustme
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm
from opentelemetry import baggage as otel_baggage
from opentelemetry import context as otel_context
from opentelemetry import trace
from opentelemetry.propagate import inject
from opentelemetry.sdk.trace import TracerProvider
from starlette.datastructures import Headers
from werkzeug.datastructures import EnvironHeaders

from agentrail_python import ConfigurationError, gateway
from agentrail_python.gateway import (
    GatewayCall,
    GatewayKeySetResponse,
    GatewayVerificationError,
    GatewayVerifier,
    attached,
    current,
    outbound_headers,
    outbound_meta,
    read,
)
from support import CONTRACT

CALL: dict[str, Any] = CONTRACT["gatewayCall"]
WIRE = CALL["wire"]
NOW: int = CALL["nowUnixSeconds"]
TOKEN: str = CALL["validToken"]["token"]
CASES = {case["name"]: case for case in CALL["propagationCases"]}
UNKNOWN_KID = next(case["token"] for case in CALL["invalidTokens"] if case["name"] == "unknown_kid")
CLAIMS: dict[str, Any] = jwt.decode(TOKEN, options={"verify_signature": False})
PARENT = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
OTHER_PARENT = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
# A key of these tests' own, for tokens the contract has no vector for.
KEY = ec.generate_private_key(ec.SECP256R1())
JWK = {**json.loads(ECAlgorithm.to_jwk(KEY.public_key())), "kid": "test"}


def verifier(**options: Any) -> GatewayVerifier:
    if "fetch" not in options:
        options = {"jwks": CALL["jwks"], **options}
    defaults = {"issuer": CALL["expectedIssuer"], "audience": CALL["expectedAudience"], "now": lambda: NOW}
    return GatewayVerifier(**{**defaults, **options})


def signed(claims: dict[str, Any] | None = None, key: Any = KEY, **header: Any) -> str:
    fields = {"typ": "gw+jwt", "kid": "test", **header}
    return jwt.api_jws.encode(json.dumps(CLAIMS if claims is None else claims).encode(), key, "ES256", fields)


def refused(check: GatewayVerifier, headers: Any) -> GatewayVerificationError:
    with pytest.raises(GatewayVerificationError) as error:
        check.verify(headers)
    return error.value


def reason(token: str, **options: Any) -> str:
    return refused(verifier(jwks={"keys": [JWK]}, **options), {WIRE["assertionHeader"]: token}).reason


def camel(fields: dict[str, Any]) -> dict[str, Any]:
    """A dataclass as the contract writes it: camelCase, and nothing for what is unknown."""
    return {
        "".join([first, *(word.title() for word in rest)]): list(value) if isinstance(value, tuple) else value
        for name, value in fields.items()
        if value is not None
        for first, *rest in [name.split("_")]
    }


def received(case: dict[str, Any]) -> GatewayCall:
    """What a server reads of one of the contract's calls."""
    try:
        claims = verifier().verify(case["headers"])
    except GatewayVerificationError:
        claims = None
    return read(case["headers"], case["meta"], claims)


# Fails if someone renames a header, a path or a key on this side only.
def test_wire_names() -> None:
    assert WIRE["assertionHeader"] == gateway.ASSERTION_HEADER
    assert WIRE["jwksPath"] == gateway.JWKS_PATH
    assert list(gateway.BAGGAGE_KEYS) == WIRE["baggageKeys"]


# Fails if someone maps a claim to the wrong field, or stops reading the bearer
# of a call that has no assertion header.
@pytest.mark.parametrize("headers", [{WIRE["assertionHeader"].title(): TOKEN}, {"Authorization": f"bearer {TOKEN}"}])
def test_valid_token(headers: dict[str, str]) -> None:
    claims = verifier().verify(headers)
    assert claims is not None
    assert camel(asdict(claims)) == CALL["validToken"]["expectedClaims"]


# Fails if someone drops the check each of these tokens fails, or refuses a
# gateway too old to sign agent_identity_id.
@pytest.mark.parametrize("vector", CALL["invalidTokens"], ids=lambda vector: vector["name"])
def test_invalid_tokens(vector: dict[str, str]) -> None:
    headers = {WIRE["assertionHeader"]: vector["token"]}
    if vector["fault"] == "agent_identity_id":
        claims = verifier().verify(headers)
        assert claims is not None and claims.agent_identity_id is None
        assert not read(headers, verified_claims=claims).proven
        return
    assert refused(verifier(), headers).reason == vector["fault"]
    # It is refused beside a good bearer too, and as the bearer itself.
    assert refused(verifier(), {**headers, "authorization": f"Bearer {TOKEN}"}).header == WIRE["assertionHeader"]
    assert refused(verifier(), {"authorization": f"Bearer {vector['token']}"}).header == "authorization"


# Fails if someone takes baggage for proof, mixes one carrier's parent with the
# other's state, re-encodes the caller's members, or sends on what is not proven.
@pytest.mark.parametrize("case", CASES.values(), ids=CASES.keys())
def test_propagation(case: dict[str, Any]) -> None:
    call = received(case)
    assert {
        "proven": call.proven,
        "mismatch": call.mismatch,
        "caller": None if call.caller is None else camel(asdict(call.caller)),
        "traceparent": call.traceparent,
        "tracestate": call.tracestate,
    } == case["read"]
    assert outbound_headers(call) == case["outboundHeaders"]
    assert outbound_meta(call) == case["outboundMeta"]
    with attached(call):  # its parent is now the active span, and must read the same
        assert current() is call
        assert outbound_headers() == case["outboundHeaders"]
        assert outbound_meta() == case["outboundMeta"]


# Fails if someone reads only plain dictionaries: a framework's headers would
# carry no caller, or raise.
@pytest.mark.parametrize(
    "shape",
    [
        lambda headers: [(name.title().encode(), value.encode()) for name, value in headers.items()],
        lambda headers: {name: [value] for name, value in headers.items()},
        Headers,
        lambda headers: EnvironHeaders({f"HTTP_{k.upper().replace('-', '_')}": v for k, v in headers.items()}),
    ],
    ids=["asgi-scope", "lists", "starlette", "flask"],
)
def test_header_shapes(shape: Callable[[dict[str, str]], Any]) -> None:
    case = CASES["proven_http"]
    headers = shape(case["headers"])
    call = read(headers, verified_claims=verifier().verify(headers))
    assert outbound_headers(call) == case["outboundHeaders"]


# Fails if someone falls back to Authorization when the assertion header is
# there but no good, picks one of two tokens, or takes another scheme for one.
def test_which_token_is_read() -> None:
    check, assertion = verifier(), WIRE["assertionHeader"]
    assert check.verify({}) is None
    assert check.verify({"authorization": "Basic dXNlcjpwYXNz"}) is None
    bearer = {"authorization": f"Bearer {TOKEN}"}
    assert refused(check, {assertion: "", **bearer}).header == assertion
    assert refused(check, {assertion: [TOKEN, TOKEN]}).reason == "malformed"
    assert refused(check, {"authorization": [f"Bearer {TOKEN}", "Basic dXNlcjpwYXNz"]}).reason == "malformed"
    own = refused(check, CASES["baggage_without_an_assertion"]["headers"])
    assert (own.reason, own.header) == ("malformed", "authorization")
    assert "example-app-token" not in str(own)


# Fails if someone accepts a claim that is missing, of another type, empty or
# out of time, or an audience that only contains this server.
@pytest.mark.parametrize(
    ("change", "fault"),
    [
        ({"aud": [CLAIMS["aud"]]}, "aud"),
        ({"iss": None}, "iss"),
        ({"exp": NOW - 30}, "exp"),
        ({"exp": str(NOW + 60)}, "exp"),
        ({"exp": None}, "exp"),
        ({"iat": NOW + 31}, "iat"),
        ({"iat": True}, "iat"),
        ({"iat": None}, "iat"),
        ({"nbf": NOW + 31}, "nbf"),
        ({"nbf": None}, "nbf"),
        ({"scope": ["orders:read"]}, "scope"),
        ({"agent_identity_id": ""}, "agent_identity_id"),
        ({"agent_identity_id": None}, "agent_identity_id"),
        ({"sub": "\ud800"}, "sub"),
        *(
            ({name: value}, name)
            for name in ("sub", "user_id", "agent_id", "grant_id", "session_hash", "jti", "agent_grade")
            for value in ("", 7)
        ),
        ({"verification_method": ""}, "verification_method"),
    ],
    ids=lambda value: json.dumps(value) if isinstance(value, dict) else "",
)
def test_claims_are_checked(change: dict[str, Any], fault: str) -> None:
    assert reason(signed({**CLAIMS, **change})) == fault


# Fails if someone lets a claim be absent.
@pytest.mark.parametrize("name", sorted({*WIRE["claims"]} - {"agent_identity_id"}))
def test_claims_are_required(name: str) -> None:
    assert reason(signed({key: value for key, value in CLAIMS.items() if key != name})) == name


# Fails if someone drops the clock skew, or refuses a customer who agreed to no scope.
def test_accepted_claims() -> None:
    edge = {**CLAIMS, "exp": NOW - 29, "iat": NOW + 30, "nbf": NOW + 30, "scope": ""}
    claims = verifier(jwks={"keys": [JWK]}).verify({WIRE["assertionHeader"]: signed(edge)})
    assert claims is not None and claims.scopes == ()
    assert reason(signed(edge), clock_skew_seconds=0) == "exp"


# Fails if someone parses a token that is not one compact JWS of a gateway's
# size, or ignores a critical header it does not know.
def test_token_shape() -> None:
    head, payload, signature = signed().split(".")
    for token in (
        "",
        f"{head}.{payload}",
        f"{head}.{payload}.{signature}.{signature}",
        f"{head}.{payload}.{signature}\n",
        f"{head}.{payload}.{signature}=",
        f"{head}.{payload}!.{signature}",
        f"W10.{payload}.{signature}",  # a header that is a list
        signed({**CLAIMS, "padding": "x" * 16_384}),
        signed(crit=["exp"], exp=0),
        jwt.api_jws.encode(b"[]", KEY, "ES256", {"typ": "gw+jwt", "kid": "test"}),
        jwt.api_jws.encode(b"[" * 9_000, KEY, "ES256", {"typ": "gw+jwt", "kid": "test"}),
    ):
        assert reason(token) == "malformed"
    assert reason(signed(kid="")) == "kid"
    assert reason(signed(key=ec.generate_private_key(ec.SECP256R1()))) == "signature"


# Fails if someone checks a signature with a key published for something else,
# or lets one bad key hide the good ones.
@pytest.mark.parametrize(
    "change", [{"use": "enc"}, {"alg": "ES384"}, {"crv": "P-384"}, {"kty": "RSA"}, {"x": JWK["y"]}, {"x": None}]
)
def test_unusable_keys_are_left_out(change: dict[str, Any]) -> None:
    good = {**JWK, "use": "sig", "alg": "ES256"}
    headers = {WIRE["assertionHeader"]: signed()}
    assert refused(verifier(jwks={"keys": [{**good, **change}]}), headers).reason == "kid"
    assert verifier(jwks={"keys": ["", {**good, **change, "kid": "bad"}, good]}).verify(headers)


# Fails if someone accepts a configured address that could never equal a claim,
# reads keys over plain HTTP, or sends credentials for them.
@pytest.mark.parametrize(
    "options",
    [
        {"issuer": "http://acme.agents.example.test", "jwks_url": "https://keys.example.com/jwks.json"},
        {"issuer": "https://acme.agents.example.test/"},
        {"issuer": "https://Acme.agents.example.test"},
        {"issuer": "acme.agents.example.test"},
        {"audience": "https://api.example.com/mcp"},
        {"audience": "https://api.example.com:443"},
        {"audience": "ftp://api.example.com"},
        {"jwks_url": "http://keys.example.com/jwks.json"},
        {"jwks_url": "https://user:pass@keys.example.com/jwks.json"},
        {"clock_skew_seconds": -1},
        {"clock_skew_seconds": float("inf")},
        {"cache_ttl_seconds": 0},
        {"refresh_cooldown_seconds": 0},
        {"timeout_seconds": float("nan")},
    ],
    ids=str,
)
def test_configuration(options: dict[str, Any]) -> None:
    with pytest.raises(ConfigurationError):
        verifier(**options)
    verifier(audience="http://orders.internal:8080")


class Keys:
    """A stand-in key set endpoint, and the clock its cache is held by."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *keys: dict[str, Any]) -> None:
        self.at = 1_000.0
        self.urls: list[str] = []
        self.keys = keys
        self.status = 200
        self.cache_control: str | None = None
        self.error: Exception | None = None
        monkeypatch.setattr(gateway, "time", SimpleNamespace(monotonic=lambda: self.at, time=time.time))

    def __call__(self, url: str, timeout: float) -> GatewayKeySetResponse:
        self.urls.append(url)
        if self.error is not None:
            raise self.error
        return GatewayKeySetResponse(self.status, json.dumps({"keys": self.keys}).encode(), self.cache_control)


VALID = {WIRE["assertionHeader"]: TOKEN}
UNKNOWN = {WIRE["assertionHeader"]: UNKNOWN_KID}
PUBLISHED = CALL["jwks"]["keys"][0]


# Fails if someone reads the keys on every call, from an address a token names,
# or holds them for longer than 300 seconds or less than 10 whatever the gateway says.
@pytest.mark.parametrize(
    ("cache_control", "held"),
    [
        (None, 60),
        ("public, max-age=120", 120),
        ("max-age=0", 10),
        ("Max-Age=86400", 300),
        ("s-maxage=200", 60),
    ],
)
def test_keys_are_held(monkeypatch: pytest.MonkeyPatch, cache_control: str | None, held: int) -> None:
    keys = Keys(monkeypatch, PUBLISHED)
    keys.cache_control = cache_control
    check = verifier(fetch=keys)
    assert check.verify(VALID)
    keys.at += held - 1
    assert check.verify(VALID)
    assert keys.urls == [CALL["expectedIssuer"] + WIRE["jwksPath"]]
    keys.at += 1
    assert check.verify(VALID)
    assert len(keys.urls) == 2


# Fails if someone lets a stranger's key IDs drive requests to the gateway, or
# makes a new signing key wait for the cache to expire.
def test_unknown_kid_refreshes_once_per_cooldown(monkeypatch: pytest.MonkeyPatch) -> None:
    keys = Keys(monkeypatch, PUBLISHED)
    check = verifier(fetch=keys)
    assert check.verify(VALID)
    for _ in range(5):
        assert refused(check, UNKNOWN).reason == "kid"
    assert len(keys.urls) == 2
    keys.at += 9.9
    assert refused(check, UNKNOWN).reason == "kid"
    assert len(keys.urls) == 2
    keys.at += 0.1
    keys.keys = (PUBLISHED, JWK)
    assert check.verify({WIRE["assertionHeader"]: signed()})
    assert len(keys.urls) == 3


# Fails if someone lets a failed refresh drop good keys or escape the cooldown.
def test_failed_refresh_keeps_the_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    keys = Keys(monkeypatch, PUBLISHED)
    check = verifier(fetch=keys)
    assert check.verify(VALID)
    keys.error = OSError("unreachable")
    error = refused(check, UNKNOWN)
    assert error.reason == "jwks" and error.__cause__ is keys.error
    assert refused(check, UNKNOWN).reason == "kid"
    assert check.verify(VALID)
    assert len(keys.urls) == 2


# Fails if someone verifies with keys that have expired, or has every waiting
# call try a gateway that just failed.
def test_no_keys_refuse_every_call(monkeypatch: pytest.MonkeyPatch) -> None:
    keys = Keys(monkeypatch, PUBLISHED)
    check = verifier(fetch=keys)
    keys.status = 503
    for _ in range(3):
        assert refused(check, VALID).reason == "jwks"
    assert len(keys.urls) == 1
    keys.at, keys.status = keys.at + 1, 200
    assert check.verify(VALID)
    keys.at, keys.status = keys.at + 60, 503
    assert refused(check, VALID).reason == "jwks"
    assert len(keys.urls) == 3


# Fails if someone accepts a key set that is not one, or one over 64 KiB from any fetch.
@pytest.mark.parametrize("body", [b"[]", b"{}", b"not json", b'{"keys":[]}' + b" " * 65_536, b"[" * 60_000])
def test_bad_key_sets(body: bytes) -> None:
    assert refused(verifier(fetch=lambda *_: GatewayKeySetResponse(200, body)), VALID).reason == "jwks"


# Fails if someone reads the keys once per waiting thread, or makes calls whose
# key is held wait for a stranger's refresh.
def test_threads_share_one_fetch() -> None:
    entered, release, fetched = threading.Event(), threading.Event(), list[str]()

    def fetch(url: str, timeout: float) -> GatewayKeySetResponse:
        fetched.append(url)
        entered.set()
        assert release.wait(5)
        return GatewayKeySetResponse(200, json.dumps(CALL["jwks"]).encode())

    check, results = verifier(fetch=fetch), list[object]()
    threads = [threading.Thread(target=lambda: results.append(check.verify(VALID))) for _ in range(8)]
    for thread in threads:
        thread.start()
    assert entered.wait(5)
    release.set()
    for thread in threads:
        thread.join(5)
    assert len(results) == 8 and all(results) and len(fetched) == 1

    entered.clear()
    release.clear()
    stranger = threading.Thread(target=lambda: results.append(refused(check, UNKNOWN).reason))
    stranger.start()
    assert entered.wait(5)
    assert check.verify(VALID)
    release.set()
    stranger.join(5)
    assert results[-1] == "kid" and len(fetched) == 2


@contextmanager
def gateway_server(answer: Callable[[BaseHTTPRequestHandler], None], ca: trustme.CA) -> Iterator[str]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            answer(self)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ca.issue_cert("127.0.0.1").configure_cert(tls)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"https://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


# Fails if someone follows a redirect to other keys, reads without end, sends
# this machine's credentials or trace, or skips the certificate.
def test_fetch_over_https(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    ca, seen, finished = trustme.CA(), list[Any](), list[str]()
    keys = json.dumps(CALL["jwks"]).encode()

    def answer(request: BaseHTTPRequestHandler) -> None:
        seen.append((request.path, request.headers))
        path = request.path
        request.send_response(302 if path == "/moved" else 200)
        if path == "/moved":
            request.send_header("location", "/keys")
        request.send_header("cache-control", "max-age=60")
        request.end_headers()
        try:
            if path == "/keys":
                request.wfile.write(keys)
            for _ in range(200 if path == "/drip" else 0):
                request.wfile.write(b" ")
                time.sleep(0.02)
            for _ in range(500 if path in ("/large", "/moved") else 0):
                request.wfile.write(b" " * 65_536)
            finished.append(path)
        except OSError:  # the client stopped reading
            return

    (tmp_path / "netrc").write_text("machine 127.0.0.1 login user password pass\n")
    monkeypatch.setenv("NETRC", str(tmp_path / "netrc"))
    with gateway_server(answer, ca) as origin:

        def check(path: str, **options: Any) -> GatewayVerifier:
            return GatewayVerifier(
                issuer=CALL["expectedIssuer"],
                audience=CALL["expectedAudience"],
                jwks_url=origin + path,
                now=lambda: NOW,
                **options,
            )

        assert refused(check("/keys"), VALID).reason == "jwks"  # a certificate nobody vouches for
        ca.cert_pem.write_to_path(str(tmp_path / "ca.pem"))
        monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(tmp_path / "ca.pem"))
        assert check("/keys").verify(VALID)
        assert "authorization" not in seen[-1][1]
        assert refused(check("/moved"), VALID).reason == "jwks"
        assert seen[-1][0] == "/moved"
        assert refused(check("/large"), VALID).reason == "jwks"
        started = time.monotonic()
        error = refused(check("/drip", timeout_seconds=0.3), VALID)
        assert isinstance(error.__cause__, TimeoutError)
        assert time.monotonic() - started < 2
    assert finished == ["/keys"]


# Fails if someone lets a missing extra pass for a bad token, or says nothing of how to install it.
@pytest.mark.parametrize("missing", ["jwt", "cryptography"])
def test_missing_extra(monkeypatch: pytest.MonkeyPatch, missing: str) -> None:
    check, real = verifier(), gateway.importlib.import_module

    def load(name: str) -> Any:
        if name == missing:
            raise ModuleNotFoundError(f"No module named {name!r}", name=name)
        return real(name)

    monkeypatch.setattr(gateway, "importlib", SimpleNamespace(import_module=load))
    with pytest.raises(ImportError, match=r'pip install "agentrail-python\[gateway\]"'):
        check.verify(VALID)


def proven(headers: dict[str, Any] | None = None, meta: Mapping[str, object] | None = None) -> GatewayCall:
    return read({"traceparent": PARENT, **(headers or {})}, meta, verifier().verify(VALID))


# Fails if someone matches ar.* by its plain spelling only: a service downstream
# that decodes, trims or folds a key would read a forged caller.
@pytest.mark.parametrize(
    "key",
    [
        "ar.customer",
        "AR.Customer",
        "%61r.customer",
        "%61%72%2Ecustomer",
        "+ar.customer",
        "%20ar.customer%09",
        "%EF%BB%BFar.customer",
        "\ufeffar.customer",
        "%00ar.customer",
        "%E2%80%8Bar.customer",
        " ar.customer ",
    ],
    ids=ascii,
)
def test_disguised_keys_are_never_the_callers(key: str) -> None:
    forged = f"tenant=blue;p=1,{key}=forged,bar.customer=kept,ar.other=x"
    for call in (proven({"baggage": forged}), proven(meta={"traceparent": PARENT, "baggage": forged})):
        assert call.proven and call.mismatch
        assert call.caller is not None and call.caller.subject == CLAIMS["sub"]
        assert call.baggage == "tenant=blue;p=1,bar.customer=kept"
        assert "forged" not in str({**outbound_headers(call), **outbound_meta(call)})
    unproven = read({"traceparent": PARENT, "baggage": forged})
    assert not unproven.proven and not unproven.mismatch
    assert unproven.caller is not None and unproven.caller.subject == "forged"
    assert outbound_meta(unproven) == {"traceparent": PARENT, "baggage": "tenant=blue;p=1,bar.customer=kept"}
    # The gateway writes its own after the caller's.
    twice = read({"traceparent": PARENT, "baggage": f"{key}=forged,ar.customer=the%2Dgateways"})
    assert twice.caller is not None and twice.caller.subject == "the-gateways"


# Fails if someone checks for forged values only beside the parent it follows,
# or takes a value encoded another way for a different one.
def test_mismatch_is_looked_for_everywhere() -> None:
    own = {"traceparent": OTHER_PARENT}
    assert proven({"baggage": "ar.agent=forged"}, own).mismatch
    assert proven({}, {**own, "baggage": "ar.agent=forged"}).mismatch
    assert proven({}, {"baggage": "ar.agent=forged"}).mismatch
    assert proven({}, {"AR.agent": "forged"}).mismatch
    assert proven({}, {"ar.agent": None}).mismatch
    same = f"ar.customer={CLAIMS['sub']};p=1, ar.grant = {CLAIMS['grant_id']}"
    assert not proven({"baggage": same}, {**own, "ar.customer": CLAIMS["sub"], "progressToken": 1}).mismatch


# Fails if someone mixes two carriers, or follows a parent that is not one.
def test_only_a_valid_parent_brings_its_state() -> None:
    http = {"traceparent": PARENT, "tracestate": "v=http", "baggage": "tenant=blue"}
    for parent in ("", "00-" + "0" * 32 + "-b7ad6b7169203331-01", OTHER_PARENT.upper(), "01" + OTHER_PARENT[2:], 7):
        call = read(http, {"traceparent": parent, "tracestate": "v=meta", "baggage": "tenant=green"})
        assert (call.traceparent, call.tracestate, call.baggage) == (PARENT, "v=http", "tenant=blue")
    bare = read(http, {"traceparent": OTHER_PARENT})
    assert (bare.traceparent, bare.tracestate, bare.baggage) == (OTHER_PARENT, None, None)
    # Two parents name none, and state without its parent says nothing.
    twice = read([("traceparent", PARENT), ("traceparent", OTHER_PARENT), ("tracestate", "v=1"), ("baggage", "a=1")])
    assert (twice.traceparent, twice.tracestate, twice.baggage) == (None, None, "a=1")
    # The lines of a list header are one list.
    lines = read([("traceparent", PARENT), *((name, f"k{i}=1") for name in ("tracestate", "baggage") for i in (1, 2))])
    assert (lines.tracestate, lines.baggage) == ("k1=1,k2=1", "k1=1,k2=1")
    # What was sent goes on as it was, though OpenTelemetry would write it otherwise.
    with attached(read({"traceparent": PARENT, "tracestate": "k1=1, k2=1"})):
        assert outbound_headers()["tracestate"] == "k1=1, k2=1"


# Fails if someone copies a message's JSON strings into a header as they are: a
# line break would add headers of the caller's own to your requests.
def test_meta_cannot_break_a_header() -> None:
    state = {"tracestate": "v=1\r\nx-admin: 1", "baggage": "a=1,b=2\r\nx-admin: 1,c=\u00e9,d=4,nothing"}
    sent = outbound_headers(read({}, {"traceparent": PARENT, **state}))
    assert sent == {"traceparent": PARENT, "baggage": "a=1,d=4"}


# Fails if someone lets a caller's own context push out the gateway's, or grow
# past what the gateway itself forwards.
def test_context_is_bounded() -> None:
    many = proven({"baggage": ",".join(f"k{i}=1" for i in range(100))})
    members = outbound_headers(many)["baggage"].split(",")
    assert len(members) == 64 and members[-1].startswith("ar.customer=")
    large = proven({"baggage": "a=1," + ",".join(f"k{i}={'x' * 1000}" for i in range(20)), "tracestate": "v" * 8193})
    assert 7000 < len(outbound_headers(large)["baggage"]) <= 8192
    assert "tracestate" not in outbound_headers(large)


# Fails if someone encodes with urllib's quote, which leaves `-._~` as they are,
# or escapes characters rather than UTF-8 bytes.
def test_values_are_encoded_as_the_gateway_does() -> None:
    claims = verifier().verify(VALID)
    assert claims is not None
    call = read({}, verified_claims=replace(claims, subject="a-b._~ é,=1"))
    assert outbound_headers(call)["baggage"].endswith("ar.customer=a%2Db%2E%5F%7E%20%C3%A9%2C%3D1")
    assert outbound_meta(call)["ar.customer"] == "a-b._~ é,=1"
    assert not proven({"baggage": outbound_headers(proven())["baggage"]}).mismatch


# Fails if someone sends the assertion or the application's credentials on.
def test_credentials_stay_here() -> None:
    call = received(CASES["proven_mcp"])
    assert TOKEN not in str({**outbound_headers(call), **outbound_meta(call)}) and TOKEN not in repr(call)


# Fails if someone needs a call to be bound to send on the application's own trace.
def test_without_a_call() -> None:
    assert current() is None
    assert outbound_headers() == outbound_meta() == {}
    with TracerProvider().get_tracer("test").start_as_current_span("job") as span:
        assert outbound_headers() == outbound_meta() == {"traceparent": traceparent(span)}


def traceparent(span: trace.Span) -> str:
    context = span.get_span_context()
    return f"00-{context.trace_id:032x}-{context.span_id:016x}-{context.trace_flags:02x}"


# Fails if someone sends the call's own parent from inside a span of the
# application's, or leaves its baggage or trace out of OpenTelemetry's context.
def test_sdk_spans_continue_the_call() -> None:
    case = CASES["proven_http"]
    tracer = TracerProvider().get_tracer("test")
    with attached(received(case)), tracer.start_as_current_span("load orders") as span:
        parent = span.parent  # type: ignore[attr-defined]
        assert (parent.trace_id, parent.span_id) == (int(PARENT[3:35], 16), int(PARENT[36:52], 16))
        assert parent.is_remote
        expected = {**case["outboundHeaders"], "traceparent": traceparent(span)}
        assert outbound_headers() == expected
        assert outbound_meta() == {**case["outboundMeta"], "traceparent": traceparent(span)}
        # An instrumented HTTP client sends the same caller.
        carrier: dict[str, str] = {}
        inject(carrier)
        assert (carrier["traceparent"], carrier["tracestate"]) == (traceparent(span), "vendor=http")
        assert not proven({"baggage": carrier["baggage"]}).mismatch
        assert carrier["baggage"].startswith("tenant=blue,ar.session=")


# Fails if someone hides the server span a framework's instrumentation started
# for this call, or keeps a span of another trace over the message's own parent.
def test_the_applications_server_span_stays_current() -> None:
    tracer = TracerProvider().get_tracer("test")
    call = received(CASES["proven_http"])
    with attached(call), tracer.start_as_current_span("GET /orders") as server:
        with attached(call):
            assert trace.get_current_span() is server
    with tracer.start_as_current_span("other"), attached(call):
        assert outbound_headers()["traceparent"] == PARENT
    with attached(call), attached(received(CASES["meta_parent_wins_over_http"])):
        assert outbound_headers() == CASES["meta_parent_wins_over_http"]["outboundHeaders"]


# Fails if someone binds a call over the ar.* baggage an OpenTelemetry
# propagator already took from its headers: the application's clients would
# send a forged caller on.
def test_attached_drops_forged_context_baggage() -> None:
    context = otel_context.get_current()
    for key in ("ar.customer", "AR.agent", "region"):
        context = otel_baggage.set_baggage(key, "outer", context)
    token = otel_context.attach(context)
    try:
        with attached(received(CASES["signed_out"])):
            assert dict(otel_baggage.get_all()) == {"region": "outer", "tenant": "blue"}
    finally:
        otel_context.detach(token)


# Fails if someone keeps the call in a global or a thread local: concurrent
# requests on one event loop would send each other's customers on.
def test_asyncio_tasks_are_isolated() -> None:
    calls = [proven({"baggage": f"tenant=t{i}"}) for i in range(20)]

    async def handle(call: GatewayCall) -> list[str | None]:
        with attached(call):
            await asyncio.sleep(0)
            inner = await asyncio.create_task(child())
            in_thread = await asyncio.to_thread(child_baggage)
            await asyncio.sleep(0)
            assert current() is call
            return [inner, in_thread]

    async def child() -> str | None:
        await asyncio.sleep(0)
        return child_baggage()

    def child_baggage() -> str | None:
        call = current()
        return None if call is None else call.baggage

    async def main() -> list[list[str | None]]:
        results = await asyncio.gather(*(handle(call) for call in calls))
        assert current() is None
        return results

    assert asyncio.run(main()) == [[call.baggage] * 2 for call in calls]


# Fails if someone detaches only on success: the next request on the thread
# would be the failed one's customer.
def test_attached_ends_with_an_exception() -> None:
    before = otel_context.get_current()
    outer, inner = proven(), received(CASES["signed_out"])
    with attached(outer):
        with pytest.raises(LookupError), attached(inner):
            raise LookupError
        assert current() is outer
    assert current() is None
    assert otel_context.get_current() == before
    assert not trace.get_current_span().get_span_context().is_valid


API_ONLY = """
import json, sys, types

class Refuse:
    def find_spec(self, name, path=None, target=None):
        if name.startswith(("opentelemetry.sdk", "opentelemetry.exporter", "requests", "jwt", "cryptography")):
            raise ModuleNotFoundError(name)

sys.meta_path.insert(0, Refuse())
# The package's own __init__ loads the SDK it records with; the module itself must not.
package = types.ModuleType("agentrail_python")
package.__path__ = [sys.argv[1]]
sys.modules["agentrail_python"] = package
from agentrail_python import gateway

case, claims = json.load(sys.stdin)
call = gateway.read(case["headers"], case["meta"], gateway.VerifiedGatewayClaims(**claims))
with gateway.attached(call):
    print(json.dumps([gateway.current() is call, gateway.outbound_headers(), gateway.outbound_meta()]))
"""


# Fails if someone reads or sends on a call through the OpenTelemetry SDK, or
# imports PyJWT or requests before a signature is checked.
def test_context_needs_only_the_opentelemetry_api() -> None:
    case, claims = CASES["proven_mcp"], verifier().verify(VALID)
    assert claims is not None
    ran = subprocess.run(
        [sys.executable, "-c", API_ONLY, str(Path(gateway.__file__).parent)],
        input=json.dumps([case, asdict(claims)]),
        capture_output=True,
        text=True,
        check=False,
    )
    assert ran.returncode == 0, ran.stderr
    assert json.loads(ran.stdout) == [True, case["outboundHeaders"], case["outboundMeta"]]
