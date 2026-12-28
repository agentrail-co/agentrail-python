# Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
import hmac
import io
import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import requests
from requests.adapters import BaseAdapter

import agentrail_python as ar
from agentrail_python import trust_webhook
from agentrail_python._cli import cli_attributes
from agentrail_python.mcp import mcp_trust_request
from support import CONTRACT


def _response(status, content=b"", headers=None):
    response = requests.Response()
    response.status_code = status
    response.raw = io.BytesIO(content)
    response.headers.update(headers or {})
    return response


def _verdict():
    rule = dict(ruleId="rule", ruleName="Block", mode="active", rung=3, recommendedAction="block")
    return dict(
        checkpointId="checkpoint",
        mode="active",
        enforced=True,
        actorClass="unknown",
        accountability="none",
        behavioralDisposition="unknown",
        rung=3,
        riskLevel="high",
        confidence="medium",
        recommendedAction="block",
        signals=["signal"],
        reasons=[dict(signal="signal", summary="summary")],
        matchedRule=rule,
        shadowRuleMatches=[rule],
        cluster=dict(primaryClusterId=None, linkedAccounts24h=0),
        engineVersion="test",
    )


def test_checkpoint_validates_before_enforcing():
    verdict = _verdict()
    session = Mock(spec=requests.Session)
    client = ar.create_trust_client("ajk_" + "example", endpoint="https://example.com/", session=session)

    def check(body):
        session.post.return_value = _response(200, json.dumps(body).encode())
        return client.checkpoint({"surface": "api", "checkpoint": "signup"})

    assert check(verdict) == {**verdict, "degraded": False}
    assert session.post.call_args.args == ("https://example.com/v1/trust/checkpoints",)
    session.post.return_value = _response(200, json.dumps(verdict).encode())
    client.checkpoint(
        {"surface": "api", "checkpoint": "signup", "request": {"userAgent": "explicit"}},
        incoming_request={"HTTP_USER_AGENT": "browser", "HTTP_X_AGENTRAIL_SELF_TEST": "test"},
    )
    assert session.post.call_args.kwargs["headers"] == {
        "Accept-Encoding": "identity",
        "Authorization": "Bearer ajk_example",
    }
    wire = session.post.call_args.kwargs["json"]
    assert wire.pop("idempotencyKey")
    assert wire == {
        "surface": "api",
        "checkpoint": "signup",
        "selfTestToken": "test",
        "request": {"headerNames": ["user-agent", "x-agentrail-self-test"], "userAgent": "explicit"},
    }
    for key in verdict:
        assert check({k: v for k, v in verdict.items() if k != key})["degraded"], key
    for patch in (
        dict(cluster={"primaryClusterId": None}),
        dict(cluster=dict(primaryClusterId=1, linkedAccounts24h=0)),
        dict(cluster=dict(primaryClusterId=None, linkedAccounts24h=True)),
        dict(reasons=[{"signal": "signal"}]),
        dict(shadowRuleMatches=[{}]),
        dict(matchedRule={}),
        dict(pAgent=2),
        dict(signals=[""]),
        dict(rung=True),
        dict(recommendedAction=[]),
        dict(pAgent=None),
    ):
        result = check({**verdict, **patch})
        assert result["degraded"] and result["recommendedAction"] == "allow", patch


def test_checkpoint_distinguishes_bad_credentials_from_outages():
    session = Mock(spec=requests.Session)
    with pytest.raises(ar.TrustClientConfigError):
        ar.TrustClient("   ")
    reported = []
    client = ar.TrustClient("sk_example", on_error=reported.append, session=session)
    for status in (401, 403):
        session.post.return_value = _response(status)
        with pytest.raises(ar.TrustClientConfigError) as caught:
            client.checkpoint({})
        assert caught.value.status == status
    for status in (500, 200):
        session.post.return_value = _response(status, b"{")
        assert client.checkpoint({})["degraded"]
    for error in (requests.Timeout(), requests.ConnectionError()):
        session.post.side_effect = error
        assert client.checkpoint({})["degraded"]

    assert [error.code for error in reported] == [
        "trust_unavailable",
        "trust_invalid_response",
        "trust_unavailable",
        "trust_unavailable",
    ]


def test_incoming_request_ignores_untrusted_addresses_and_empty_tokens():
    headers = {
        "x-forwarded-for": "192.0.2.1, 192.0.2.2",
        "cf-connecting-ip": "invalid",
        "x-real-ip": "192.0.2.5",
        "cookie": "agentrail_at=actor",
        "mcp-protocol-version": "2026-07-28",
    }
    scopes = [
        dict(
            client=("192.0.2.3", 80),
            headers=[(k.encode(), v.encode()) for k, v in headers.items()],
            query_string=b"agentrail_self_test=",
        ),
        SimpleNamespace(
            META={
                "REMOTE_ADDR": "192.0.2.3",
                "QUERY_STRING": "agentrail_self_test=",
                **{"HTTP_" + k.upper().replace("-", "_"): v for k, v in headers.items()},
            }
        ),
    ]
    for scope in scopes:
        extracted = ar.extract_trust_request(scope)
        assert "ip" not in extracted["request"]
        assert extracted["request"]["mcpProtocolVersion"] == "2026-07-28"
        assert extracted["actorToken"] == "actor"
        assert "selfTestToken" not in extracted
        assert ar.extract_trust_request(scope, trust_peer_address=True)["request"]["ip"] == "192.0.2.3"
        assert ar.incoming_request(scope, trusted_proxy_headers=True)["request"]["ip"] == "192.0.2.2"
        assert ar.incoming_request(scope, ip="192.0.2.4")["request"]["ip"] == "192.0.2.4"
    assert ar.incoming_request({"QUERY_STRING": "agentrail_self_test=test"})["selfTestToken"] == "test"
    assert (
        ar.incoming_request({"HTTP_X_AGENTRAIL_SELF_TEST": "header", "QUERY_STRING": "agentrail_self_test=q"})[
            "selfTestToken"
        ]
        == "header"
    )


def test_agent_guidance_obeys_enforcement_and_available_claim_link():
    for action in ("step_up", "block"):
        outcome = {"enforced": False, "recommendedAction": action}
        assert ar.effective_trust_action(outcome) == "allow"
        assert ar.format_agent_trust_response(outcome) is None
    outcome = {"enforced": True, "recommendedAction": "require_owner_claim"}
    missing = ar.format_agent_trust_response(outcome)
    assert missing and missing["status"] == 403 and "URL" not in missing["body"]["message"]
    linked = ar.format_agent_trust_response(outcome, claim_url="https://example.com/claim")
    assert linked and "URL" in linked["body"]["message"] and linked["body"]["claimUrl"] == "https://example.com/claim"


def test_webhook_compares_every_rotating_key_and_signature(monkeypatch):
    payload = b'{"message": "hello"}'
    one, two = "first-example", "second-example"
    signature = hmac.digest(one.encode(), b"123." + payload, "sha256").hex()
    header = f"t=123,v1={signature},v1={'0' * 64}"
    compare = Mock(wraps=hmac.compare_digest)
    monkeypatch.setattr(trust_webhook.hmac, "compare_digest", compare)
    assert ar.verify_trust_webhook(payload, header, [one, two], now=123)
    assert compare.call_count == 4
    assert ar.verify_trust_webhook(payload, header, [two, one], now=123)
    assert not ar.verify_trust_webhook(payload + b" ", header, one, now=123)
    assert not ar.verify_trust_webhook(payload, header, one, now=424)


def test_cli_and_mcp_metadata_reach_checkpoints_only():
    machine = "ab" * 32
    header = CONTRACT["cliHeader"]["vectors"]["header"]["value"] + f', mid="{machine}"'
    attrs = cli_attributes(header, lambda _: "hashed")
    base_header = CONTRACT["cliHeader"]["vectors"]["header"]["value"]
    assert attrs == cli_attributes(base_header, lambda _: "hashed")
    assert attrs == cli_attributes(base_header + ', mid="invalid"', lambda _: "hashed")
    extracted = ar.incoming_request({"HTTP_X_AGENTRAIL_CLI": header})["request"]
    assert extracted["cliStartedBy"] == "agent" and extracted["cliMachineId"] == machine
    ctx = SimpleNamespace(
        request_context=SimpleNamespace(
            method="initialize",
            params={
                "protocolVersion": "2026-07-28",
                "capabilities": {"roots": {}, "experimental": {"private": "hidden"}},
            },
        )
    )
    facts = mcp_trust_request(Mock(request_context=ctx.request_context))
    assert facts == {"mcpProtocolVersion": "2026-07-28", "mcpCapabilities": ["experimental", "roots"]}
    session = Mock(spec=requests.Session)
    session.post.return_value = _response(500)
    ar.TrustClient("ajk_" + "example", session=session).checkpoint(
        {"surface": "mcp", "checkpoint": "mcp_connected"},
        mcp_protocol_version=facts["mcpProtocolVersion"],
        mcp_capabilities=facts["mcpCapabilities"],
        cli_started_by="agent",
        cli_machine_id=machine,
        self_test_token="test",
    )
    wire = session.post.call_args.kwargs["json"]
    assert wire.pop("idempotencyKey")
    assert wire == {
        "surface": "mcp",
        "checkpoint": "mcp_connected",
        "selfTestToken": "test",
        "request": {**facts, "cliStartedBy": "agent", "cliMachineId": machine},
    }


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_async_checkpoint_refuses_redirect_without_replay():
    import httpx

    seen = []

    def handle(request):
        seen.append((request.url, json.loads(request.content) if request.content else None))
        if request.url.host == "other.example.com":
            return httpx.Response(500)
        return httpx.Response(302, headers={"Location": "https://other.example.com"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle), follow_redirects=True) as transport:
        async with ar.AsyncTrustClient("example", client=transport) as client:
            outcome = await client.checkpoint({"surface": "connector", "checkpoint": "signup"})
            assert outcome["degraded"]
            assert await client.flush_pending_replays() == 0

    assert len(seen) == 1
    assert seen[0][1]["idempotencyKey"]


@pytest.mark.parametrize("surface", ["browser", "edge", "api", "mcp", "cli", "connector"])
def test_snake_case_checkpoint_and_request_facts(surface):
    session = Mock(spec=requests.Session)
    session.post.return_value = _response(500)
    client = ar.TrustClient("example", session=session, on_error=lambda _error: None)
    outcome = client.checkpoint(
        {
            "surface": surface,
            "checkpoint": "signup",
            "principal_id": "example",
            "email_verified": False,
            "request": {"user_agent": "explicit"},
            "behaviour": {"tool_calls_count": 0},
            "provenance": {"email_verified": "customer_asserted"},
            "incoming_headers": {
                "User-Agent": "browser",
                "Cookie": "agentrail_at=actor",
                "MCP-Protocol-Version": "2025-11-25",
                "Signature": "sig",
                "Signature-Input": "input",
                "Signature-Agent": "operator",
                "X-Agentrail-Edge-Attestation": "attestation",
                "X-Agentrail-Cli-Machine-Id": "machine",
                "X-Agentrail-Cli-Started-By": "agent",
                "X-Forwarded-For": "203.0.113.1",
            },
            "incoming_url": "https://example.com/path?agentrail_self_test=verification",
            "trusted_proxy_headers": True,
        }
    )
    assert outcome["degraded"]
    body = session.post.call_args.kwargs["json"]
    assert body["surface"] == surface
    assert body["principalId"] == "example"
    assert body["emailVerified"] is False
    assert body["behaviour"] == {"toolCallsCount": 0}
    assert body["provenance"] == {"emailVerified": "customer_asserted"}
    assert body["actorToken"] == "actor"
    assert body["selfTestToken"] == "verification"
    assert "incomingHeaders" not in body
    facts = body["request"]
    assert facts == {
        "userAgent": "explicit",
        "ip": "203.0.113.1",
        "authority": "example.com",
        "mcpProtocolVersion": "2025-11-25",
        "signature": "sig",
        "signatureInput": "input",
        "signatureAgent": "operator",
        "edgeAttestation": "attestation",
        "cliMachineId": "machine",
        "cliStartedBy": "agent",
        "headerNames": [
            "user-agent",
            "cookie",
            "mcp-protocol-version",
            "signature",
            "signature-input",
            "signature-agent",
            "x-agentrail-edge-attestation",
            "x-agentrail-cli-machine-id",
            "x-agentrail-cli-started-by",
            "x-forwarded-for",
        ],
    }


# Fails if someone lets flush try every queued checkpoint during an outage: each
# would wait out its own timeout.
def test_replay_flush_stops_at_first_retryable_failure():
    session = Mock(spec=requests.Session)
    session.post.side_effect = requests.Timeout
    client = ar.TrustClient("example", session=session)
    for key in ("one", "two", "three"):
        assert client.checkpoint({"idempotency_key": key})["degraded"]
    assert client.flush_pending_replays() == 0
    assert session.post.call_count == 4
    session.post.side_effect = [_response(400), _response(200, json.dumps(_verdict()).encode()), requests.Timeout]
    assert client.flush_pending_replays() == 1
    assert [call.kwargs["json"]["idempotencyKey"] for call in session.post.call_args_list[4:]] == [
        "one",
        "two",
        "three",
    ]
    assert list(client._pending) == ["three"]


@pytest.mark.anyio
async def test_async_replay_flush_stops_at_first_retryable_failure():
    import httpx

    seen = []

    def handle(request):
        seen.append(json.loads(request.content)["idempotencyKey"])
        raise httpx.ConnectError("example")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as transport:
        async with ar.AsyncTrustClient("example", client=transport) as client:
            for key in ("one", "two"):
                assert (await client.checkpoint({"idempotency_key": key}))["degraded"]
            assert await client.flush_pending_replays() == 0
    assert seen == ["one", "two", "one"]


# Fails if someone normalizes an explicit None as a mapping.
def test_checkpoint_treats_none_nested_fields_as_absent():
    session = Mock(spec=requests.Session)
    session.post.side_effect = [_response(200, json.dumps(_verdict()).encode()) for _ in range(2)]
    client = ar.TrustClient("example", session=session)
    payload = {"surface": "api", "checkpoint": "signup", "request": None, "behaviour": None, "provenance": None}
    assert not client.checkpoint(payload)["degraded"]
    assert not {"request", "behaviour", "provenance"} & set(session.post.call_args.kwargs["json"])
    assert not client.checkpoint(payload, ip="192.0.2.1")["degraded"]
    assert session.post.call_args.kwargs["json"]["request"] == {"ip": "192.0.2.1"}


def test_replay_retains_timeout_request_and_caps_queue():
    session = Mock(spec=requests.Session)
    session.post.side_effect = requests.Timeout
    reasons = []
    client = ar.TrustClient(
        "example", session=session, max_pending_replays=1, on_degraded=lambda reason, _error: reasons.append(reason)
    )
    for key in ("old", "new"):
        assert client.checkpoint({"idempotency_key": key})["degraded"]
    session.post.side_effect = None
    session.post.return_value = _response(503)
    assert client.flush_pending_replays() == 0
    assert session.post.call_count == 3
    assert session.post.call_args.kwargs["json"]["idempotencyKey"] == "new"
    session.post.return_value = _response(403)
    with pytest.raises(ar.TrustClientConfigError):
        client.flush_pending_replays()
    assert reasons == ["timeout", "timeout", "http_error"]


def _grant():
    return dict(
        accountHash="example",
        accountKind="org",
        state="granted",
        version=1,
        effectiveTier=None,
        reason=None,
        evidenceClusterIds=[],
        lastCheckpointId=None,
        createdAt="2026-01-01T00:00:00.000Z",
    )


def test_sync_grant_etag_refresh_stale_and_missing():
    session = Mock(spec=requests.Session)
    grant = _grant()
    session.get.side_effect = [
        _response(status, content, headers)
        for status, content, headers in [
            (200, json.dumps(grant).encode(), {"etag": '"etag"'}),
            (304, b"", {}),
            (502, b"", {}),
            (404, b"", {}),
            (401, b"", {}),
        ]
    ]
    client = ar.TrustClient("example", session=session)
    assert client.get_grant("org/1?#", account_kind="org") == dict(grant=grant, from_cache=False, degraded=False)
    assert session.get.call_args.args[0].endswith("/org%2F1%3F%23?accountKind=org")
    assert client.get_grant("org/1?#", account_kind="org")["from_cache"]
    assert session.get.call_count == 1
    assert client.get_grant("org/1?#", account_kind="org", bypass_cache=True)["from_cache"]
    assert session.get.call_args.kwargs["headers"]["If-None-Match"] == '"etag"'
    assert client.get_grant("org/1?#", account_kind="org", bypass_cache=True) == dict(
        grant=grant,
        from_cache=True,
        degraded=True,
    )
    assert client.get_grant("org/1?#", account_kind="org", bypass_cache=True)["grant"] is None
    with pytest.raises(ar.TrustClientConfigError):
        client.get_grant("org/1?#", account_kind="org", bypass_cache=True)


@pytest.mark.anyio
async def test_async_grant_revalidates_expired_cache_and_propagates_config_error():
    import httpx

    responses = iter([200, 304, 503, 404, 403])

    def handle(request):
        status = next(responses)
        if status in (304, 503, 404):
            assert request.headers["if-none-match"] == '"etag"'
        return httpx.Response(status, json=_grant(), headers={"ETag": '"etag"'} if status == 200 else {})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as transport:
        async with ar.AsyncTrustClient("example", client=transport, cache_ttl=0) as client:
            assert (await client.get_grant("example", account_kind="org"))["grant"] == _grant()
            assert (await client.get_grant("example", account_kind="org"))["from_cache"]
            assert await client.get_grant("example", account_kind="org") == dict(
                grant=_grant(),
                from_cache=True,
                degraded=True,
            )
            assert (await client.get_grant("example", account_kind="org"))["grant"] is None
            with pytest.raises(ar.TrustClientConfigError):
                await client.get_grant("example", account_kind="org")


def test_thin_request_adapters():
    headers = {"host": "example.com", "x-forwarded-for": "203.0.113.1"}
    scope = {"headers": [(k.encode(), v.encode()) for k, v in headers.items()]}
    environ = {"HTTP_HOST": "example.com", "HTTP_X_FORWARDED_FOR": "203.0.113.1"}
    assert ar.extract_asgi_trust_request(scope) == ar.extract_wsgi_trust_request(environ)
    assert "ip" not in ar.extract_asgi_trust_request(scope)["request"]
    ctx = SimpleNamespace(
        request_context=SimpleNamespace(
            method="initialize",
            params={"protocolVersion": "2025-11-25"},
            request=SimpleNamespace(scope=scope),
        )
    )
    assert ar.extract_mcp_trust_request(ctx, trusted_proxy_headers=True)["request"] == {
        "authority": "example.com",
        "ip": "203.0.113.1",
        "headerNames": ["host", "x-forwarded-for"],
        "mcpProtocolVersion": "2025-11-25",
    }


def test_cli_launch_context(monkeypatch, tmp_path):
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    monkeypatch.setattr("sys.stdin", None)
    assert ar.detect_cli_started_by(environ={}) == "script"
    assert ar.detect_cli_started_by(environ={"CI": "true", "CLAUDECODE": "1"}, is_tty=True) == "agent"
    assert ar.detect_cli_started_by(environ={"CI": "true"}, is_tty=True) == "ci"
    assert ar.detect_cli_started_by(environ={"CI": "false"}, is_tty=True) == "terminal"
    assert ar.detect_cli_started_by(environ={}, is_tty=False) == "script"
    assert len(ar.get_cli_machine_id()) == 64
    assert ar.get_cli_machine_id(namespace="one") != ar.get_cli_machine_id(namespace="two")


@pytest.mark.anyio
async def test_async_checkpoint_delivers_queued_request_after_timeout():
    import httpx

    requests_seen = []

    def handle(request):
        requests_seen.append(json.loads(request.content))
        if len(requests_seen) == 1:
            raise httpx.ReadTimeout("example")
        return httpx.Response(200, json=_verdict())

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as transport:
        async with ar.AsyncTrustClient("example", client=transport) as client:
            assert (await client.checkpoint({"surface": "api", "checkpoint": "signup"}))["degraded"]
            assert await client.flush_pending_replays() == 1
            assert await client.flush_pending_replays() == 0
            assert (await client.checkpoint({"surface": "api", "checkpoint": "signup"}))["enforced"]

    assert len(requests_seen) == 3
    assert requests_seen[0] == requests_seen[1]
    assert requests_seen[1]["idempotencyKey"] != requests_seen[2]["idempotencyKey"]


def test_grant_cache_evicts_least_recently_used_entry():
    session = Mock(spec=requests.Session)
    session.get.return_value = _response(404)
    client = ar.TrustClient("example", session=session, max_entries=2)
    for account_id in ("one", "two", "one", "three"):
        client.get_grant(account_id)
    assert client.get_grant("one")["from_cache"]
    assert not client.get_grant("two")["from_cache"]
    assert session.get.call_count == 4


class _RecordingAdapter(BaseAdapter):
    def __init__(self, statuses):
        self.statuses = iter(statuses)
        self.requests = []

    def send(self, request, *args, **kwargs):
        self.requests.append(request)
        response = requests.Response()
        response.status_code = next(self.statuses)
        response.headers["Location"] = "https://elsewhere.example.com"
        response.raw = io.BytesIO(b"")
        response.request = request
        return response

    def close(self):
        pass


def test_sync_permanent_errors_do_not_replay_or_replace_bearer():
    session = requests.Session()
    session.auth = ("user", "pass")
    adapter = _RecordingAdapter([400, 302, 404])
    session.mount("https://", adapter)
    with ar.TrustClient("example", session=session) as client:
        assert client.checkpoint({"surface": "api", "checkpoint": "signup"})["degraded"]
        assert client.flush_pending_replays() == 0
        assert client.checkpoint({"surface": "api", "checkpoint": "signup"})["degraded"]
        assert client.flush_pending_replays() == 0
        assert client.get_grant("account")["grant"] is None
    assert [request.headers["Authorization"] for request in adapter.requests] == ["Bearer example"] * 3
    assert all(request.url.startswith("https://api.agentrail.co/") for request in adapter.requests)


def test_replay_discards_request_after_permanent_refusal():
    session = Mock(spec=requests.Session)
    session.post.side_effect = [_response(status) for status in (429, 400)]
    client = ar.TrustClient("example", session=session)
    assert client.checkpoint({"surface": "api", "checkpoint": "signup"})["degraded"]
    assert client.flush_pending_replays() == 0
    assert client.flush_pending_replays() == 0
    assert session.post.call_count == 2


def test_grant_invalidates_by_id_and_hash():
    session = Mock(spec=requests.Session)
    session.get.side_effect = [_response(200, json.dumps(_grant()).encode()) for _ in range(4)]
    client = ar.TrustClient("example", session=session)
    client.get_grant("a", account_kind="org")
    client.get_grant("b", account_kind="org")
    client.invalidate_grant("a", account_kind="org")
    assert not client.get_grant("a", account_kind="org")["from_cache"]
    assert client.get_grant("b", account_kind="org")["from_cache"]
    client.invalidate_grant_by_hash("example")
    assert not client.get_grant("b", account_kind="org")["from_cache"]


def test_proxy_hops_and_cloudflare_are_explicit():
    scope = {
        "headers": [
            (b"x-forwarded-for", b"192.0.2.99, 192.0.2.1"),
            (b"x-forwarded-for", b"192.0.2.2"),
            (b"cf-connecting-ip", b"192.0.2.98"),
        ]
    }
    assert ar.extract_asgi_trust_request(scope, trusted_proxy_headers=True)["request"]["ip"] == "192.0.2.2"
    assert (
        ar.extract_asgi_trust_request(
            scope,
            trusted_proxy_headers=True,
            trusted_proxy_hops=1,
        )["request"]["ip"]
        == "192.0.2.1"
    )
    assert (
        ar.extract_asgi_trust_request(
            scope,
            trusted_proxy_headers=True,
            trust_cloudflare_header=True,
        )["request"]["ip"]
        == "192.0.2.98"
    )
    assert "ip" not in ar.extract_asgi_trust_request(scope, trust_cloudflare_header=True)["request"]


def test_sync_oversize_stream_fails_open_and_closes_body():
    session = Mock(spec=requests.Session)
    response = _response(200, b"x" * (256 * 1024 + 1))
    session.post.return_value = response
    reasons = []
    client = ar.TrustClient("example", session=session, on_degraded=lambda reason, _error: reasons.append(reason))
    assert client.checkpoint({"surface": "api", "checkpoint": "signup"})["degraded"]
    assert session.post.call_args.kwargs["stream"]
    assert response.raw.closed
    assert reasons == ["invalid_response"]


# Fails if someone drops the per-chunk deadline check: MockTransport has no read
# timeout, so only the total deadline ends a drip-fed body.
@pytest.mark.anyio
async def test_async_total_deadline_cancels_slow_stream():
    import anyio
    import httpx

    class DripStream(httpx.AsyncByteStream):
        closed = False

        async def __aiter__(self):
            while True:
                yield b" "
                await anyio.sleep(0.002)

        async def aclose(self):
            self.closed = True

    stream = DripStream()
    reasons = []
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=stream))
    ) as transport:
        async with ar.AsyncTrustClient(
            "example",
            client=transport,
            timeout=0.02,
            on_degraded=lambda reason, _error: reasons.append(reason),
        ) as client:
            with anyio.fail_after(1):
                assert (await client.checkpoint({"surface": "api", "checkpoint": "signup"}))["degraded"]
    assert stream.closed
    assert reasons == ["timeout"]


# Fails if someone lets a timeout handler absorb the caller's cancellation: with
# "absorbed", the transport turns the cancel into ReadTimeout, as httpcore's
# per-read cancel scope does when the cancel lands on its deadline.
@pytest.mark.anyio
@pytest.mark.parametrize("absorbed", [False, True], ids=["mid_flight", "racing_timeout"])
@pytest.mark.parametrize("call", ["checkpoint", "get_grant"])
async def test_async_cancellation_propagates(call, absorbed):
    import asyncio

    import httpx

    started = asyncio.Event()

    class StalledStream(httpx.AsyncByteStream):
        closed = False

        async def __aiter__(self):
            yield b"{"
            started.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                if absorbed:
                    raise httpx.ReadTimeout("example") from None
                raise

        async def aclose(self):
            self.closed = True

    stream = StalledStream()
    reasons = []
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=stream))
    ) as transport:
        client = ar.AsyncTrustClient(
            "example", client=transport, timeout=5, on_degraded=lambda reason, _error: reasons.append(reason)
        )
        if call == "checkpoint":
            task = asyncio.ensure_future(client.checkpoint({"surface": "api", "checkpoint": "signup"}))
        else:
            task = asyncio.ensure_future(client.get_grant("account"))
        await asyncio.wait_for(started.wait(), 1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert stream.closed
    assert reasons == []
    assert not client._pending


def test_sync_stream_rejects_response_after_total_deadline(monkeypatch):
    session = Mock(spec=requests.Session)
    session.post.return_value = _response(200, json.dumps(_verdict()).encode())
    ticks = iter([0.0, 0.1, 1.1])
    monkeypatch.setattr("agentrail_python.trust.time", SimpleNamespace(monotonic=lambda: next(ticks)))
    reasons = []
    client = ar.TrustClient("example", session=session, on_degraded=lambda reason, _error: reasons.append(reason))
    assert client.checkpoint({"surface": "api", "checkpoint": "signup"})["degraded"]
    assert reasons == ["timeout"]


def test_failed_degraded_hook_reports_once():
    def fails(_reason, _error):
        raise RuntimeError("example")

    session = Mock(spec=requests.Session)
    session.post.return_value = _response(503)
    reported = []
    client = ar.TrustClient("example", session=session, on_degraded=fails, on_error=reported.append)
    assert client.checkpoint({"surface": "api", "checkpoint": "signup"})["degraded"]
    assert len(reported) == 1


def test_missing_httpx_has_actionable_error(monkeypatch):
    import sys

    monkeypatch.setitem(sys.modules, "httpx", None)
    with pytest.raises(ImportError, match=r"install agentrail-python\[httpx\]"):
        ar.AsyncTrustClient("example")


def test_grant_max_stale_ttl_validation():
    for invalid in (-0.1, -1, float("nan"), True):
        with pytest.raises(ar.TrustClientConfigError):
            ar.TrustClient("example", max_stale_ttl=invalid)
        with pytest.raises(ar.TrustClientConfigError):
            ar.AsyncTrustClient("example", max_stale_ttl=invalid)


# Fails if someone removes the staleness bound, stops updating confirmed_at on
# 304, or returns stale grants on non-transient failures.
def test_sync_grant_stale_fallback_bound_and_failure_classes(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr("agentrail_python.trust.time", SimpleNamespace(monotonic=lambda: clock[0]))
    grant = _grant()
    session = Mock(spec=requests.Session)
    reasons = []
    client = ar.TrustClient(
        "example",
        session=session,
        cache_ttl=60.0,
        max_stale_ttl=300.0,
        on_degraded=lambda reason, _error: reasons.append(reason),
    )

    session.get.return_value = _response(200, json.dumps(grant).encode(), {"etag": '"v1"'})
    assert client.get_grant("acct", account_kind="org") == dict(grant=grant, from_cache=False, degraded=False)

    # Transient failures within max_stale_ttl return the cached grant as degraded.
    clock[0] = 200.0
    for outcome_effect in (
        requests.Timeout("slow"),
        requests.ConnectionError("down"),
        _response(408),
        _response(429),
        _response(503),
    ):
        session.get.side_effect = [outcome_effect]
        assert client.get_grant("acct", account_kind="org") == dict(grant=grant, from_cache=True, degraded=True)

    # Non-transient failures never return a stale grant, even while fresh.
    clock[0] = 200.0
    for bad_response in (
        _response(200, json.dumps({"accountHash": "wrong"}).encode()),
        _response(200, b"{"),
        _response(200, b"x" * (256 * 1024 + 1)),
        _response(400),
    ):
        session.get.side_effect = [bad_response]
        assert client.get_grant("acct", account_kind="org") == dict(grant=None, from_cache=False, degraded=True)

    # A 304 revalidation refreshes confirmed_at and extends the stale window.
    clock[0] = 250.0
    session.get.side_effect = [_response(304)]
    assert client.get_grant("acct", account_kind="org") == dict(grant=grant, from_cache=True, degraded=False)

    # 400s after initial 200 (> 300s), but 150s after 304 (< 300s): still eligible.
    clock[0] = 400.0
    session.get.side_effect = [requests.Timeout("slow")]
    assert client.get_grant("acct", account_kind="org") == dict(grant=grant, from_cache=True, degraded=True)

    # At exact boundary (550 - 250 == 300): stale fallback expires.
    clock[0] = 550.0
    session.get.side_effect = [requests.Timeout("slow")]
    assert client.get_grant("acct", account_kind="org") == dict(grant=None, from_cache=False, degraded=True)

    assert reasons == [
        "timeout",
        "network_error",
        "http_error",
        "http_error",
        "http_error",
        "invalid_response",
        "invalid_json",
        "invalid_response",
        "http_error",
        "timeout",
        "timeout",
    ]


# Fails if someone skips the generation check in _grant_failure: a revocation
# webhook arriving mid-flight would still be overridden by the stale entry.
def test_sync_grant_mid_flight_invalidation_suppresses_stale_fallback():
    grant = _grant()
    session = Mock(spec=requests.Session)
    client = ar.TrustClient("example", session=session, cache_ttl=0.0, max_stale_ttl=300.0)

    session.get.return_value = _response(200, json.dumps(grant).encode(), {"etag": '"v1"'})
    assert client.get_grant("acct", account_kind="org") == dict(grant=grant, from_cache=False, degraded=False)

    def revoke_and_fail(*_args, **_kwargs):
        client.invalidate_grant_by_hash("example")
        raise requests.Timeout("slow")

    session.get.side_effect = revoke_and_fail
    assert client.get_grant("acct", account_kind="org") == dict(grant=None, from_cache=False, degraded=True)


# Fails if someone omits max_stale_ttl or failure-class checks in AsyncTrustClient.
@pytest.mark.anyio
async def test_async_grant_stale_fallback_bound_and_failure_classes(monkeypatch):
    import httpx

    clock = [0.0]
    monkeypatch.setattr("agentrail_python.trust.time", SimpleNamespace(monotonic=lambda: clock[0]))
    grant = _grant()
    actions = iter(
        [
            lambda: httpx.Response(200, json=grant, headers={"ETag": '"v1"'}),
            lambda: (_ for _ in ()).throw(httpx.ReadTimeout("slow")),
            lambda: (_ for _ in ()).throw(httpx.ConnectError("down")),
            lambda: httpx.Response(429),
            lambda: httpx.Response(503),
            lambda: httpx.Response(200, json={"accountHash": "wrong"}),
            lambda: httpx.Response(200, content=b"{"),
            lambda: httpx.Response(400),
            lambda: httpx.Response(304),
            lambda: (_ for _ in ()).throw(httpx.ReadTimeout("slow")),
            lambda: (_ for _ in ()).throw(httpx.ReadTimeout("slow")),
        ]
    )

    def handle(_request):
        return next(actions)()

    reasons = []
    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as transport:
        async with ar.AsyncTrustClient(
            "example",
            client=transport,
            cache_ttl=60.0,
            max_stale_ttl=300.0,
            on_degraded=lambda reason, _error: reasons.append(reason),
        ) as client:
            assert await client.get_grant("acct", account_kind="org") == dict(
                grant=grant, from_cache=False, degraded=False
            )

            clock[0] = 200.0
            for _ in range(4):
                assert await client.get_grant("acct", account_kind="org") == dict(
                    grant=grant, from_cache=True, degraded=True
                )

            for _ in range(3):
                assert await client.get_grant("acct", account_kind="org") == dict(
                    grant=None, from_cache=False, degraded=True
                )

            clock[0] = 250.0
            assert await client.get_grant("acct", account_kind="org") == dict(
                grant=grant, from_cache=True, degraded=False
            )

            clock[0] = 400.0
            assert await client.get_grant("acct", account_kind="org") == dict(
                grant=grant, from_cache=True, degraded=True
            )

            clock[0] = 550.0
            assert await client.get_grant("acct", account_kind="org") == dict(
                grant=None, from_cache=False, degraded=True
            )

    assert reasons == [
        "timeout",
        "network_error",
        "http_error",
        "http_error",
        "invalid_response",
        "invalid_json",
        "http_error",
        "timeout",
        "timeout",
    ]


# Fails if someone skips the generation check in AsyncTrustClient.get_grant.
@pytest.mark.anyio
async def test_async_grant_mid_flight_invalidation_suppresses_stale_fallback():
    import httpx

    grant = _grant()
    calls = 0
    client_ref: list[ar.AsyncTrustClient] = []

    def handle(_request):
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(200, json=grant, headers={"ETag": '"v1"'})
        client_ref[0].invalidate_grant_by_hash("example")
        raise httpx.ReadTimeout("slow")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as transport:
        async with ar.AsyncTrustClient("example", client=transport, cache_ttl=0.0, max_stale_ttl=300.0) as client:
            client_ref.append(client)
            assert await client.get_grant("acct", account_kind="org") == dict(
                grant=grant, from_cache=False, degraded=False
            )
            assert await client.get_grant("acct", account_kind="org") == dict(
                grant=None, from_cache=False, degraded=True
            )
