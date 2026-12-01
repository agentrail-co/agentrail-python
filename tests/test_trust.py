# Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
import hmac
import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import requests

import agentrail_python as ar
from agentrail_python import trust
from agentrail_python._cli import cli_attributes
from agentrail_python.mcp import mcp_trust_request
from support import CONTRACT


def test_checkpoint_validates_before_enforcing():
    rule = dict(ruleId="rule", ruleName="Block", mode="active", rung=3, recommendedAction="block")
    verdict = dict(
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
    session = Mock(spec=requests.Session)
    client = ar.create_trust_client("ajk_" + "example", endpoint="https://example.com/", session=session)

    def check(body):
        session.post.return_value = SimpleNamespace(status_code=200, content=json.dumps(body).encode())
        return client.checkpoint({"surface": "api", "checkpoint": "signup"})

    assert check(verdict) == {**verdict, "degraded": False}
    assert session.post.call_args.args == ("https://example.com/v1/trust/checkpoints",)
    client.checkpoint(
        {"surface": "api", "checkpoint": "signup", "request": {"userAgent": "explicit"}},
        incoming_request={"HTTP_USER_AGENT": "browser", "HTTP_X_AGENTRAIL_SELF_TEST": "test"},
    )
    assert session.post.call_args.kwargs["headers"] == {"Authorization": "Bearer ajk_example"}
    assert session.post.call_args.kwargs["json"] == {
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
        session.post.return_value.status_code = status
        with pytest.raises(ar.TrustClientConfigError) as caught:
            client.checkpoint({})
        assert caught.value.status == status
    for status in (500, 200):
        session.post.return_value.status_code = status
        session.post.return_value.content = b"{"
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
        assert ar.incoming_request(scope, trusted_proxy_headers=True)["request"]["ip"] == "192.0.2.1"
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
    monkeypatch.setattr(trust.hmac, "compare_digest", compare)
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
    session.post.return_value.status_code = 500
    ar.TrustClient("ajk_" + "example", session=session).checkpoint(
        {"surface": "mcp", "checkpoint": "mcp_connected"},
        mcp_protocol_version=facts["mcpProtocolVersion"],
        mcp_capabilities=facts["mcpCapabilities"],
        cli_started_by="agent",
        cli_machine_id=machine,
        self_test_token="test",
    )
    assert session.post.call_args.kwargs["json"] == {
        "surface": "mcp",
        "checkpoint": "mcp_connected",
        "selfTestToken": "test",
        "request": {**facts, "cliStartedBy": "agent", "cliMachineId": machine},
    }
