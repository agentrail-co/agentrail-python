# Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
"""Types for the Actor Trust request and wire responses."""

from collections.abc import Mapping, Sequence
from typing import Literal, TypedDict

TrustSurface = Literal["browser", "edge", "api", "mcp", "cli", "connector"]
TrustCheckpointKind = Literal[
    "signup",
    "free_tier_claimed",
    "api_key_created",
    "mcp_connected",
    "owner_claimed",
    "credential_created",
    "oauth_client_registered",
    "account_joined",
]
TrustAccountKind = Literal["user", "org"]
TrustGrantState = Literal["provisional", "sandbox", "granted", "withheld", "revoked"]
TrustAction = Literal[
    "allow",
    "allow_sandbox",
    "allow_with_owner_invite",
    "require_owner_claim",
    "step_up",
    "withhold_free_tier",
    "block",
]
TrustMode = Literal["active", "shadow"]
TrustCliStartedBy = Literal["agent", "ci", "terminal", "script"]
TrustFieldProvenance = Literal["edge_verified", "customer_asserted", "client_asserted"]
TrustHeaders = Mapping[str, str | Sequence[str]]
TrustDegradedReason = Literal["timeout", "network_error", "http_error", "invalid_json", "invalid_response"]


class TrustAccount(TypedDict):
    id: str
    kind: TrustAccountKind


class TrustOwner(TypedDict):
    id: str
    method: Literal["oauth", "verified_domain", "card", "sso"]


class TrustOAuthSubject(TypedDict):
    provider: str
    id: str


class TrustTargetResource(TypedDict):
    kind: Literal["domain", "repo", "webhook_host", "project", "other"]
    value: str


class TrustProvenance(TypedDict, total=False):
    ip: TrustFieldProvenance
    ja4: TrustFieldProvenance
    web_bot_auth: TrustFieldProvenance
    email_verified: TrustFieldProvenance
    owner: TrustFieldProvenance


class TrustRequest(TypedDict, total=False):
    ip: str
    user_agent: str
    ja4: str
    header_names: Sequence[str]
    cli_started_by: TrustCliStartedBy
    cli_machine_id: str
    mcp_protocol_version: str
    mcp_capabilities: Sequence[str]
    matched_wire_harness: str
    declared_harness: str
    web_bot_auth_verified: bool
    verified_operator: str
    signature: str
    signature_input: str
    signature_agent: str
    authority: str
    edge_attestation: str


class TrustBehaviour(TypedDict, total=False):
    tool_calls_count: int
    tool_think_time_median_ms: float
    otp_turnaround_ms: float


class _CheckpointRequired(TypedDict):
    surface: TrustSurface
    checkpoint: TrustCheckpointKind


class TrustCheckpointInput(_CheckpointRequired, total=False):
    idempotency_key: str
    principal_id: str
    principal_label: str
    account: TrustAccount
    auth_method: Literal[
        "email_password",
        "magic_link",
        "oauth_google",
        "oauth_github",
        "oauth_sso",
        "api_key",
        "mcp_oauth",
        "cli_device_code",
        "unknown",
    ]
    email: str
    email_verified: bool
    owner: TrustOwner
    credential_kind: Literal["session", "api_key", "cli_token", "mcp_oauth", "connector_oauth", "webhook"]
    oauth_subject: TrustOAuthSubject
    phone_hash: str
    payment_fingerprint: str
    target_resource: TrustTargetResource
    provenance: TrustProvenance
    session_hash: str
    egress_hash: str
    actor_token: str
    self_test_token: str
    incoming_headers: TrustHeaders
    incoming_url: str
    incoming_ip: str
    trusted_proxy_headers: bool
    trusted_proxy_hops: int
    trust_cloudflare_header: bool
    request: TrustRequest
    behaviour: TrustBehaviour


class TrustReason(TypedDict):
    signal: str
    summary: str


class TrustMatchedRule(TypedDict):
    ruleId: str
    ruleName: str
    mode: TrustMode
    rung: Literal[1, 2, 3]
    recommendedAction: TrustAction


class TrustCluster(TypedDict):
    primaryClusterId: str | None
    linkedAccounts24h: int


class _CheckpointOptional(TypedDict, total=False):
    checkpointId: str
    pAgent: float


class TrustCheckpointOutcome(_CheckpointOptional):
    degraded: bool
    mode: TrustMode
    enforced: bool
    actorClass: Literal["human", "delegated_agent", "autonomous_agent", "crawler", "spoofed", "unknown"]
    accountability: Literal["verified_operator", "claimed_owner", "anonymous_agent", "none"]
    behavioralDisposition: Literal[
        "welcome_delegated_agent",
        "welcome_evaluating_agent",
        "crawler",
        "suspicious_scraper_or_prober",
        "malicious_spoofer",
        "unknown",
    ]
    rung: Literal[1, 2, 3]
    riskLevel: Literal["low", "medium", "high", "critical"]
    confidence: Literal["low", "medium", "high"]
    recommendedAction: TrustAction
    signals: list[str]
    reasons: list[TrustReason]
    matchedRule: TrustMatchedRule | None
    shadowRuleMatches: list[TrustMatchedRule]
    cluster: TrustCluster
    engineVersion: str


class TrustGrant(TypedDict):
    accountHash: str
    accountKind: TrustAccountKind
    state: TrustGrantState
    version: int
    effectiveTier: str | None
    reason: str | None
    evidenceClusterIds: list[str]
    lastCheckpointId: str | None
    createdAt: str


class TrustGrantOutcome(TypedDict):
    grant: TrustGrant | None
    from_cache: bool
    degraded: bool


class TrustGrantRevokedWebhook(TypedDict):
    type: Literal["trust.grant.revoked"]
    workspaceId: str
    accountHash: str
    accountKind: TrustAccountKind
    previousState: TrustGrantState
    version: int
    reason: str | None
    checkpointId: str | None
    occurredAt: str
