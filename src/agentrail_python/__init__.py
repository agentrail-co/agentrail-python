# Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
"""Agentrail for Python: backend journey evidence over OpenTelemetry.

``agentrail = init(Options(...))``, the same with or without Sentry, Datadog or
an OpenTelemetry setup of your own: Agentrail registers no OpenTelemetry global.
"""

from ._client import Client, Diagnostics, MilestoneScope
from ._init import init
from ._options import (
    AuthorizedOperation,
    CaptureCode,
    CaptureError,
    CapturePayloads,
    CollectorOptions,
    ConfigurationError,
    IncomingRequest,
    IPLocation,
    LocationSource,
    LogsOptions,
    McpContext,
    McpPayload,
    MilestoneContext,
    Options,
    PerformanceContext,
    PluginInvocation,
    PrincipalKind,
    QueueOptions,
    Surface,
    VerifiedIdentity,
)
from ._privacy import StructuredLog
from ._queue import QueueStats
from ._version import VERSION
from .trust import (
    DEFAULT_TRUST_ENDPOINT,
    AsyncTrustClient,
    TrustClient,
    TrustClientConfigError,
    create_trust_client,
    effective_trust_action,
    extract_trust_request,
    format_agent_trust_response,
    incoming_request,
)
from .trust_cli import detect_cli_started_by, get_cli_machine_id
from .trust_middleware import extract_asgi_trust_request, extract_mcp_trust_request, extract_wsgi_trust_request
from .trust_types import (
    TrustAccountKind,
    TrustCheckpointInput,
    TrustCheckpointKind,
    TrustCheckpointOutcome,
    TrustDegradedReason,
    TrustGrant,
    TrustGrantOutcome,
    TrustGrantRevokedWebhook,
    TrustHeaders,
    TrustRequest,
    TrustSurface,
)
from .trust_webhook import parse_trust_grant_revoked_webhook, verify_trust_webhook

__version__ = VERSION
__all__ = [
    "DEFAULT_TRUST_ENDPOINT",
    "VERSION",
    "AsyncTrustClient",
    "AuthorizedOperation",
    "CaptureCode",
    "CaptureError",
    "CapturePayloads",
    "Client",
    "CollectorOptions",
    "ConfigurationError",
    "Diagnostics",
    "IPLocation",
    "IncomingRequest",
    "LocationSource",
    "LogsOptions",
    "McpContext",
    "McpPayload",
    "MilestoneContext",
    "MilestoneScope",
    "Options",
    "PerformanceContext",
    "PluginInvocation",
    "PrincipalKind",
    "QueueOptions",
    "QueueStats",
    "StructuredLog",
    "Surface",
    "TrustAccountKind",
    "TrustCheckpointInput",
    "TrustCheckpointKind",
    "TrustCheckpointOutcome",
    "TrustClient",
    "TrustClientConfigError",
    "TrustDegradedReason",
    "TrustGrant",
    "TrustGrantOutcome",
    "TrustGrantRevokedWebhook",
    "TrustHeaders",
    "TrustRequest",
    "TrustSurface",
    "VerifiedIdentity",
    "create_trust_client",
    "detect_cli_started_by",
    "effective_trust_action",
    "extract_asgi_trust_request",
    "extract_mcp_trust_request",
    "extract_trust_request",
    "extract_wsgi_trust_request",
    "format_agent_trust_response",
    "get_cli_machine_id",
    "incoming_request",
    "init",
    "parse_trust_grant_revoked_webhook",
    "verify_trust_webhook",
]
