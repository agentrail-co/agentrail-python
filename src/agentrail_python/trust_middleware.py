# Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
"""Request adapters for calling Actor Trust at an application checkpoint."""

from collections.abc import Mapping
from typing import Any

from .trust import extract_trust_request


def extract_asgi_trust_request(
    scope: Mapping[str, object],
    *,
    trusted_proxy_headers: bool = False,
    trusted_proxy_hops: int = 0,
    trust_cloudflare_header: bool = False,
    trust_peer_address: bool = False,
    ip: str | None = None,
) -> dict[str, Any]:
    """Return checkpoint fields from an ASGI scope without reading the body."""
    return extract_trust_request(
        scope,
        trusted_proxy_headers=trusted_proxy_headers,
        trusted_proxy_hops=trusted_proxy_hops,
        trust_cloudflare_header=trust_cloudflare_header,
        trust_peer_address=trust_peer_address,
        ip=ip,
    )


def extract_wsgi_trust_request(
    environ: Mapping[str, object],
    *,
    trusted_proxy_headers: bool = False,
    trusted_proxy_hops: int = 0,
    trust_cloudflare_header: bool = False,
    trust_peer_address: bool = False,
    ip: str | None = None,
) -> dict[str, Any]:
    """Return checkpoint fields from a WSGI environment without reading the body."""
    return extract_trust_request(
        environ,
        trusted_proxy_headers=trusted_proxy_headers,
        trusted_proxy_hops=trusted_proxy_hops,
        trust_cloudflare_header=trust_cloudflare_header,
        trust_peer_address=trust_peer_address,
        ip=ip,
    )


def extract_mcp_trust_request(
    context: Any,
    *,
    trusted_proxy_headers: bool = False,
    trusted_proxy_hops: int = 0,
    trust_cloudflare_header: bool = False,
    trust_peer_address: bool = False,
    ip: str | None = None,
) -> dict[str, Any]:
    """Return checkpoint fields from the current MCP handler's context."""
    from .mcp import mcp_trust_request

    request = getattr(context.request_context, "request", None)
    result = extract_trust_request(
        request if request is not None else {},
        trusted_proxy_headers=trusted_proxy_headers,
        trusted_proxy_hops=trusted_proxy_hops,
        trust_cloudflare_header=trust_cloudflare_header,
        trust_peer_address=trust_peer_address,
        ip=ip,
    )
    facts = {**result.get("request", {}), **mcp_trust_request(context)}
    if facts:
        result["request"] = facts
    return result
