# Agentrail for Python

[![CI](https://github.com/agentrail-co/agentrail-python/actions/workflows/ci.yml/badge.svg)](https://github.com/agentrail-co/agentrail-python/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/agentrail-python)](https://pypi.org/project/agentrail-python/)
[![Python](https://img.shields.io/pypi/pyversions/agentrail-python)](https://pypi.org/project/agentrail-python/)
[![Licence](https://img.shields.io/pypi/l/agentrail-python)](https://github.com/agentrail-co/agentrail-python/blob/main/LICENSE)

`agentrail-python` adds your Python servers to the journeys
[Agentrail](https://www.agentrail.co) follows: the requests they answer, the
calls they make, the identity your application verified, the milestones you
name, your logs and your MCP traffic. Bodies and raw identities never leave
your process; MCP arguments and results leave it only when you turn on
`capture_payloads`.

Works with FastAPI, Starlette, Django, Flask and any ASGI or WSGI application.
Requires **Python 3.10 or later**.

## Install

```sh
pip install agentrail-python
```

Add `[httpx]`, `[requests]` or `[mcp]` for those integrations, and `[gateway]`
to check calls from an Agent Gateway, for example
`pip install "agentrail-python[httpx,mcp]"`.

In Agentrail, open **Journeys**, select **Set up** and choose **Your servers**.
Agentrail shows the source's **Secret** and the workspace's **Hash key** once,
with your collector address. Keep both on your servers, never in a page, for
example as `AGENTRAIL_SECRET` and `AGENTRAIL_HASH_KEY`.

## Quick start

> **Using a coding agent?** Run `npx agentrail-skills@latest` (from [agentrail-skills](https://github.com/agentrail-co/agentrail-skills)) and tell Claude Code, Codex, Cursor, or Antigravity **"Set up Agentrail"** to wire up `agentrail-python` automatically.

```python
import os
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI

import agentrail_python as ar
from agentrail_python.asgi import AgentrailASGIMiddleware
from my_app.auth import current_user  # your own authentication

# Once, when the process starts.
agentrail = ar.init(
    ar.Options(
        collector=ar.CollectorOptions(
            endpoint="https://<collector>/ingest/otlp",
            secret=os.environ["AGENTRAIL_SECRET"],
        ),
        hash_key=os.environ["AGENTRAIL_HASH_KEY"],
        service_name="orders-api",
    )
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield
    agentrail.shutdown()  # sends what is still queued


app = FastAPI(lifespan=lifespan)
app.add_middleware(AgentrailASGIMiddleware, client=agentrail)  # records each request


@app.post("/orders/{order_id}/confirm")
async def confirm(order_id: str, user=Depends(current_user)):
    # Only after your application has authenticated the caller. Ids are hashed.
    agentrail.identify(ar.VerifiedIdentity(kind="user", id=user.id))

    # A business step, with a stable name.
    with agentrail.start_milestone("checkout.confirm", ar.MilestoneContext(surface="custom", kind="checkout.confirm")):
        ...
```

Other frameworks wrap the application once:

```python
application = agentrail.asgi(get_asgi_application())  # Django (ASGI), Starlette, any ASGI app
application = agentrail.wsgi(get_wsgi_application())  # Django (WSGI)
app.wsgi_app = agentrail.wsgi(app.wsgi_app)  # Flask, any WSGI app
```

### Beside Sentry, Datadog or OpenTelemetry

The setup above is the same when your application already runs Sentry,
Datadog or OpenTelemetry, and there is nothing to change in theirs. They can
start before or after `init`, and their middleware can sit outside or inside
Agentrail's. Agentrail runs a tracer provider of its own and registers no
OpenTelemetry global: no tracer provider, logger provider, propagator or
context. Their spans never reach Agentrail, and Agentrail's never reach them.

Inside a request, your tracer's span stays current: your database and client
spans stay children of its server span, and its trace headers (`traceparent`,
`tracestate`, `baggage`, `sentry-trace`, `x-datadog-*`) go out on your calls as
it set them. Agentrail removes only its own headers,
`x-agentrail-trace-handoff` and `x-agentrail-cli`.

One limit: on a call to an origin in `outbound_origins`, Agentrail's signed
`traceparent` replaces your tracer's, and its `tracestate` is dropped with it.
A tracer that propagates by W3C `traceparent` alone, as OpenTelemetry does by
default, continues that hop under Agentrail's trace ID. Sentry and Datadog keep
their own trace there, since `sentry-trace`, `baggage` and `x-datadog-*` still
go out. OpenTelemetry's httpx instrumentation, installed with
`HTTPXClientInstrumentor().instrument()`, writes its `traceparent` beneath
Agentrail's transport, after Agentrail has signed: such a call reaches the
allowed origin with a `traceparent` the handoff does not name, and that service
records the caller as a link instead of continuing its trace.

Agentrail's capture and delivery take none of OpenTelemetry's `OTEL_*`
environment variables, which stay your exporters' and SDK's: your
`OTEL_EXPORTER_OTLP_*` headers, compression and certificates never reach
Agentrail's collector, and your attribute limits never cut its spans. The one
exception is `OTEL_SDK_DISABLED=true`, which also switches Agentrail off: it
records nothing and reports `entry_not_recording` to `on_error`.

With `DD_TRACE_OTEL_ENABLED` and `import ddtrace.auto`, import ddtrace before
`agentrail_python`, as Datadog asks anyway.

### Actor Trust checkpoints

Use a server API key at account checkpoints such as signup. Pass Python
field names such as `principal_id`. Existing wire field names also work. For
async routes, install `agentrail-python[httpx]` and use
`await AsyncTrustClient(...).checkpoint(...)`. Use a client per application
and close it at shutdown with `close()` or `await aclose()`.

```python
trust = ar.create_trust_client(os.environ["AGENTRAIL_SECRET_KEY"])
outcome = trust.checkpoint(
    {"surface": "api", "checkpoint": "signup", "principal_id": account.id},
    incoming_request=request,
)
guidance = ar.format_agent_trust_response(outcome, claim_url=claim_url)
if guidance:
    return JSONResponse(guidance["body"], status_code=guidance["status"])
```

An ASGI scope, WSGI environ, Starlette/FastAPI, Flask or Django request
supplies the user agent, header names, actor cookie and self-test marker.
Reading the direct peer address requires `trust_peer_address=True`. Enable
`trusted_proxy_headers=True` only behind trusted proxies. The SDK uses the
rightmost X-Forwarded-For entry by default. Set `trusted_proxy_hops` to the
number of trusted entries to skip from the right. Set
`trust_cloudflare_header=True` only when a trusted Cloudflare edge overwrites
that header and the origin accepts traffic only through that edge. It takes
effect only with `trusted_proxy_headers=True`, and CF-Connecting-IP then wins
over X-Forwarded-For. Values supplied in the checkpoint's `request`
dictionary take precedence over facts read from the request. Pass `ip=` for a
client address resolved by your app: it replaces the address from headers or
the peer, and also any `ip` in the `request` dictionary.
CLI requests can supply the starter and a hashed machine identifier using
`detect_cli_started_by()` and `get_cli_machine_id(namespace="my-cli")`.
The latter derives an ID from a private random seed stored under
`~/.agentrail`. For MCP
handlers, pass `{"request": mcp_trust_request(ctx), ...}` using
`agentrail_python.mcp.mcp_trust_request`. A caller that already knows the
facts can pass `mcp_protocol_version`, `mcp_capabilities`, `cli_started_by`,
`cli_machine_id` and `self_test_token` as checkpoint keyword arguments.

`effective_trust_action(outcome)` returns `"allow"` in shadow mode. An
unavailable service or malformed verdict allows the request to proceed and
sets `outcome["degraded"]`. Pass `on_degraded(reason, error)` as a callback
to receive diagnostics. Each call gets an idempotency key unless you provide
one. Schedule `flush_pending_replays()` to retry timeouts, network errors,
HTTP 408, 429, and 5xx responses while the process is running. A flush stops
at the first checkpoint that fails again in one of these ways and leaves it
and the rest queued. The in-memory queue holds 256 checkpoints by default and
drops the oldest entry when full. Queued payloads contain the checkpoint data
you sent. Both clients use a 1 second HTTP timeout by default, refuse redirects,
and cap streamed response bodies at 256 KiB.
HTTP 401 and 403 raise `TrustClientConfigError` with the HTTP status.

Use `get_grant(account_id, account_kind="org")` to check an account's standing
grant. Fresh grants are cached for 60 seconds by default. Expired entries are
revalidated with their ETag when available. Pass `bypass_cache=True` to
revalidate immediately. During an outage, a cached result can come back with
both `from_cache` and `degraded` set. An HTTP 404 produces `grant=None`.
Evict an entry by ID with `invalidate_grant()` or by hash with
`invalidate_grant_by_hash()`, for example after verifying a revocation webhook.

For webhooks, call `verify_trust_webhook(raw_body, headers, secrets)` with the
exact received bytes, then call `parse_trust_grant_revoked_webhook(raw_body)`
once verification succeeds. During the 24-hour rotation window,
pass both the current and previous secrets, then remove the previous one.
Each delivery has a five-minute timestamp tolerance.

### MCP

With the official `mcp` SDK, add the middleware first. Each JSON-RPC message
your server receives becomes a step: its method, outcome and JSON-RPC error
code, message sizes, the calling client and, on stateful streamable HTTP, a
keyed hash of the session ID (the opening `initialize` included). Wrapped
tools, resources and prompts are child spans of that step. Step names carry
the tool, the prompt and the requested resource URI (without its userinfo,
query or fragment), with payload capture off too.

A wrapped tool that raises is a failed call: `MCPServer` answers the exception
with an `isError` result of its own, and the step keeps `isError` but carries
the exception's type. A result your tool returns with `isError` is a failed
result (`tool_error`).

```python
from mcp.server.mcpserver import MCPServer
from agentrail_python.mcp import mcp_capture

capture = mcp_capture(agentrail)
server = MCPServer("orders", middleware=[capture.middleware])  # first in the list
server.tool(name="checkout")(capture.tool("checkout", checkout))

# Streamable HTTP: wrap the app so each MCP step sits under its HTTP request.
app = agentrail.asgi(server.streamable_http_app())
```

Behind `agentrail.asgi` (or `agentrail.wsgi`), a step whose message came by
HTTP also carries that request's method, URL (its query cut to Agentrail's
markers), user agent, header names (never a value), `Accept` and
`Accept-Encoding` (each only when the request sent one), and the message's
JSON-RPC id. ASGI gives the names in the order they arrived; WSGI keeps no
order, so they are sent lower-cased and sorted. A message over stdio, or from
an in-memory client, carries none; a wrapped function that is the step carries
them when it receives the `Context`.

Arguments and results are off by default. To send them, pass a redact hook; it
gets copies of `method`, `name`, `request` and `response` and returns what to
send, or `None` to send nothing:

```python
def redact(payload: ar.McpPayload):
    request = dict(payload["request"] or {})
    request.pop("arguments", None)
    return {"request": request, "response": payload["response"]}


capture = mcp_capture(agentrail, capture_payloads=ar.CapturePayloads(redact=redact))
```

When a span's two payloads together pass 14 MiB, they are cut to fit on a
character boundary, the longer first (both, when each passes half), and each
cut side is flagged. A multi-round-trip `requestState` is never sent. A request the MCP SDK refuses before its
middleware runs (a malformed body, a wrong header, an unknown session) is no
MCP step; behind `agentrail.asgi` it is still recorded as its HTTP request.

### Calls from an Agent Gateway

An Agent Gateway in front of your server signs the calls it passes on for a
signed-in customer's agent. `agentrail_python.gateway` checks that signature
offline and carries the caller on to your other services. It needs no `init`
and no hash key. Install `agentrail-python[gateway]`.

```python
from agentrail_python import gateway

# Once: it holds the gateway's public keys, and is thread-safe.
verifier = gateway.GatewayVerifier(
    issuer="https://acme.agents.example.com",  # your gateway's address
    audience="https://api.example.com",  # this server's own, without a path
)


@app.get("/orders")
def orders(request: Request):
    try:
        claims = verifier.verify(request.headers)
    except gateway.GatewayVerificationError as error:
        raise HTTPException(401) from error
    if claims is None:  # no assertion: your own authentication decides
        raise HTTPException(401)
    with gateway.attached(gateway.read(request.headers, verified_claims=claims)):
        requests.post("https://stock.internal/reserve", headers=gateway.outbound_headers())
        return load_orders(claims.user_id)
```

- **Decide by `claims` alone.** `read(...)` also tells you what the unsigned
  `ar.*` baggage says. `call.proven` is true only when the claims back it;
  otherwise `call.caller` is for logs. `call.mismatch` says that a proven call
  also carried other `ar.*` values, which are dropped.
- **Your own bearer tokens.** Without the gateway's own header, `verify` reads
  `Authorization: Bearer`, but only a token whose type is the gateway's,
  `gw+jwt`. For any other it returns `None`, and your own check decides. When
  it raises, always refuse the call.
- **Keys.** They come from your gateway's address, are held for up to five
  minutes, and are never looked up from a token. When they cannot be read,
  calls are refused with `error.reason == "jwks"`.
- **Coroutines.** `verify` blocks while it reads the keys: in an `async`
  handler, use `await asyncio.to_thread(verifier.verify, request.headers)`.
- **Traces.** `attached` puts the call's parent, baggage and caller in
  OpenTelemetry's context for the block, asyncio tasks included. That works
  with no OpenTelemetry SDK set up, and one that is continues the same trace.
- **Outgoing calls.** `outbound_headers()` holds `traceparent`, `tracestate`
  and `baggage`, with the customer's and agent's ids of a proven call only, and
  never a token. Send them to your own services, not to others'.

An MCP message carries its own trace in `params._meta`. Pass it to `read`, and
send `outbound_meta()` as the `_meta` of messages of your own:

```python
@server.tool()
async def read_order(order_id: str, ctx: Context) -> str:
    headers, params = ctx.headers or {}, ctx.request_context.params or {}
    claims = await asyncio.to_thread(verifier.verify, headers)
    with gateway.attached(gateway.read(headers, params.get("_meta"), claims)):
        ...
```

### Calls from a customer's CLI

When a customer's CLI uses [`agentrail-cli-sdk`](https://www.npmjs.com/package/agentrail-cli-sdk),
its requests say which command an agent ran, in which run and session. The
ASGI and WSGI middleware record that on the request's span, the session only as
a keyed hash, so the agent's CLI runs join its journey. There is nothing to
configure.

Agentrail never fails your request: anything it could not capture or send goes
to your `on_error` callback.

## Upgrading from 0.3

0.4 has one setup for everyone, and removes the one for an existing
OpenTelemetry provider:

- `create_processors` and `Processors` (its `bind`, `sampler`,
  `span_processor`, `log_processor` and `propagator`) are gone: call `init`
  instead, and leave your provider as it was.
- `Options.propagator` is gone: your propagator stays yours.
- `init` no longer refuses an existing tracer or logger provider, and sets
  none.
- Your own spans inside a request, such as those of
  `opentelemetry-instrumentation-*` packages, and logs written through an
  OpenTelemetry logger provider no longer reach Agentrail. Send logs with
  `agentrail.log` or `agentrail_python.logging.AgentrailHandler`.
- Calls made while answering a request keep your tracer's headers; only an
  allowed origin's `traceparent` is replaced.
- Work in a thread you start yourself is part of the request only when the
  thread runs in a copy of the request's context:
  `contextvars.copy_context().run(...)` or `asyncio.to_thread` (Starlette's and
  anyio's thread pools already do this). OpenTelemetry's threading
  instrumentation no longer carries Agentrail's request.

## Documentation

| | |
| --- | --- |
| [Install the Python SDK](https://www.agentrail.co/docs/guides/journeys-python) | Setup for each framework, outgoing calls, identity, milestones, logs, MCP and location |
| [Python SDK reference](https://www.agentrail.co/docs/guides/journeys-python-reference) | Every option, running beside Sentry, Datadog or OpenTelemetry, delivery and error codes, framework notes |
| [Leave out your own servers](https://www.agentrail.co/docs/guides/journeys-own-servers) | Skip calls between your own services |
| [Plugin workflow tracking](https://www.agentrail.co/docs/guides/plugin-performance) | Report workflow attempts and plugin calls on milestones |
| [What Agentrail records](https://www.agentrail.co/docs/guides/journeys-data) | What is sent, what is hashed, and what never leaves your process |

The same SDK is available for [Node](https://github.com/agentrail-co/agentrail-js/tree/main/packages/node)
(`agentrail-node`) and [Go](https://github.com/agentrail-co/agentrail-go) (`agentrail-go`).

## Contributing

Issues and pull requests are welcome. See
[CONTRIBUTING.md](https://github.com/agentrail-co/agentrail-python/blob/main/CONTRIBUTING.md)
for development and releasing.

## Licence

[Apache-2.0](https://github.com/agentrail-co/agentrail-python/blob/main/LICENSE).
