# Shared test vectors and their provenance

Copied, never edited here. Update them where they are made and copy them again.

- `sdk-contract.json` is the contract of the collector Agentrail hosts, copied
  byte for byte and the same file as agentrail-js's
  `packages/contract/sdk-contract.json` (SHA-256
  `d8868f5d3a0c2a8b7a560cbf0faea8243cec8e0f6a63cdbd16480accf246f8e1`). The
  open-source collector's `apps/api/sdk-contract.json` lacks Actor Trust's
  additions, so do not copy that one here. An event's `session.source` says where
  a site's edge got a session id; this SDK sends no such event, only the hash of
  an MCP or CLI session on its spans, and the collector names the session by its
  kind. The contract includes `cliHeader` (the `x-agentrail-cli` header a customer's
  CLI sends, how it is read, and its vectors), `otlp.cliAttributes` and
  `otlp.cliSpans`, which the middleware sends, and the event's `cli`; and
  `otlp.mcpAttributes`, `otlp.mcpSpans` (a tool whose handler raised is a
  failed call, with its type, ranked before `tool_error`; `requestFacts`, what
  a step says of the HTTP request that carried its message),
  `otlp.mcpRequestFacts` (two recorded requests, Claude Code 2.1.318 and Codex
  0.166.0, and the attributes an SDK sends for each), `otlp.headerNames` (with
  `cdn-loop`, `true-client-ip`, the `x-amz-cf-*` and `cloudfront-*` names
  CloudFront adds, Fastly's `fastly-*`, Akamai's `akamai-*` and `x-akamai-*`,
  the `render-proxy-ttl`, `rndr-id` and
  `x-request-start` Render's proxy adds and the `x-agentrail-trace-handoff` an
  Agentrail edge adds among the names no caller writes; this SDK sends every
  name and the collector leaves those out), the client
  id a connected app's token was issued to (`principal.client`),
  `otlp.limits.mcpPayloadBytes` and `exportBatchBytes`, the standard MCP naming
  attributes, `tool_error`, and the `sdk-mcp-*` fixtures; and `gatewayCall`, the
  call an Agent Gateway sends a server: the names it uses, a key set and tokens
  signed by a synthetic key, good and bad, and what a server reads of each call
  and passes on. That collector's own tests write it.
- `interoperability/contract.json`, `javascript.json` and `markers.json` are
  copied from agentrail-go `testdata/interoperability/` at `ad62f2b34c71143de38388236cff431013d1227e`. Its
  `generate.mjs` writes them with `node:crypto`, native `JSON.stringify` and
  agentrail-core's marker parser, independently of any SDK's own encoder.
- `interoperability/performance.json` is written here by
  `node testdata/interoperability/generate-performance.mjs`, with `node:crypto`
  and `JSON.stringify`, as agentrail-node's `performance.ts` computes the
  operation hash.

The receiver recognizes `agentrail-python` beside `agentrail-node` and
`agentrail-go` for identity and milestones; an older receiver accepts the spans
but drops those. `integration/run.sh` proves it against a real receiver.
