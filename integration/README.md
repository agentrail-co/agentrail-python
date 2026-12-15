# Real Agentrail receiver gate

Run from this checkout with uv, Docker, and an Agentrail checkout with its pinned
Node 24 and pnpm dependencies installed:

```sh
AGENTRAIL_DIR=/absolute/path/to/agentrail ./integration/run.sh
```

`capture.py` uses the public package: a Starlette app behind the ASGI
middleware identifies a synthetic user, opens a custom milestone, writes two
correlated logs and makes an outgoing `httpx` call to an allowed origin, the
milestone's supporting span, with a synthetic location hook. A local collector
keeps the exact OTLP protobuf bytes. There are no provider calls, real
identities or production credentials; the collector token and hash key are
synthetic.

The runner copies the receiver test into a uniquely named
temporary Agentrail API test, then runs `pnpm --filter @agentrail/api test:file`.
Agentrail's Testcontainers fixture makes a real PostgreSQL server and a migrated
database. The test creates a backend (`node`) journey source through the public
API, sends the captured bytes logs first and trace batches reversed, then
repeats every delivery unchanged. Fresh reads check that:

- three spans and two logs are stored once, through the retries;
- the resource keeps `agentrail-python`, its service identity and hash key ID;
- the HTTP entry and the milestone are both entries, with supporting spans
  beneath the milestone;
- principal and acting-user hashes equal independently computed HMACs, and the
  location is on both entries;
- the linker stores one journey with an active trace proof, the milestone's
  exact supporting subtree, both logs attached, one error, and no diagnostics.

The copied test and the capture are removed on exit, failures included. The
test is the Go SDK's gate with the component, names and keys changed.

## Evidence

Against the Agentrail receiver with `agentrail-python` backend SDK recognition,
the gate passed: one test file, one test. With that one line
removed (the receiver as on `main` before it), the gate failed: "Python server
entry and explicit milestone must both be admitted", because only the HTTP
entry was admitted. Deploy the receiver change before customers install the
package.
