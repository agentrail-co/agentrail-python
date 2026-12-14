#!/usr/bin/env bash
# Real receiver gate: the public Python SDK's protobuf through Agentrail's receiver,
# a disposable migrated PostgreSQL and the linker. A temporary test file is
# copied into the supplied Agentrail checkout and removed on exit.
set -euo pipefail
sdk_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
agentrail_dir="${AGENTRAIL_DIR:-${ARGUS_DIR:-${1:-$sdk_dir/../agentrail}}}"
agentrail_dir="$(cd "$agentrail_dir" && pwd)"
if [[ ! -f "$agentrail_dir/apps/api/test/support/database.ts" ]]; then
  printf '%s\n' 'AGENTRAIL_DIR must name an Agentrail checkout with installed dependencies.' >&2
  exit 2
fi
scratch="$(mktemp -d "${TMPDIR:-/tmp}/agentrail-python-gate.XXXXXXXX")"
owned_test="$agentrail_dir/apps/api/test/modules/agentrail-python-$(basename "$scratch").integration.test.ts"
test_created=0
cleanup() {
  if [[ "$test_created" == 1 ]]; then rm -f "$owned_test"; fi
  rm -rf "$scratch"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cd "$sdk_dir"
uv run --frozen python integration/capture.py --output "$scratch/capture.json"
(set -o noclobber; cat integration/argus-receiver.integration.test.ts > "$owned_test")
test_created=1
cd "$agentrail_dir"
printf 'Argus receiver revision: '
git rev-parse HEAD
AGENTRAIL_PYTHON_CAPTURE="$scratch/capture.json" NX_LOAD_DOT_ENV_FILES=false pnpm --filter @agentrail/api test:file "test/modules/$(basename "$owned_test")"
