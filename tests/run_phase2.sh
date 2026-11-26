#!/usr/bin/env bash
# Run the phase-2 suite against a THROWAWAY local instance.
#
# It used to run against the shared dev instance on :8444, which meant that
# while the suite ran, anyone with that page open saw the test's workspaces and
# fake credentials appear in front of them. The state was always restored
# afterwards, but the disruption was real. The tests now get their own server
# and their own empty data directory, so the dev instance is never touched.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
PORT=${ATLAS_TEST_PORT:-8898}
DATA=$(mktemp -d "${TMPDIR:-/tmp}/atlas-test-XXXXXX")

cleanup() {
  [ -n "${SRV:-}" ] && kill "$SRV" 2>/dev/null
  rm -rf "$DATA"
}
trap cleanup EXIT

echo "== starting throwaway instance on 127.0.0.1:$PORT (data: $DATA)"
python3 -I "$ROOT/server.py" --bind 127.0.0.1 --port "$PORT" --data "$DATA" \
  >/dev/null 2>&1 &
SRV=$!
sleep 2
curl -s -o /dev/null "http://127.0.0.1:$PORT/" || { echo "instance did not start"; exit 1; }

ATLAS_URL="http://127.0.0.1:$PORT/" python3 -I "$HERE/test_v4_phase2.py"
RC=$?
echo "== throwaway instance stopped; the dev instance on :8444 was never touched"
exit $RC
