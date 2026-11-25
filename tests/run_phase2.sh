#!/usr/bin/env bash
# Snapshot the V4 dev state, run the phase-2 suite, restore the state.
# The tests create and delete their own workspaces, but a snapshot means a
# crashed run can never leave the dev instance in a half-modified state.
set -uo pipefail
HOST=root@atlas
REMOTE=/var/lib/oscp-atlas-v4/state.json
STAMP=$(date +%Y%m%d-%H%M%S)
LOCAL=${TMPDIR:-/tmp}/atlas-v4-state-$STAMP.json

echo "== snapshotting $REMOTE"
scp -q "$HOST:$REMOTE" "$LOCAL" || { echo "snapshot FAILED - aborting"; exit 1; }
echo "   saved to $LOCAL"

python3 -I "$(dirname "$0")/test_v4_phase2.py"
RC=$?

echo "== restoring state"
scp -q "$LOCAL" "$HOST:$REMOTE" \
  && ssh "$HOST" "chown atlas:atlas $REMOTE && systemctl restart oscp-atlas-v4" \
  && echo "   restored" || echo "   RESTORE FAILED - state backup is at $LOCAL"

exit $RC
