#!/usr/bin/env bash
# Copy this repository's pipeline into a netFound checkout.
#
# The scripts in repro/ resolve paths relative to the netFound repository root
# (src/, pre_process_src/, configs/, checkpoints/netFound-small). They were run
# inside a netFound clone based on upstream commit b3ab5a3 of
# https://github.com/SNL-UCSB/netFound with the files below added.
#
# Usage: setup/apply_overlay.sh /path/to/netFound
set -euo pipefail

BASE_COMMIT=b3ab5a3aa72640cc725ef207fb0145b039a57d35
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="${1:?usage: setup/apply_overlay.sh /path/to/netFound}"
TARGET="$(cd "$TARGET" && pwd)"

[ -f "$TARGET/src/netFoundInference.py" ] && [ -d "$TARGET/pre_process_src" ] || {
  echo "error: $TARGET does not look like a netFound checkout" >&2; exit 1; }

if git -C "$TARGET" rev-parse HEAD >/dev/null 2>&1; then
  head_commit="$(git -C "$TARGET" rev-parse HEAD)"
  if [ "$head_commit" != "$BASE_COMMIT" ]; then
    echo "warning: netFound HEAD is $head_commit; the results were produced on $BASE_COMMIT" >&2
  fi
fi

for d in repro results; do
  if [ -e "$TARGET/$d" ]; then
    echo "error: $TARGET/$d already exists; refusing to overwrite" >&2; exit 1
  fi
done

cp -v "$HERE/netfound_overlay/pre_process_src/Tokenize_subflow_meta_pktcap.py" "$TARGET/pre_process_src/"
cp -R "$HERE/repro" "$TARGET/repro"
cp -R "$HERE/results" "$TARGET/results"
echo "copied repro/ and results/ into $TARGET"
