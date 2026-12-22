#!/bin/sh
# Runs the lab in a private network namespace (no root needed). It stops the project's Aether first, because the embedded
# database allows one server, and starts it again afterwards.
# Usage: HALCYON_PROJECT=/path/to/project HALCYON_ADMIN_PASSWORD=... ./run.sh
set -e
here=$(cd "$(dirname "$0")" && pwd)
: "${HALCYON_PROJECT:?set HALCYON_PROJECT to the folder with aether.toml}"
: "${HALCYON_ADMIN_PASSWORD:?set HALCYON_ADMIN_PASSWORD}"
(cd "$here/.." && cargo build --release -q)
pid=$(pgrep -f "aether -c aether.toml --serve" | head -1 || true)
if [ -n "$pid" ]; then kill "$pid"; while kill -0 "$pid" 2>/dev/null; do sleep 1; done; restart=1; fi
status=0
unshare -Urn python3 "$here/lab.py" || status=$?
if [ -n "$restart" ]; then (cd "$HALCYON_PROJECT" && nohup aether -c aether.toml --serve >/tmp/halcyon-serve.log 2>&1 &); fi
exit $status
