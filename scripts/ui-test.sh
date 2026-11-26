#!/usr/bin/env bash
# Browser test of the developer console: starts OceanBase, `oceangate
# platform` and a second "app" origin, then runs scripts/console-ui.cjs.
# Screenshots land in $SHOTS (default: a temp dir, printed at the end).
#
#   PLAYWRIGHT_CORE=/path/to/playwright-core scripts/ui-test.sh
set -euo pipefail
cd "$(dirname "$0")/.."

OB_SRC=${OCEANBASE_SRC:-../oceanbase}
WORK=$(mktemp -d)
SHOTS=${SHOTS:-$WORK/shots}
mkdir -p "$SHOTS" "$WORK/app"
trap 'kill $(jobs -p) 2>/dev/null || true; wait 2>/dev/null || true' EXIT

(cd "$OB_SRC" && go build -o "$WORK/oceanbase" ./cmd/oceanbase)
go build -o "$WORK/oceangate" ./cmd/oceangate
echo '<!doctype html><title>another app</title>' >"$WORK/app/index.html"

export OCEANGATE_SECRET=$("$WORK/oceangate" secret)
"$WORK/oceanbase" -addr 127.0.0.1:17171 -data "$WORK/data" >"$WORK/oceanbase.log" 2>&1 &
OCEANBASE_URLS=http://127.0.0.1:17171 OCEANGATE_ADDR=127.0.0.1:18181 OCEANGATE_LOG_LEVEL=warn \
  "$WORK/oceangate" platform >"$WORK/platform.log" 2>&1 &
python3 -m http.server 18282 -b 127.0.0.1 -d "$WORK/app" >/dev/null 2>&1 &
for _ in $(seq 100); do curl -fs 127.0.0.1:18181/ready >/dev/null 2>&1 && break; sleep 0.1; done

status=0
node scripts/console-ui.cjs http://127.0.0.1:18181 http://127.0.0.1:18282 "$SHOTS" || status=$?
echo "screenshots: $SHOTS"
[ $status -eq 0 ] || tail -20 "$WORK/platform.log"
exit $status
