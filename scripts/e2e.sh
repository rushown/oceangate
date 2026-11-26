#!/usr/bin/env bash
# End-to-end test against a real OceanBase node:
#
#   1. single mode:   `oceangate serve` + examples/e2e.mjs (every SDK call)
#   2. platform mode: `oceangate platform`, a developer creates a project
#      through the console API, the same SDK suite runs against the
#      project's URL, then the project is deleted and its data purge is
#      checked in OceanBase directly.
#
#   scripts/e2e.sh                       # uses ../oceanbase
#   OCEANBASE_SRC=/path/to/oceanbase scripts/e2e.sh
set -euo pipefail
cd "$(dirname "$0")/.."

OB_SRC=${OCEANBASE_SRC:-../oceanbase}
WORK=$(mktemp -d)
OB_PORT=${OB_PORT:-17070}
GW_PORT=${GW_PORT:-18080}
PF_PORT=${PF_PORT:-18081}
trap 'kill $(jobs -p) 2>/dev/null || true; wait 2>/dev/null || true; rm -rf "$WORK"' EXIT

echo "building oceanbase ($OB_SRC) and oceangate"
(cd "$OB_SRC" && go build -o "$WORK/oceanbase" ./cmd/oceanbase)
go build -o "$WORK/oceangate" ./cmd/oceangate

OB_TOKEN=$("$WORK/oceangate" secret)
export OCEANGATE_SECRET=$("$WORK/oceangate" secret)
export OCEANBASE_URLS="http://127.0.0.1:$OB_PORT" OCEANBASE_TOKEN="$OB_TOKEN" OCEANGATE_LOG_LEVEL=warn

"$WORK/oceanbase" -addr "127.0.0.1:$OB_PORT" -data "$WORK/data" -token "$OB_TOKEN" >"$WORK/oceanbase.log" 2>&1 &
OCEANGATE_ADDR="127.0.0.1:$GW_PORT" OCEANGATE_RULES=examples/rules.json \
  "$WORK/oceangate" serve >"$WORK/oceangate.log" 2>&1 &
OCEANGATE_ADDR="127.0.0.1:$PF_PORT" "$WORK/oceangate" platform >"$WORK/platform.log" 2>&1 &

wait_ready() {
  for _ in $(seq 100); do
    curl -fs "$1/ready" >/dev/null 2>&1 && return 0
    sleep 0.1
  done
  echo "not ready: $1"; return 1
}
wait_ready "http://127.0.0.1:$GW_PORT"
wait_ready "http://127.0.0.1:$PF_PORT"

logs() {
  echo; for f in oceangate platform oceanbase; do echo "--- $f log"; tail -20 "$WORK/$f.log"; done
}
json() { node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const v=JSON.parse(s);const r=process.argv[1].split(".").reduce((o,k)=>o?.[k],v);if(r===undefined){console.error("missing "+process.argv[1]+" in "+s);process.exit(1)}console.log(typeof r==="string"?r:JSON.stringify(r))})' "$1"; }

echo; echo "=== 1. single-project gateway (oceangate serve)"
KEYS=$("$WORK/oceangate" keys)
if ! OCEANGATE_URL="http://127.0.0.1:$GW_PORT" ANON_KEY=$(sed -n 2p <<<"$KEYS") SERVICE_KEY=$(sed -n 5p <<<"$KEYS") \
  node examples/e2e.mjs; then logs; exit 1; fi

echo; echo "=== 2. multi-project platform (oceangate platform)"
PF="http://127.0.0.1:$PF_PORT"
curl -fs "$PF/" | grep -q "OceanGate Console" && echo "  ok   console page served"
DEV_ANON=$(curl -fs "$PF/api/bootstrap" | json anon_key)
DEV_TOKEN=$(curl -fs "$PF/platform/v1/auth/signup" -H "apikey: $DEV_ANON" -H 'Content-Type: application/json' \
  -d "{\"email\":\"dev+$RANDOM@example.com\",\"password\":\"developer password\"}" | json access_token)
echo "  ok   developer signed up"
PROJECT=$(curl -fs "$PF/api/projects" -H "Authorization: Bearer $DEV_TOKEN" -H 'Content-Type: application/json' \
  -d "{\"name\":\"e2e project\",\"rules\":$(cat examples/rules.json)}")
REF=$(json ref <<<"$PROJECT")
echo "  ok   project created: $PF/p/$REF"

if ! OCEANGATE_URL="$PF/p/$REF" ANON_KEY=$(json anon_key <<<"$PROJECT") SERVICE_KEY=$(json service_key <<<"$PROJECT") \
  node examples/e2e.mjs; then logs; exit 1; fi

echo; echo "project deletion"
count_keys() { curl -fs "http://127.0.0.1:$OB_PORT/v1/scan?prefix=p/$REF/&limit=10000" -H "Authorization: Bearer $OB_TOKEN" | json items | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).length))'; }
BEFORE=$(count_keys)
[ "$BEFORE" -gt 0 ] && echo "  ok   project has $BEFORE keys in OceanBase under p/$REF/"
code=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "$PF/api/projects/$REF" -H "Authorization: Bearer $DEV_TOKEN")
[ "$code" = 204 ] || { echo "  FAIL delete: $code"; logs; exit 1; }
code=$(curl -s -o /dev/null -w '%{http_code}' "$PF/p/$REF/health")
[ "$code" = 404 ] || { echo "  FAIL deleted project still served: $code"; exit 1; }
echo "  ok   deleted project returns 404"
for _ in $(seq 50); do [ "$(count_keys)" = 0 ] && break; sleep 0.1; done
AFTER=$(count_keys)
[ "$AFTER" = 0 ] || { echo "  FAIL $AFTER keys left after purge"; logs; exit 1; }
echo "  ok   all $BEFORE keys purged from OceanBase"

echo; echo "ALL E2E CHECKS PASSED"
