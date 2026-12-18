#!/usr/bin/env bash
# Phase 3: run the test suite against the real docker compose stack while a
# sniffer captures every packet on its bridge, then check the capture.
#
#   scripts/compose_test.sh          (make compose-test)
#   KEEP=1 scripts/compose_test.sh   leave the stack up afterwards
#
# Uses its own compose project (crypt-charm-test), env file and volumes, so the
# development stack (.env, project crypt-charm) is not touched. Output in
# .compose-test/: env (fresh random secrets), capture/stack.pcap, logs.txt, stats.txt.
set -uo pipefail
cd "$(dirname "$0")/.."

export COMPOSE_TEST_DIR="${COMPOSE_TEST_DIR:-$PWD/.compose-test}"
PROJECT=crypt-charm-test
DC=(docker compose -p "$PROJECT" -f docker-compose.yml -f docker-compose.test.yml
    --env-file "$COMPOSE_TEST_DIR/env" --profile test)
FAILED=()

step() { printf '\n== %s\n' "$*"; }
run_tests() {                       # run_tests <name> <pytest args...>
  local name=$1; shift
  step "pytest: $name"
  "${DC[@]}" run --rm --no-deps tester "$@" || FAILED+=("$name")
}
cleanup() {
  "${DC[@]}" logs --no-color > "$COMPOSE_TEST_DIR/logs.txt" 2>&1 || true
  if [ "${KEEP:-0}" != 1 ]; then "${DC[@]}" down -v --remove-orphans > /dev/null 2>&1 || true; fi
}

step "prepare $COMPOSE_TEST_DIR"
"${DC[@]}" down -v --remove-orphans > /dev/null 2>&1 || true
rm -rf "$COMPOSE_TEST_DIR"
mkdir -p "$COMPOSE_TEST_DIR/capture" "$COMPOSE_TEST_DIR/bank"
{
  python3 scripts/gen_env.py
  python3 - <<'PY'
import secrets
print(f"ENROLL_TOKEN_TESTER={secrets.token_urlsafe(32)}")
print(f"CANARY=CANARY-{secrets.token_hex(12)}")
print(f"PROBE_MARKER=PROBE-{secrets.token_hex(12)}")
PY
} > "$COMPOSE_TEST_DIR/env"
chmod 600 "$COMPOSE_TEST_DIR/env"
cp data/bank/schema.sql data/bank/tables.json data/bank/*.csv "$COMPOSE_TEST_DIR/bank/"
# Canary bank as the first row of Bank: the value must never be readable outside
# data-owner (source DB) and the web pages of users allowed to decrypt it.
python3 - "$COMPOSE_TEST_DIR" <<'PY'
import sys, pathlib
d = pathlib.Path(sys.argv[1])
canary = next(l.split("=", 1)[1] for l in (d / "env").read_text().splitlines() if l.startswith("CANARY="))
csv = d / "bank" / "Bank.csv"
header, *rows = csv.read_text(encoding="utf-8-sig").splitlines()
csv.write_text("\n".join([header, f"BK9999999;{canary};{canary} STREET", *rows]) + "\n", encoding="utf-8-sig")
PY
trap cleanup EXIT

step "build images"
docker build -q -f docker/Dockerfile --target app -t crypt-charm:latest . > /dev/null || exit 1
docker build -q -f docker/Dockerfile --target test -t crypt-charm-test:latest . > /dev/null || exit 1

step "start sniffer + stack"
"${DC[@]}" up -d --no-build sniffer cert-auth log-node cloud attr-auth data-owner data-user || exit 1

run_tests live tests/compose/test_live.py

step "memory"
docker stats --no-stream --format '{{.Name}}\t{{.MemUsage}}' \
  $("${DC[@]}" ps -q) | tee "$COMPOSE_TEST_DIR/stats.txt"

step "revoke admin HEAD-DIRECTOR (on the attr-auth container)"
"${DC[@]}" exec -T attr-auth python -m cryptcharm.services.attr_auth revoke admin HEAD-DIRECTOR \
  || FAILED+=("revoke")

run_tests after-revoke tests/compose/test_after_revoke.py

step "stop the stack, then the sniffer"
"${DC[@]}" stop cert-auth log-node cloud attr-auth data-owner data-user > /dev/null
"${DC[@]}" stop sniffer > /dev/null
ls -l "$COMPOSE_TEST_DIR/capture/stack.pcap"

run_tests capture tests/compose/test_capture.py

step "result"
if [ ${#FAILED[@]} -eq 0 ]; then
  echo "compose test: OK"
else
  echo "compose test: FAILED (${FAILED[*]}); logs: $COMPOSE_TEST_DIR/logs.txt"
  exit 1
fi
