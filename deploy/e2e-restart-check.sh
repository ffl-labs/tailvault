#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# Live restart-recovery check (RUNBOOK §7, emulated without rebooting hosts).
# Run from a tailnet node that can reach the vault. Needs ssh to the Docker host (HOST) and
# sudo -n for the keyd node-B emulation services on this machine. Prints a timeline.
#   VAULT=https://tailvault.<tailnet>.ts.net:8443  HOST=user@docker-host deploy/e2e-restart-check.sh all
set -uo pipefail
VAULT="${VAULT:-https://tailvault.example.ts.net:8443}"
HOST="${HOST:?set HOST=user@docker-host}"
P=tailvault   # compose project
VC=$P-tailvault-1; TC=$P-ts-1
S="sudo -n"
fail=0
t0=$(date +%s)
log() { printf '[+%3ss] %s\n' $(( $(date +%s) - t0 )) "$*"; }
status() { curl -sS -m 10 "$VAULT/v1/system/status" 2>&1 | tr -d '\n'; }
dk() { ssh -o BatchMode=yes "$HOST" "$@"; }
# wait_for <substring of status body> <timeout seconds>
wait_for() {
  local want=$1 max=$2 s=0 out
  while (( s < max )); do
    out="$(status)"
    if [[ $out == *"$want"* ]]; then
      log "OK   $want after ${s}s: $out"; return 0
    fi
    sleep 3; s=$((s + 3))
  done
  log "FAIL $want not reached in ${max}s; last: $out"; fail=1; return 1
}
unsealed() { wait_for "\"sealed\":false" "${1:-150}"; }
keyd_restart() { $S systemctl restart tailvault-keyd; }

scenario() { echo; log "=== $* ==="; }

case "${1:-all}" in
status) status; echo ;;
all)
  log "pre: $(status)"
  scenario "1. restart the vault container only (ts keeps running)"
  dk "docker restart $VC" >/dev/null; unsealed
  scenario "2. restart both containers (ts first, then vault)"
  dk "docker restart $TC && sleep 15 && docker restart $VC" >/dev/null; unsealed 240
  scenario "3. compose down + up (named volumes survive, no TS_AUTHKEY in .env)"
  dk "cd /opt/tailvault-e2e/stack && docker compose -p $P down && docker compose -p $P up -d" >/dev/null 2>&1; unsealed 240
  scenario "4. restart keyd while the vault runs, then restart the vault"
  keyd_restart; sleep 3; dk "docker restart $VC" >/dev/null; unsealed
  scenario "5. vault starts while keyd is DOWN -> sealed problem, then auto-unseal when keyd returns"
  $S systemctl stop tailvault-keyd
  dk "docker restart $VC" >/dev/null; sleep 12
  out="$(status)"; log "keyd down: $out"
  grep -q '"sealed":true' <<<"$out" || { log "FAIL expected sealed:true with keyd down"; fail=1; }
  who="$(curl -sS -m 10 -o /dev/null -w '%{http_code}' "$VAULT/v1/whoami")"; log "keyd down: GET /v1/whoami -> HTTP $who (sealed problem expected, not 200)"
  $S systemctl start tailvault-keyd; log "keyd started"; unsealed
  scenario "5b. keyd stops under a RUNNING unsealed vault -> keeps serving, status says degraded, recovers without a restart"
  $S systemctl stop tailvault-keyd
  # the vault probes keyd every 30 s; allow two probe periods
  wait_for '"keyd_healthy":false' 75
  out="$(status)"
  grep -q '"sealed":false' <<<"$out" || { log "FAIL expected sealed:false with keyd down under a running vault"; fail=1; }
  grep -q '"degraded":true' <<<"$out" || { log "FAIL expected degraded:true"; fail=1; }
  grep -q 'vault keeps serving but will stay sealed if it restarts' <<<"$out" || { log "FAIL expected the keyd-unreachable warning"; fail=1; }
  who="$(curl -sS -m 10 -o /dev/null -w '%{http_code}' "$VAULT/v1/whoami")"
  log "keyd down, vault running: GET /v1/whoami -> HTTP $who (a sealed problem is 503; anything else means it is still serving)"
  [[ $who != 503 ]] || { log "FAIL vault sealed itself while keyd was down"; fail=1; }
  $S systemctl start tailvault-keyd; log "keyd started"
  wait_for '"keyd_healthy":true' 75
  out="$(status)"; grep -q '"sealed":false' <<<"$out" || { log "FAIL expected sealed:false after keyd returned"; fail=1; }
  scenario "6. both orders: keyd restart, then vault node down/up (reverse order: vault first, keyd last)"
  dk "cd /opt/tailvault-e2e/stack && docker compose -p $P down" >/dev/null 2>&1
  $S systemctl stop tailvault-keyd; sleep 2
  dk "cd /opt/tailvault-e2e/stack && docker compose -p $P up -d" >/dev/null 2>&1; sleep 20
  log "vault up first, keyd down: $(status)"
  $S systemctl start tailvault-keyd; log "keyd started"; unsealed 240
  scenario "7. swtpm + bridge + keyd restart: TPM-sealed KEK must survive"
  $S systemctl restart tv-vtpm-swtpm; sleep 2; $S systemctl restart tv-vtpm-bridge; sleep 2; keyd_restart; sleep 3
  dk "docker restart $VC" >/dev/null; unsealed
  scenario "8. node-B netns stack restart (tailscaled in tv-nodeb), then keyd, then vault"
  $S systemctl restart tv-nodeb-tailscaled; sleep 10; keyd_restart; sleep 5; dk "docker restart $VC" >/dev/null; unsealed 240
  echo; if (( fail )); then log "RESULT: FAIL"; exit 1; else log "RESULT: PASS (all scenarios recovered with no human action)"; fi
  ;;
ts-only)
  # Known limit (RUNBOOK §7.3): restarting only the sidecar strands the vault in the dead netns.
  log "restart ONLY the ts container"; dk "docker restart $TC" >/dev/null; sleep 30
  log "after ts-only restart: $(status)"
  log "recovery = recreate the stack:"; dk "cd /opt/tailvault-e2e/stack && docker compose -p $P up -d --force-recreate" >/dev/null 2>&1
  unsealed 240
  ;;
*) echo "usage: $0 all|status|ts-only" >&2; exit 2 ;;
esac
