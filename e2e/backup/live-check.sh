#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# S20 live check: backup/restore against REAL restic + S3 (MinIO), on a netns node
# tagged tag:tailvault, using the live keyd, plus kit-only restore with keyd unreachable.
#
#   e2e/backup/live-check.sh <live-vault-data-dir> <recovery-kit-file> <keyd-url>
#
# <live-vault-data-dir> holds a COPY of the live vault.db (docker cp from the deployed
# container); it is copied again into a scratch dir, seeded with a canary secret, and never
# modified. Nothing is restored over a live deployment. Needs: restic, minio, mc in PATH or
# ~/.local/bin, a built tailvault (+vaultprobe) in $TV_BIN_DIR, sudo -n, e2e/tailnet/netns-nodes.sh.
# Secrets (restic password, MinIO root creds) are random, live in 0600 files / env only, and are
# never printed. Prints raw evidence to stdout.
set -uo pipefail
export PATH="$HOME/.local/bin:$HOME/.local/go/bin:$PATH"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
NODE="${TV_NODE:-s20}"
NODES="$ROOT/e2e/tailnet/netns-nodes.sh"
DATA="${1:?live vault data dir}"; KIT="${2:?kit file}"; KEYD="${3:?keyd url}"
BIN="${TV_BIN_DIR:-$HOME/.cache/tv-s20}"
W="$(mktemp -d "${TMPDIR:-/tmp}/tv-s20.XXXXXX")"; chmod 700 "$W"
KEYD_HOST="$(sed -E 's#^[a-z]+://([^:/]+).*#\1#' <<<"$KEYD")"
FAIL=0
step() { echo; echo "=== $* ==="; }
ok()   { echo "PASS: $*"; }
bad()  { echo "FAIL: $*"; FAIL=1; }
nx()   { "$NODES" exec --as-user "$NODE" env "PATH=$PATH" "HOME=$HOME" "TAILVAULT_KEYD_URL=" "$@"; }
nxe()  { "$NODES" exec --as-user "$NODE" env "PATH=$PATH" "HOME=$HOME" "$@"; }

cleanup() {
  [[ -n "${MINIO_PID:-}" ]] && nx kill "$MINIO_PID" 2>/dev/null
  "$NODES" exec "$NODE" iptables -D OUTPUT -d "$KEYD_HOST" -j DROP 2>/dev/null
  rm -rf "$W"
}
trap cleanup EXIT

step "tool versions"
restic version; minio --version | head -1; mc --version | head -1
sha256sum "$(command -v restic)" "$(command -v minio)" "$(command -v mc)"

step "node $NODE (tag:tailvault) and live keyd reachability"
"$NODES" list | grep -E "^$NODE |$NODE" | sed -E 's/authkey.*//'
nx curl -s -m 5 -o /dev/null -w "keyd $KEYD_HOST from node: HTTP %{http_code}\n" "$KEYD/healthz"

step "seed: copy of the live vault.db + canary secret + audit checkpoint (unsealed via live keyd)"
mkdir -p "$W/src" && cp "$DATA/vault.db" "$W/src/vault.db" && chmod -R u+rwX "$W" && chmod 600 "$W/src/vault.db"
"$NODES" exec --as-user "$NODE" "$BIN/vaultprobe" seed --db "$W/src/vault.db" --keyd "$KEYD" || { bad "seed"; exit 1; }
chmod a+rx "$W"

TV="$BIN/tailvault"
echo "$(head -c 24 /dev/urandom | base64 | tr -d '/+=')" > "$W/restic.pw"; chmod 600 "$W/restic.pw"
export RESTIC_PASSWORD_FILE="$W/restic.pw"

# ---------------------------------------------------------------- 1. restic
step "1a. restic init + tailvault backup --target restic:<repo> (keyd URL given)"
R="$W/restic-repo"
nxe RESTIC_PASSWORD_FILE="$RESTIC_PASSWORD_FILE" restic init -q -r "$R" && echo "restic repo initialised"
nxe RESTIC_PASSWORD_FILE="$RESTIC_PASSWORD_FILE" "$TV" backup --db "$W/src/vault.db" --target "restic:$R" --keyd "$KEYD"; rc=$?
[[ $rc == 0 ]] && ok "backup to restic rc=0" || bad "backup to restic rc=$rc"

step "1b. restic snapshots --json --tag tailvault-backup (expect one snapshot, paths [\"/tailvault-<ts>.tvbk\"])"
nxe RESTIC_PASSWORD_FILE="$RESTIC_PASSWORD_FILE" restic -r "$R" snapshots --json --tag tailvault-backup > "$W/snaps.json"
sed -E 's/"(hostname|username)":"[^"]*"/"\1":"<scrubbed>"/g' "$W/snaps.json"; echo
n="$(grep -o '"paths":\["/tailvault-[0-9TZ-]*\.tvbk"\]' "$W/snaps.json" | wc -l)"
[[ "$n" == 1 ]] && ok "exactly one snapshot with paths [/tailvault-<ts>.tvbk]" || bad "snapshot paths shape wrong (matches=$n)"

step "1c. tailvault restore --from restic:<repo> --keyd <live keyd>  (fresh data dir)"
nxe RESTIC_PASSWORD_FILE="$RESTIC_PASSWORD_FILE" "$TV" restore --from "restic:$R" --db "$W/restored-restic.db" --keyd "$KEYD" | tee "$W/o1"; rc=${PIPESTATUS[0]}
[[ $rc == 0 ]] && grep -q "audit verified: true" "$W/o1" && grep -q "unsealed via:   keyd" "$W/o1" && ok "restic restore via keyd, audit verified" || bad "restic restore via keyd"
nx "$BIN/vaultprobe" check --db "$W/restored-restic.db" --keyd "$KEYD" && ok "restored (restic) unseals via live keyd, secret reads back, audit verifies" || bad "probe restic/keyd"

step "1d. restic restore, recovery kit ONLY, keyd unreachable for this node (iptables DROP to keyd)"
"$NODES" exec "$NODE" iptables -I OUTPUT -d "$KEYD_HOST" -j DROP
nx curl -s -m 4 -o /dev/null -w "keyd from node while blocked: HTTP %{http_code} (000 = unreachable)\n" "$KEYD/healthz"
nxe RESTIC_PASSWORD_FILE="$RESTIC_PASSWORD_FILE" "$TV" restore --from "restic:$R" --db "$W/restored-restic-kit.db" --kit-file "$KIT" | tee "$W/o2"; rc=${PIPESTATUS[0]}
[[ $rc == 0 ]] && grep -q "unsealed via:   recovery-kit" "$W/o2" && grep -q "audit verified: true" "$W/o2" && ok "kit-only restore (no --keyd)" || bad "kit-only restore"
echo "--- same, with --keyd given but unreachable (must fall back to the kit):"
nxe RESTIC_PASSWORD_FILE="$RESTIC_PASSWORD_FILE" "$TV" restore --from "restic:$R" --db "$W/restored-restic-kit2.db" --keyd "$KEYD" --kit-file "$KIT" | tee "$W/o2b"; rc=${PIPESTATUS[0]}
[[ $rc == 0 ]] && grep -q "unsealed via:   recovery-kit" "$W/o2b" && ok "kit fallback with dead keyd" || bad "kit fallback with dead keyd"
nx "$BIN/vaultprobe" check --db "$W/restored-restic-kit.db" --kit-file "$KIT" && ok "kit-only: secret reads back, audit verifies" || bad "probe kit-only"
echo "--- keyd-only restore while keyd is unreachable must FAIL:"
nxe RESTIC_PASSWORD_FILE="$RESTIC_PASSWORD_FILE" "$TV" restore --from "restic:$R" --db "$W/should-fail.db" --keyd "$KEYD" >/dev/null 2>"$W/err3"; rc=$?
[[ $rc != 0 ]] && ok "keyd-only restore fails when keyd unreachable (rc=$rc): $(head -c 160 "$W/err3")" || bad "keyd-only restore succeeded with keyd blocked"
"$NODES" exec "$NODE" iptables -D OUTPUT -d "$KEYD_HOST" -j DROP

# ---------------------------------------------------------------- 2. MinIO / S3
step "2a. MinIO on 127.0.0.1 inside the node netns, throwaway data dir"
MU="mu$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')"; MP="$(head -c 24 /dev/urandom | base64 | tr -d '/+=')"
mkdir -p "$W/minio-data"
( umask 077; printf 'AWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\nAWS_REGION=us-east-1\nMINIO_ROOT_USER=%s\nMINIO_ROOT_PASSWORD=%s\nMINIO_BROWSER=off\nMC_HOST_t=http://%s:%s@127.0.0.1:9000\nMC_CONFIG_DIR=%s/mc\n' "$MU" "$MP" "$MU" "$MP" "$MU" "$MP" "$W" > "$W/s3.env" )
# credentials travel via a 0600 env file, never argv (sudo journals argv)
nxs() { "$NODES" exec --as-user "$NODE" env "PATH=$PATH" "HOME=$HOME" bash -c 'set -a; . "$0"; set +a; exec "$@"' "$W/s3.env" "$@"; }
MINIO_PID="$(nxs bash -c "nohup minio server '$W/minio-data' --address 127.0.0.1:9000 --console-address 127.0.0.1:9001 >'$W/minio.log' 2>&1 & echo \$!")"
for _ in $(seq 40); do nx curl -s -o /dev/null -m 2 http://127.0.0.1:9000/minio/health/live && break; sleep 0.5; done
nx curl -s -o /dev/null -w "minio health: HTTP %{http_code}\n" http://127.0.0.1:9000/minio/health/live
nxs mc mb t/tvbackups 2>&1 | sed -E "s/$MU//"
S3="s3://tvbackups/tv?endpoint=http://127.0.0.1:9000"

step "2b. 'hourly snapshot' logic: two backups to S3 (second one must keep the first: newest always kept)"
nxs "$TV" backup --db "$W/src/vault.db" --target "$S3" --keyd "$KEYD"; rc=$?
[[ $rc == 0 ]] && ok "backup to MinIO rc=0" || bad "backup to MinIO rc=$rc"
sleep 1
nxs "$TV" backup --db "$W/src/vault.db" --target "$S3" --keyd "$KEYD"; rc=$?
[[ $rc == 0 ]] && ok "second backup rc=0" || bad "second backup rc=$rc"
echo "--- objects in the bucket (mc ls; sizes only):"
nxs mc ls t/tvbackups/tv/ 2>&1 | awk '{print $4, $5, $6}'
cnt="$(nxs mc ls t/tvbackups/tv/ | grep -c '\.tvbk')"
[[ "$cnt" == 2 ]] && ok "2 .tvbk objects listed" || bad "expected 2 objects, got $cnt"

step "2c. restore from S3, kit only (keyd blocked)"
"$NODES" exec "$NODE" iptables -I OUTPUT -d "$KEYD_HOST" -j DROP
nxs "$TV" restore --from "$S3" --db "$W/restored-s3-kit.db" --kit-file "$KIT" | tee "$W/o4"; rc=${PIPESTATUS[0]}
[[ $rc == 0 ]] && grep -q "unsealed via:   recovery-kit" "$W/o4" && grep -q "audit verified: true" "$W/o4" && ok "S3 kit-only restore" || bad "S3 kit-only restore"
nx "$BIN/vaultprobe" check --db "$W/restored-s3-kit.db" --kit-file "$KIT" && ok "S3 kit-only: secret reads back, audit verifies" || bad "probe s3 kit"
"$NODES" exec "$NODE" iptables -D OUTPUT -d "$KEYD_HOST" -j DROP

step "2d. restore from S3 via live keyd (--name = older snapshot, then default newest)"
first="$(nxs mc ls t/tvbackups/tv/ | awk '{print $NF}' | grep '\.tvbk$' | sort | head -1)"
nxs "$TV" restore --from "$S3" --name "$first" --db "$W/restored-s3-named.db" --keyd "$KEYD" | tee "$W/o5"; rc=${PIPESTATUS[0]}
[[ $rc == 0 ]] && grep -q "unsealed via:   keyd" "$W/o5" && grep -q "audit verified: true" "$W/o5" && ok "S3 named-snapshot restore via keyd" || bad "S3 named restore"
nx "$BIN/vaultprobe" check --db "$W/restored-s3-named.db" --keyd "$KEYD" && ok "S3/keyd: secret reads back, audit verifies" || bad "probe s3 keyd"

step "3. the restic-restored database boots as a real 'tailvault server' on the tag:tailvault node and unseals via the live keyd"
mkdir -p "$W/srvdata" && cp "$W/restored-restic.db" "$W/srvdata/vault.db" && chmod 600 "$W/srvdata/vault.db"
SOCK="$("$NODES" sock "$NODE")"
"$NODES" exec "$NODE" tailscale --socket="$SOCK" set --operator="$(id -un)"   # lets the unprivileged server fetch the node cert via LocalAPI
OPS="$(tailscale status --json | jq -r ".User[(.Self.UserID|tostring)].LoginName")"
SRV_PID="$(nxe "TAILVAULT_DATA=$W/srvdata" "TAILVAULT_KEYD_URL=$KEYD" "TAILVAULT_TS_SOCKET=$SOCK" "TAILVAULT_OPERATORS=$OPS" bash -c "nohup '$TV' server --listen 127.0.0.1:8443 --allow-non-tailnet --broker-http off >'$W/server.log' 2>&1 & echo \$!")"
st=""; for _ in $(seq 30); do st="$(nx curl -sk -m 3 https://127.0.0.1:8443/v1/system/status)"; grep -q '"sealed":false' <<<"$st" && break; sleep 1; done
echo "GET /v1/system/status (restored vault, own server process): $st"
grep -q '"sealed":false' <<<"$st" && grep -q '"keyd_healthy":true' <<<"$st" && ok "restored vault unsealed via keyd in a real server" || { bad "server did not unseal"; tail -5 "$W/server.log" | cut -c1-200; }
nx kill "$SRV_PID" 2>/dev/null
echo "(operator 'tailvault audit verify' needs a passkey console session -> gated; audit chain verified in-process by every restore + vaultprobe above)"

# ---------------------------------------------------------------- 4. drill
step "4a. scripts/restore-drill.sh live: S3 + kit  (expect 'drill passed')"
nxs env "TV_DRILL_TARGET=$S3" "TV_DRILL_KIT_FILE=$KIT" "$ROOT/scripts/restore-drill.sh" > "$W/drill.out" 2>&1; rc=$?
sed -E 's/(build|go: ).*//' "$W/drill.out" | tail -5
[[ $rc == 0 ]] && grep -q "drill passed" "$W/drill.out" && ok "drill passed (S3+kit)" || bad "drill rc=$rc"

step "4b. drill with restic target + kit"
nxe RESTIC_PASSWORD_FILE="$RESTIC_PASSWORD_FILE" "TV_DRILL_TARGET=restic:$R" "TV_DRILL_KIT_FILE=$KIT" "$ROOT/scripts/restore-drill.sh" 2>&1 | tail -3
[[ ${PIPESTATUS[0]} == 0 ]] && ok "drill passed (restic+kit)" || bad "drill restic"

step "4c. drill with a WRONG kit file must exit non-zero"
sed -E 's/[A-Za-z0-9]/x/g' "$KIT" > "$W/badkit.txt"; chmod 600 "$W/badkit.txt"
nxs env "TV_DRILL_TARGET=$S3" "TV_DRILL_KIT_FILE=$W/badkit.txt" "$ROOT/scripts/restore-drill.sh" > "$W/drill-bad.out" 2>&1; rc=$?
tail -3 "$W/drill-bad.out" | cut -c1-200
[[ $rc != 0 ]] && ok "wrong kit -> drill exit $rc" || bad "wrong-kit drill passed"

step "4d. drill must fail when the newest snapshot is too old (TV_DRILL_MAX_AGE_HOURS=-1 forces age > limit)"
nxs env "TV_DRILL_TARGET=$S3" "TV_DRILL_KIT_FILE=$KIT" "TV_DRILL_MAX_AGE_HOURS=-1" "$ROOT/scripts/restore-drill.sh" > "$W/drill-old.out" 2>&1; rc=$?
tail -1 "$W/drill-old.out" | cut -c1-200
[[ $rc != 0 ]] && ok "stale snapshot -> drill exit $rc" || bad "stale-snapshot drill passed"

step "5. leak check"
if grep -rqF -e "$MU" -e "$MP" -e "$(cat "$W/restic.pw")" "$W"/o* "$W"/drill*.out "$W/server.log" 2>/dev/null; then bad "credential found in logs"; else ok "no MinIO/restic credential in command output or logs"; fi

echo; echo "RESULT: $([[ $FAIL == 0 ]] && echo PASS || echo FAIL)"
exit $FAIL
