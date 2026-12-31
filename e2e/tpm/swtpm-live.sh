#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# S3 live check: keyd TPM2 KEK sealing against swtpm (software vTPM).
# Needs: swtpm swtpm-tools, go. No root, no /dev/tpm*: swtpm serves a unix
# socket and keyd's TPMStore (internal/keyd) accepts a socket as --tpm-device.
# Proxmox vTPM (/dev/tpmrm0) is the production target; same TPM2 commands.
set -euo pipefail
cd "$(dirname "$0")/../.."
W=$(mktemp -d "${TMPDIR:-/tmp}/tv-tpm.XXXXXX")
trap 'kill $(cat "$W"/*.pid 2>/dev/null) 2>/dev/null || true; rm -rf "$W"' EXIT
export TAILVAULT_E2E_TPM=1 TAILVAULT_TPM_BLOB="$W/blob"
mkdir -p "$W/blob" "$W/tpmA" "$W/tpmB"

start() { # name  -> starts swtpm on $W/<name>.sock using state dir $W/<name>
	local n=$1
	swtpm socket --tpm2 --tpmstate dir="$W/$n" --server type=unixio,path="$W/$n.sock" \
		--ctrl type=unixio,path="$W/$n.ctrl" --flags not-need-init,startup-clear \
		--pid file="$W/$n.pid" --daemon
	for _ in $(seq 50); do [ -S "$W/$n.sock" ] && break; sleep 0.1; done
	[ -S "$W/$n.sock" ] && kill -0 "$(cat "$W/$n.pid")" || { echo "swtpm $n not alive" >&2; exit 1; }
}
stop() { local p; p=$(cat "$W/$1.pid"); kill "$p"; while kill -0 "$p" 2>/dev/null; do sleep 0.1; done; rm -f "$W/$1.sock" "$W/$1.ctrl"; }
gt() { go test -count=1 -v -run "$1" ./internal/keyd 2>&1 | grep -E '^(=== RUN|---|\s+keyd_test|ok|FAIL|PASS)' ; return "${PIPESTATUS[0]}"; }

for n in tpmA tpmB; do swtpm_setup --tpm2 --tpmstate "$W/$n" --createek --create-ek-cert --create-platform-cert --lock-nvram --not-overwrite >/dev/null 2>&1 || swtpm_setup --tpm2 --tpmstate "$W/$n" --createek >/dev/null; done
swtpm --version | head -1

echo "## 1. TestTPMStoreRoundTrip (swtpm A)"
start tpmA; export TAILVAULT_TPM_DEVICE="$W/tpmA.sock"
gt TPMStoreRoundTrip

echo "## 2. seal on A, keyd auto-selects tpm2"
TAILVAULT_TPM_PHASE=seal gt TPMStorePhases
echo "(seal phase asserted blob has no KEK raw/hex/base64)"

echo "## 3. restart swtpm A (same state), unseal"
stop tpmA; start tpmA
TAILVAULT_TPM_PHASE=unseal gt TPMStorePhases

echo "## 4. different TPM state (B) must not unseal"
stop tpmA; start tpmB; export TAILVAULT_TPM_DEVICE="$W/tpmB.sock"
TAILVAULT_TPM_PHASE=unseal-wrong gt TPMStorePhases

echo "## 5. state A again after B, still unseals"
stop tpmB; start tpmA; export TAILVAULT_TPM_DEVICE="$W/tpmA.sock"
TAILVAULT_TPM_PHASE=unseal gt TPMStorePhases
echo "## 6. CRYPTO-2: PCR policy + authValue enforced by the TPM (swtpm A)"
export TAILVAULT_TPM_DEVICE="$W/tpmA.sock"
gt 'TestSecurityAudit_CRYPTO2|TestTPMStoreWrongPCRUnsealFails|TestTPMStoreWrongAuthValueFails|TestTPMStoreOperatorAuthFile|TestTPMStoreResealUpgradesV1KeepingKEK|TestTPMStoreResealAroundPlannedPCRChange|TestRunCLIMissingTPMAuthFile'
echo "ALL TPM LIVE CHECKS PASSED"
