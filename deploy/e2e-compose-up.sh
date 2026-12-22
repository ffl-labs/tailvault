#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# Deploy deploy/compose/compose.sidecar.yaml on a plain Docker host as project "tailvault".
# usage: HOST=user@docker-host KEYD_IP=100.64.0.7 OPERATORS=you@example.com deploy/e2e-compose-up.sh
# Reads TS_DEPLOY_AUTHKEY_TAILVAULT from $KEYFILE; sends it to the host over ssh stdin into a
# 0600 .env (never argv). Delete TS_AUTHKEY from .env after first join (SPEC §11): see `clean`.
set -euo pipefail
HOST="${HOST:?set HOST=user@docker-host}"
DIR=/opt/tailvault-e2e/stack
KEYFILE="${KEYFILE:-$HOME/.config/tailvault-e2e/deploy-authkeys.env}"
case "${1:-up}" in
up)
  : "${KEYD_IP:?}" "${OPERATORS:?}"
  key="$(set +x; . "$KEYFILE" >/dev/null 2>&1; printf %s "${TS_DEPLOY_AUTHKEY_TAILVAULT:-}")"
  [[ -n $key ]] || { echo "TS_DEPLOY_AUTHKEY_TAILVAULT missing in $KEYFILE" >&2; exit 1; }
  ssh "$HOST" "umask 077; cat >$DIR/.env.new" <<EOF
TS_AUTHKEY=$key
TAILVAULT_IMAGE=tailvault:e2e
TAILVAULT_KEYD_URL=http://$KEYD_IP:8443
TAILVAULT_OPERATORS=$OPERATORS
EOF
  unset key
  ssh "$HOST" "cd $DIR && cp /opt/tailvault-e2e/src/deploy/compose/compose.sidecar.yaml compose.yaml && mv .env.new .env && docker compose -p tailvault up -d"
  ;;
clean) # remove the auth key from .env once the node has joined
  ssh "$HOST" "cd $DIR && sed -i '/^TS_AUTHKEY=/d' .env && grep -c TS_AUTHKEY .env || true"
  ;;
*) echo "usage: $0 up|clean" >&2; exit 2 ;;
esac
