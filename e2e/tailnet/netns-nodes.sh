#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# Tailnet node emulation with Linux network namespaces (stands in for a compose
# "tailscale sidecar + network_mode: service:ts" pair; both are a shared netns).
#
#   netns-nodes.sh up   <name> <tag> <kernel|userspace>   start/restart a node
#   netns-nodes.sh down <name>                            logout + delete ns/state
#   netns-nodes.sh ip   <name>                            print tailnet IPv4
#   netns-nodes.sh sock <name>                            print LocalAPI socket path
#   netns-nodes.sh exec <name> <cmd...>                   run a command inside the netns
#   netns-nodes.sh list
#
# TV_E2E_CERT_UID=<uid> sets TS_PERMIT_CERT_UID on the node tailscaled (non-root server cert access).
# <tag> is one of: tag:tailvault tag:tailvault-keyd tag:agent-claude tag:agent-ci
# Auth keys come from $TV_E2E_ENV (default ~/.config/tailvault-e2e/authkeys.env);
# they are never echoed. Hostname is tv-e2e-<name>. Needs sudo -n, tailscaled, iptables.
# `up` on an existing node restarts tailscaled (state kept) so the mode can be
# switched. Node state: $TV_E2E_STATE/<name> (default ~/.cache/tailvault-e2e).
set -euo pipefail

ENVFILE="${TV_E2E_ENV:-$HOME/.config/tailvault-e2e/authkeys.env}"
STATE="${TV_E2E_STATE:-$HOME/.cache/tailvault-e2e}"
SUDO="sudo -n"
TSD="$(command -v tailscaled)"
TS="$(command -v tailscale)"

die() { echo "netns-nodes: $*" >&2; exit 1; }
valid_name() { [[ "$1" =~ ^[a-z0-9]([a-z0-9-]{0,20})$ ]] || die "bad name '$1' (a-z0-9-, max 21)"; }

ns()   { echo "tvn-$1"; }
sdir() { echo "$STATE/$1"; }
sockp(){ echo "$(sdir "$1")/tailscaled.sock"; }
# deterministic /30 per name: 10.200.<idx>.0/30
idx()  { echo $(( 16#$(printf %s "$1" | md5sum | cut -c1-4) % 250 + 1 )); }
uplink_if() { ip route show default | awk '/default/ {print $5; exit}'; }

keyvar() {
  case "$1" in
    tag:tailvault) echo TS_AUTHKEY_TAILVAULT ;;
    tag:tailvault-keyd) echo TS_AUTHKEY_TAILVAULT_KEYD ;;
    tag:agent-claude) echo TS_AUTHKEY_AGENT_CLAUDE ;;
    tag:agent-ci) echo TS_AUTHKEY_AGENT_CI ;;
    *) die "unknown tag '$1'" ;;
  esac
}

# Daemons are matched by their --socket (unique per node), anchored on the
# tailscaled path so the sudo/ip wrappers' own command lines never match.
dpids() { $SUDO pgrep -f -- "^$TSD .*--socket=$(sockp "$1")( |\$)" 2>/dev/null || true; }
stop_daemon() {
  local pids; pids="$(dpids "$1")"
  if [[ -n $pids ]]; then
    $SUDO kill $pids 2>/dev/null || true
    for _ in $(seq 20); do [[ -z "$(dpids "$1")" ]] && break; sleep 0.25; done
    pids="$(dpids "$1")"; [[ -z $pids ]] || $SUDO kill -9 $pids 2>/dev/null || true
  fi
  rm -f "$(sdir "$1")/tailscaled.pid"
}

netns_up() {
  local n i; n="$(ns "$1")"; i="$(idx "$1")"
  # idx() is a hash; refuse if a different node already owns this link index.
  if ip link show "tvh$i" >/dev/null 2>&1 && ! $SUDO ip netns list | grep -q "^$n\b"; then
    rmdir "$(sdir "$1")" 2>/dev/null || true
    die "network index $i for '$1' collides with an existing tvh$i link; pick another node name"
  fi
  if ! $SUDO ip netns list | grep -q "^$n\b"; then
    $SUDO ip netns add "$n"
    $SUDO ip link add "tvh$i" type veth peer name "tvg$i"
    $SUDO ip link set "tvg$i" netns "$n"
    $SUDO ip addr add "10.200.$i.1/30" dev "tvh$i"
    $SUDO ip link set "tvh$i" up
    $SUDO ip netns exec "$n" ip addr add "10.200.$i.2/30" dev "tvg$i"
    $SUDO ip netns exec "$n" ip link set "tvg$i" up
    $SUDO ip netns exec "$n" ip link set lo up
    $SUDO ip netns exec "$n" ip route add default via "10.200.$i.1"
    $SUDO mkdir -p "/etc/netns/$n"
    echo "nameserver 1.1.1.1" | $SUDO tee "/etc/netns/$n/resolv.conf" >/dev/null
    local up; up="$(uplink_if)"
    $SUDO sysctl -qw net.ipv4.ip_forward=1
    $SUDO iptables -t nat -A POSTROUTING -s "10.200.$i.0/30" -o "$up" -j MASQUERADE -m comment --comment "tv-e2e-$1"
    $SUDO iptables -I FORWARD -i "tvh$i" -j ACCEPT -m comment --comment "tv-e2e-$1"
    $SUDO iptables -I FORWARD -o "tvh$i" -j ACCEPT -m comment --comment "tv-e2e-$1"
  fi
}

cmd_up() {
  [[ $# -eq 3 ]] || die "usage: up <name> <tag> <kernel|userspace>"
  local name=$1 tag=$2 mode=$3 n d sock kv key ip4=""
  valid_name "$name"
  [[ $mode == kernel || $mode == userspace ]] || die "mode must be kernel|userspace"
  kv="$(keyvar "$tag")"
  [[ -r $ENVFILE ]] || die "env file $ENVFILE not readable"
  key="$(set +x; . "$ENVFILE" >/dev/null 2>&1; printf %s "${!kv:-}")"
  [[ -n $key ]] || die "$kv not set in $ENVFILE"
  n="$(ns "$name")"; d="$(sdir "$name")"; sock="$(sockp "$name")"
  mkdir -p "$d"; chmod 700 "$d"
  stop_daemon "$name"
  rm -f "$sock"
  netns_up "$name"
  # TV_E2E_HOSTS="<ip> <name>": extra /etc/hosts line inside the netns (nodes run accept-dns=false).
  [[ -z ${TV_E2E_HOSTS:-} ]] || printf '%s\n' "$TV_E2E_HOSTS" | $SUDO tee "/etc/netns/$n/hosts" >/dev/null
  local tun=tailscale0; [[ $mode == userspace ]] && tun=userspace-networking
  # TV_E2E_CERT_UID: let that uid fetch the node's HTTPS cert (tailscaled's TS_PERMIT_CERT_UID),
  # needed when a non-root `tailvault server` runs in the netns (same as the compose sidecar).
  setsid $SUDO ip netns exec "$n" env ${TV_E2E_CERT_UID:+TS_PERMIT_CERT_UID=$TV_E2E_CERT_UID} "$TSD" --tun="$tun" --statedir="$d" --socket="$sock" --port=0 \
    >"$d/tailscaled.log" 2>&1 </dev/null &
  for _ in $(seq 40); do [[ -S $sock ]] && break; sleep 0.25; done
  [[ -S $sock ]] || die "tailscaled socket did not appear (see $d/tailscaled.log)"
  dpids "$name" | head -n1 >"$d/tailscaled.pid"
  [[ -s $d/tailscaled.pid ]] || die "cannot find tailscaled pid"
  trap "rm -f '$d/authkey'" EXIT
  $SUDO chmod 666 "$sock"
  # The key must never appear on a command line: sudo logs argv to the system
  # journal and /proc/<pid>/cmdline exposes it. Hand it over via a 0600 file in
  # the 0700 state dir (--auth-key=file:), removed immediately after `up`.
  ( umask 077; printf %s "$key" >"$d/authkey" )
  if ! $SUDO ip netns exec "$n" "$TS" --socket="$sock" up --auth-key="file:$d/authkey" \
        --hostname="tv-e2e-$name" --accept-dns=false --reset >"$d/up.log" 2>&1; then
    rm -f "$d/authkey"
    sed -E 's/tskey-[A-Za-z0-9_-]+/tskey-REDACTED/g' "$d/up.log" >&2
    die "tailscale up failed"
  fi
  rm -f "$d/authkey" "$d/up.log"
  for _ in $(seq 60); do
    ip4="$($TS --socket="$sock" ip -4 2>/dev/null || true)"
    [[ -n $ip4 ]] && break; sleep 0.5
  done
  [[ -n $ip4 ]] || die "no tailnet IP assigned"
  echo "$name tag=$tag mode=$mode ip=$ip4 ns=$n socket=$sock"
}

cmd_down() {
  [[ $# -eq 1 ]] || die "usage: down <name>"
  local name=$1 n d sock i
  valid_name "$name"
  n="$(ns "$name")"; d="$(sdir "$name")"; sock="$(sockp "$name")"; i="$(idx "$name")"
  if [[ -S $sock ]]; then
    $SUDO ip netns exec "$n" "$TS" --socket="$sock" logout >/dev/null 2>&1 || true
  fi
  stop_daemon "$name"
  $SUDO pkill -f -- "--socket=$sock" 2>/dev/null || true
  $SUDO ip netns del "$n" 2>/dev/null || true
  # The netns deletion removes the veth pair; the explicit delete only cleans a
  # half-built setup, and must never touch a link owned by another node whose
  # name hashes to the same index.
  local other owned=0
  for other in "$STATE"/*/; do
    other="$(basename "$other")"
    [[ $other != "$name" && $other != '*' && "$(idx "$other")" == "$i" ]] && owned=1
  done
  [[ $owned == 1 ]] || $SUDO ip link del "tvh$i" 2>/dev/null || true
  $SUDO rm -rf "/etc/netns/$n"
  # delete our iptables rules (tagged by comment)
  local rule
  while read -r rule; do
    [[ -n $rule ]] || continue
    # shellcheck disable=SC2086
    $SUDO iptables ${rule/-A/-D} 2>/dev/null || true
  done < <($SUDO iptables -S FORWARD | grep -E -- "comment \"?tv-e2e-$name( |\"|\$)" || true)
  while read -r rule; do
    [[ -n $rule ]] || continue
    # shellcheck disable=SC2086
    $SUDO iptables -t nat ${rule/-A/-D} 2>/dev/null || true
  done < <($SUDO iptables -t nat -S POSTROUTING | grep -E -- "comment \"?tv-e2e-$name( |\"|\$)" || true)
  $SUDO rm -rf "$d"
  echo "$name: down"
}

cmd_ip()   { valid_name "$1"; $TS --socket="$(sockp "$1")" ip -4; }
cmd_sock() { valid_name "$1"; sockp "$1"; }
# exec [--as-user[=USER]] <name> <cmd...>: runs in the node's netns. Default is
# root; --as-user drops to USER (default: the invoking user) via setpriv, which
# is what S19's non-root server needs. Env vars are NOT inherited through sudo;
# pass them with `env K=V ... cmd`.
cmd_exec() {
  local user=""
  if [[ ${1:-} == --as-user || ${1:-} == --as-user=* ]]; then
    user="${1#--as-user}"; user="${user#=}"; shift
    [[ -n $user ]] || user="${SUDO_USER:-${USER:-$(id -un)}}"
    id "$user" >/dev/null 2>&1 || die "no such user: $user"
  fi
  [[ $# -ge 2 ]] || die "usage: exec [--as-user[=USER]] <name> <cmd...>"
  local name=$1; shift; valid_name "$name"
  if [[ -n $user ]]; then
    $SUDO ip netns exec "$(ns "$name")" setpriv --reuid="$(id -u "$user")" --regid="$(id -g "$user")" --init-groups "$@"
  else
    $SUDO ip netns exec "$(ns "$name")" "$@"
  fi
}
cmd_list() { $SUDO ip netns list | grep '^tvn-' || true; }

sub="${1:-}"; shift || true
case "$sub" in
  up) cmd_up "$@" ;; down) cmd_down "$@" ;; ip) cmd_ip "$@" ;; sock) cmd_sock "$@" ;;
  exec) cmd_exec "$@" ;; list) cmd_list ;;
  *) die "usage: $0 up|down|ip|sock|exec|list ..." ;;
esac
