#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# netns tv-nodeb: veth 10.201.7.0/30 + NAT via the default uplink. Idempotent. Run as root.
set -euo pipefail
NS=tv-nodeb; H=tvnbh; G=tvnbg; NET=10.201.7
up_if=$(ip route show default | awk '/default/ {print $5; exit}')
nat=(-s "$NET.0/30" -o "$up_if" -j MASQUERADE -m comment --comment tv-nodeb)
case "${1:-}" in
up)
  ip netns list | grep -q "^$NS\b" || ip netns add $NS
  if ! ip link show $H >/dev/null 2>&1; then
    ip link add $H type veth peer name $G
    ip link set $G netns $NS
    ip addr add $NET.1/30 dev $H; ip link set $H up
    ip netns exec $NS ip addr add $NET.2/30 dev $G
    ip netns exec $NS ip link set $G up
    ip netns exec $NS ip link set lo up
    ip netns exec $NS ip route add default via $NET.1
  fi
  mkdir -p /etc/netns/$NS; echo "nameserver 1.1.1.1" >/etc/netns/$NS/resolv.conf
  sysctl -qw net.ipv4.ip_forward=1
  iptables -t nat -C POSTROUTING "${nat[@]}" 2>/dev/null || iptables -t nat -A POSTROUTING "${nat[@]}"
  iptables -C FORWARD -i $H -j ACCEPT -m comment --comment tv-nodeb 2>/dev/null || iptables -I FORWARD -i $H -j ACCEPT -m comment --comment tv-nodeb
  iptables -C FORWARD -o $H -j ACCEPT -m comment --comment tv-nodeb 2>/dev/null || iptables -I FORWARD -o $H -j ACCEPT -m comment --comment tv-nodeb
  ;;
down)
  iptables -t nat -D POSTROUTING "${nat[@]}" 2>/dev/null || true
  iptables -D FORWARD -i $H -j ACCEPT -m comment --comment tv-nodeb 2>/dev/null || true
  iptables -D FORWARD -o $H -j ACCEPT -m comment --comment tv-nodeb 2>/dev/null || true
  ip netns del $NS 2>/dev/null || true
  ;;
*) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
