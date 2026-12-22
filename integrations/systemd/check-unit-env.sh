#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors
#
# Check that a unit's MainPID has the environment names listed in its map file.
# Prints names only, never values. Needs root (or the same user) to read /proc.
# Usage: check-unit-env.sh <SERVICE_NAME>.service /path/to/<SERVICE_NAME>.map [--user]
set -eu
unit=${1:?usage: check-unit-env.sh UNIT MAPFILE [--user]}
map=${2:?usage: check-unit-env.sh UNIT MAPFILE [--user]}
scope=--system
[ "${3:-}" = "--user" ] && scope=--user

pid=$(systemctl "$scope" show -p MainPID --value "$unit")
state=$(systemctl "$scope" show -p ActiveState --value "$unit")
if [ "$state" != "active" ] || [ "${pid:-0}" = "0" ]; then
  echo "FAIL $unit is $state (MainPID=${pid:-0})"
  exit 1
fi
# State of the process we started (not its descendants).
echo "MainPID=$pid state=$(awk '/^State:/{print $2}' "/proc/$pid/status")"

fail=0
# Names in the map are the text before the first '=' on non-comment lines.
for name in $(sed -e '/^[[:space:]]*#/d' -e '/^[[:space:]]*$/d' -e 's/=.*//' "$map"); do
  if tr '\0' '\n' <"/proc/$pid/environ" | cut -d= -f1 | grep -qx "$name"; then
    echo "ok      $name"
  else
    echo "MISSING $name"
    fail=1
  fi
done
exit "$fail"
