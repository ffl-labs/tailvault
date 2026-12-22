#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# Self-test for the leak gate: seeds a throwaway git repo and checks that the
# scripts fail on fake identifiers, pass on a clean tree, skip without a denylist,
# and never echo matched values. Uses only fake data.
set -u
src=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT
fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

cd "$tmp" && git init -q . && git config user.email t@example.invalid && git config user.name t
mkdir scripts && cp "$src"/scripts/leak-lib.sh "$src"/scripts/leak-generic.sh "$src"/scripts/leak-denylist.sh scripts/
printf 'host: vault.example.ts.net\nip: 100.64.0.7\nhome: $HOME/x\n' >clean.txt
git add -A && git commit -qm clean

# Clean tree passes.
scripts/leak-generic.sh >/dev/null 2>&1 && ok "clean tree passes generic" || bad "clean tree passes generic"

# Denylist absent => skip, exit 0, warns.
out=$(env -u LEAK_DENYLIST scripts/leak-denylist.sh 2>&1); rc=$?
[ $rc -eq 0 ] && echo "$out" | grep -qi 'skipping' && ok "denylist absent skips" || bad "denylist absent skips"
out=$(LEAK_DENYLIST=$'\n  \n' scripts/leak-denylist.sh 2>&1); rc=$?
[ $rc -eq 0 ] && ok "empty denylist skips" || bad "empty denylist skips"

# Seed fake identifiers.
base=$(git rev-parse HEAD)
# Literals are split so this file does not itself match the scanners.
printf 'a fake host: box1.tail7788.ts%s\n' .net >seed1.txt
printf 'fake cgnat: 100.101.102%s and 100.64.1%s\n' .103 .5 >seed2.txt
printf 'ok again: 100.64.0.200 / 100.200.1%s / 100.128.0%s\n' .1 .1 >seed3.txt
printf 'the zebra-quux-project name\n' >seed4.txt
printf 'UPPER: BOX2.TAIL9999.TS%s and THE ZEBRA-QUUX-PROJECT\n' .NET >seed5.txt
touch "box3.tail4321.ts$(printf .net).txt" zebra-quux-project.cfg
git add -A && git commit -qm seed

out=$(scripts/leak-generic.sh 2>&1); rc=$?
[ $rc -eq 1 ] && ok "generic fails on seeded ts.net/CGNAT" || bad "generic fails on seeded (rc=$rc)"
echo "$out" | grep -q 'seed1.txt:1' && ok "reports ts.net file:line" || bad "reports ts.net file:line"
echo "$out" | grep -q 'seed2.txt:1' && ok "reports CGNAT file:line" || bad "reports CGNAT file:line"
echo "$out" | grep -q 'seed3.txt' && bad "100.64.0.x / non-CGNAT wrongly flagged" || ok "100.64.0.x and non-CGNAT allowed"
echo "$out" | grep -q 'clean.txt' && bad "placeholders flagged" || ok "placeholders allowed"
echo "$out" | grep -Eq 'tail7788|100\.101|box1' && bad "generic echoed a value" || ok "generic does not echo values"

echo "$out" | grep -q 'seed5.txt:1' && ok "uppercase ts.net caught (tree)" || bad "uppercase ts.net (tree)"
echo "$out" | grep -q 'tracked path #' && ok "generic flags tracked path" || bad "generic flags tracked path"
echo "$out" | grep -Eqi 'box3|tail4321|9999' && bad "path scan echoed name" || ok "path scan withholds name"

# Denylist via env and via file.
out=$(LEAK_DENYLIST='zebra-quux-project' scripts/leak-denylist.sh 2>&1); rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q 'seed4.txt:1' && ok "denylist (env) fails with file:line" || bad "denylist (env) (rc=$rc)"
echo "$out" | grep -qi 'zebra' && bad "denylist echoed value" || ok "denylist does not echo values"
echo "$out" | grep -q 'seed5.txt:1' && ok "uppercase hit vs lowercase pattern (tree)" || bad "uppercase denylist (tree)"
echo "$out" | grep -q 'tracked path #' && ok "denylist flags tracked path" || bad "denylist flags tracked path"
echo 'zebra-quux-project' >.leak-denylist
out=$(env -u LEAK_DENYLIST scripts/leak-denylist.sh 2>&1); rc=$?
[ $rc -eq 1 ] && ok "denylist (file) fails" || bad "denylist (file) (rc=$rc)"
rm -f .leak-denylist
out=$(LEAK_DENYLIST='(unclosed' scripts/leak-denylist.sh 2>&1); rc=$?
[ $rc -eq 2 ] && ok "invalid pattern errors (rc 2)" || bad "invalid pattern rc=$rc"
echo "$out" | grep -q unclosed && bad "invalid pattern echoed" || ok "invalid pattern not echoed"

# Diff scan: value removed again before the tip is still caught via LEAK_BASE.
git rm -q seed1.txt seed2.txt seed3.txt seed4.txt seed5.txt "box3.tail4321.ts$(printf .net).txt" zebra-quux-project.cfg && git commit -qm scrub
scripts/leak-generic.sh >/dev/null 2>&1 && ok "scrubbed tree passes" || bad "scrubbed tree passes"
out=$(LEAK_BASE=$base scripts/leak-generic.sh 2>&1); rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q 'leak-generic (diff): seed1.txt:1' && ok "range scan catches scrubbed-later value" || bad "range scan (rc=$rc)"
echo "$out" | grep -q 'leak-generic (diff): seed5.txt:1' && ok "range scan catches uppercase" || bad "range uppercase"
echo "$out" | grep -q 'tracked path #' && ok "range scan flags removed path" || bad "range path"
out2=$(LEAK_BASE=$base LEAK_DENYLIST='zebra-quux-project' scripts/leak-denylist.sh 2>&1)
echo "$out2" | grep -q 'leak-denylist (diff): seed5.txt:1' && ok "range uppercase vs lowercase denylist" || bad "range denylist uppercase"
echo "$out" | grep -Eq 'tail7788|box1' && bad "range scan echoed a value" || ok "range scan does not echo values"
out=$(LEAK_BASE=$(git rev-parse HEAD) scripts/leak-generic.sh 2>&1); rc=$?
[ $rc -eq 0 ] && ok "empty range passes" || bad "empty range (rc=$rc)"

# A committed .leak-denylist is a hard failure (tree), even with no other patterns.
echo 'zebra-quux-project' >.leak-denylist && git add -f .leak-denylist && git commit -qm leak
out=$(env -u LEAK_DENYLIST scripts/leak-denylist.sh 2>&1); rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q 'is committed' && ok "committed .leak-denylist fails (tree)" || bad "committed denylist (rc=$rc)"
echo "$out" | grep -qi zebra && bad "committed-denylist echoed value" || ok "committed-denylist message withholds value"
git rm -q --cached .leak-denylist && git commit -qm unleak && rm -f .leak-denylist
out=$(LEAK_BASE=$(git rev-parse HEAD~1) env -u LEAK_DENYLIST scripts/leak-denylist.sh 2>&1); rc=$?
[ $rc -eq 1 ] && ok "committed .leak-denylist fails (range)" || bad "committed denylist range (rc=$rc)"

# --- Reviewed allowlist: documented fakes pass, anything else still fails.
base2=$(git rev-parse HEAD)
printf 'fake: vault.tail1234.ts%s and 100.100.100.100 and 100.64.9.9\n' .net >allowed.txt
git add -A && git commit -qm allowed
scripts/leak-generic.sh >/dev/null 2>&1 && ok "allowlisted fake tailnet and CGNAT values pass" || bad "allowlisted fakes pass"
printf 'unreviewed: vault.tail1235.ts%s and 100.101.7%s\n' .net .7 >notallowed.txt
git add -A && git commit -qm notallowed
out=$(scripts/leak-generic.sh 2>&1); rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q 'notallowed.txt:1' && ok "near-miss of an allowlisted value still fails" || bad "near-miss still fails (rc=$rc)"
echo "$out" | grep -q 'allowed.txt:1' && ! echo "$out" | grep -q 'notallowed.txt' && bad "allowlisted value flagged" || ok "allowlisted value not flagged"
git rm -q allowed.txt notallowed.txt && git commit -qm cleanup2

# --- Tailscale IPv6 host addresses (fd7a:115c:a1e0::/48); documented placeholders pass.
printf 'v6 node: fd7a:115c:a1e0%s\n' :ab12:4843:cd96:6200:1234 >v6a.txt
printf 'v6 short: FD7A:115C:A1E0%s\n' ::9f3a >v6b.txt
git add -A && git commit -qm v6
out=$(scripts/leak-generic.sh 2>&1); rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q 'v6a.txt:1' && ok "Tailscale IPv6 host address caught" || bad "IPv6 host (rc=$rc)"
echo "$out" | grep -q 'v6b.txt:1' && ok "uppercase / compressed IPv6 caught" || bad "IPv6 compressed"
echo "$out" | grep -Eqi 'ab12|9f3a|4843' && bad "IPv6 value echoed" || ok "IPv6 value not echoed"
git rm -q v6a.txt v6b.txt && git commit -qm unv6
printf 'range: fd7a:115c:a1e0::/48 and the DNS service fd7a:115c:a1e0::53 and fd7a:115c:a1e0:: only\n' >v6ok.txt
git add -A && git commit -qm v6ok
scripts/leak-generic.sh >/dev/null 2>&1 && ok "IPv6 placeholders pass" || bad "IPv6 placeholders"
git rm -q v6ok.txt && git commit -qm unv6ok

# --- MagicDNS short names (host.<tailnet>, no .ts.net) cannot be matched generically; the denylist does it.
printf 'ssh box4.tailzzz55\n' >magic.txt && git add -A && git commit -qm magic
scripts/leak-generic.sh >/dev/null 2>&1 && ok "short MagicDNS name is not a generic pattern (denylist job)" || bad "generic flagged a short name"
out=$(LEAK_DENYLIST='\.tailzzz55\b' scripts/leak-denylist.sh 2>&1); rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q 'magic.txt:1' && ok "denylist catches MagicDNS short name" || bad "denylist short name (rc=$rc)"
echo "$out" | grep -qi 'tailzzz55' && bad "denylist echoed the tailnet name" || ok "denylist withholds the tailnet name"
git rm -q magic.txt && git commit -qm unmagic

# --- Files `git grep -I` skips: NUL-containing, UTF-16, and .gitattributes-marked binary.
printf 'a\0b host: box5.tail7788.ts%s \0\n' .net >nul.dat
printf 'host: box6.tail7788.ts%s\n' .net | iconv -f UTF-8 -t UTF-16LE >u16.txt
printf '*.marked binary\n' >.gitattributes
printf 'host: box7.tail7788.ts%s\n' .net >hidden.marked
git add -A && git commit -qm binaries
out=$(scripts/leak-generic.sh 2>&1); rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q 'nul.dat (binary-treated' && ok "NUL-containing file scanned" || bad "NUL file (rc=$rc)"
echo "$out" | grep -q 'u16.txt (binary-treated' && ok "UTF-16 file scanned" || bad "UTF-16 file"
echo "$out" | grep -q 'hidden.marked (binary-treated' && ok ".gitattributes-binary file scanned" || bad ".gitattributes binary file"
echo "$out" | grep -Eq 'box[567]|tail7788' && bad "binary scan echoed a value" || ok "binary scan does not echo values"
out=$(LEAK_DENYLIST='box6' scripts/leak-denylist.sh 2>&1); rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q 'u16.txt' && ok "denylist scans UTF-16 file" || bad "denylist UTF-16 (rc=$rc)"
git rm -q nul.dat u16.txt .gitattributes hidden.marked && git commit -qm unbinaries
scripts/leak-generic.sh >/dev/null 2>&1 && ok "tree clean after removing binary seeds" || bad "tree clean after binaries"

# --- Commit messages and author/committer fields.
git commit -q --allow-empty -m "see box8.tail7788.ts$(printf .net) for details"
out=$(scripts/leak-generic.sh 2>&1); rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q 'leak-generic (commit):' && echo "$out" | grep -q 'message' && ok "tip commit message scanned" || bad "tip commit message (rc=$rc)"
echo "$out" | grep -Eq 'box8|tail7788' && bad "commit scan echoed a value" || ok "commit scan does not echo values"
b3=$(git rev-parse HEAD~1)
git commit -q --allow-empty -m "clean follow-up"
scripts/leak-generic.sh >/dev/null 2>&1 && ok "clean tip commit passes without range" || bad "clean tip commit"
out=$(LEAK_BASE=$b3 scripts/leak-generic.sh 2>&1); rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q 'leak-generic (commit):' && ok "range commit message scanned" || bad "range commit message (rc=$rc)"
b4=$(git rev-parse HEAD)
git -c user.name="Zebra Quux Person" -c user.email=zq@box9.example.invalid commit -q --allow-empty -m "author test"
out=$(LEAK_BASE=$b4 LEAK_DENYLIST='zebra quux' scripts/leak-denylist.sh 2>&1); rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q 'author name' && echo "$out" | grep -q 'committer name' && ok "author and committer name scanned" || bad "author/committer (rc=$rc)"
out=$(LEAK_BASE=$b4 LEAK_DENYLIST='@box9\.example' scripts/leak-denylist.sh 2>&1); rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q 'author email' && ok "author email scanned" || bad "author email (rc=$rc)"
echo "$out" | grep -Eqi 'zebra|box9' && bad "commit metadata echoed" || ok "commit metadata not echoed"

# --- Tracked symlink targets (git archive publishes them; contents/path scans miss them).
mkdir -p lnk && ln -s "box10.tail7788.ts$(printf .net)" lnk/bad-link && ln -s ../clean.txt lnk/ok-link
git add -A && git commit -qm symlinks
out=$(scripts/leak-generic.sh 2>&1); rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q 'tracked symlink target #' && ok "symlink target scanned (generic)" || bad "symlink target generic (rc=$rc)"
echo "$out" | grep -Eqi 'box10|tail7788|bad-link' && bad "symlink scan echoed a value" || ok "symlink scan withholds target and name"
echo "$out" | grep -c 'tracked symlink target' | grep -qx 1 && ok "benign symlink target not flagged" || bad "benign symlink flagged"
out=$(LEAK_DENYLIST='box10' scripts/leak-denylist.sh 2>&1); rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q 'tracked symlink target #' && ok "symlink target scanned (denylist)" || bad "symlink target denylist (rc=$rc)"
git rm -q -r lnk && git commit -qm unsymlinks
scripts/leak-generic.sh >/dev/null 2>&1 && ok "tree clean after removing symlinks" || bad "tree clean after symlinks"

# --- gitleaks: tree scan for make ci/leakcheck, full-history scan for the workflow;
#     no path allowlist, so a fake key in a new *_test.go or testdata file fails.
mkdir -p tools && cp "$src"/go.mod "$src"/go.sum . && cp "$src"/tools/go.mod "$src"/tools/go.sum tools/ && cp "$src"/.gitleaks.toml . && cp "$src"/scripts/leak-gitleaks.sh scripts/
git add -A && git commit -qm gitleaks-setup
awskey=$(printf '%s%s' AKIAQYLPMN5H HHFPZAM2)
scripts/leak-gitleaks.sh >/dev/null 2>&1 && ok "gitleaks tree scan passes a clean tree" || bad "gitleaks clean tree"
printf 'package x\n\nconst k = "%s"\n' "$awskey" >seed_test.go
mkdir -p testdata && printf 'aws_access_key_id = %s\n' "$awskey" >testdata/creds.txt
git add -A && git commit -qm awskeys
out=$(scripts/leak-gitleaks.sh 2>&1); rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q 'seed_test.go:3' && ok "fake AWS key in a new *_test.go fails" || bad "AWS key in _test.go (rc=$rc)"
echo "$out" | grep -q 'testdata/creds.txt' && ok "fake AWS key in new testdata fails" || bad "AWS key in testdata"
echo "$out" | grep -q "$awskey" && bad "gitleaks output echoed the key" || ok "gitleaks output redacted"
grep -Eq '^[[:space:]]*paths[[:space:]]*=' .gitleaks.toml && bad ".gitleaks.toml has a path allowlist" || ok ".gitleaks.toml has no path allowlist"
git rm -q seed_test.go testdata/creds.txt && git commit -qm unkeys
scripts/leak-gitleaks.sh >/dev/null 2>&1 && ok "make ci scan (tree) passes once the key is removed from the tree" || bad "tree scan after removal"
scripts/leak-gitleaks.sh --history >/dev/null 2>&1; rc=$?
[ $rc -eq 1 ] && ok "full-history scan (workflow) still fails on the old commit" || bad "history scan (rc=$rc)"
grep -Eq '^leakcheck-gitleaks:' "$src/Makefile" && grep -A1 '^leakcheck-gitleaks:' "$src/Makefile" | grep -q -- '--history' && ok "make leakcheck-gitleaks runs the history scan" || bad "leakcheck-gitleaks target"
grep -q 'make leakcheck-gitleaks' "$src/.github/workflows/leak-gate.yml" && ok "workflow keeps the full-history gitleaks step" || bad "workflow gitleaks step"
grep -E '^leakcheck:' -A1 "$src/Makefile" | grep -q -- '--history' && bad "make leakcheck uses the history scan" || ok "make leakcheck/ci uses the tree scan"

# --- Repo wiring: .env files ignored, leakcheck part of `make ci`.
(cd "$src" && git check-ignore -q .env && git check-ignore -q deploy/compose/.env) && ok ".env and deploy/compose/.env are gitignored" || bad ".env gitignore"
grep -Eq '^ci:.*\bleakcheck\b' "$src/Makefile" && ok "leakcheck is part of make ci" || bad "leakcheck in make ci"

exit $fail
