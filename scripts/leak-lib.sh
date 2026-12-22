#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Tailvault Authors

# Shared logic for the leak gate. Sourced by leak-generic.sh and leak-denylist.sh.
#
# scan_patterns <pattern-file> <label>
#   Scans (1) every tracked file and (2) lines added in $LEAK_BASE...HEAD (if set)
#   against the PCRE patterns in <pattern-file>, case-insensitively.
#   Prints "<label>: file:line" for each hit and NEVER the matched text or the
#   pattern. Returns 0 clean, 1 hits, 2 error (e.g. an invalid pattern).
#
# Output from the matching tools is never forwarded raw: it can contain the
# secret value or the pattern.

# _stdin_matches <pattern-file>: exit 0 if any stdin line matches any pattern
# (case-insensitive), 1 if none, 2 on a bad pattern. Prints nothing.
_stdin_matches() {
  perl -e '
      my $pf = shift @ARGV;
      open(my $fh, "<", $pf) or exit 2;
      my @re;
      while (<$fh>) { chomp; next if /^\s*(#|$)/; my $r = eval { qr/$_/i }; exit 2 unless $r; push @re, $r; }
      while (<STDIN>) { for my $r (@re) { exit 0 if $_ =~ $r } }
      exit 1;
    ' "$1" 2>/dev/null
}

# scan_commit_meta <pattern-file> <label>
#   Commit messages and author/committer names and emails of the commits in
#   $LEAK_BASE..HEAD (or just HEAD when LEAK_BASE is unset). Prints
#   "<label> (commit): <short sha> <field>" and never the text. Returns 0 clean,
#   1 hits, 2 error.
scan_commit_meta() {
  local pats=$1 label=$2 range=HEAD rc
  if [ -n "${LEAK_BASE:-}" ] && ! [[ "$LEAK_BASE" =~ ^0+$ ]] \
    && git rev-parse -q --verify "$LEAK_BASE^{commit}" >/dev/null 2>&1; then
    range="$LEAK_BASE..HEAD"
  else
    range="-1 HEAD"
  fi
  # shellcheck disable=SC2086
  git log -z --format='%h%x01%an%x01%ae%x01%cn%x01%ce%x01%B' $range 2>/dev/null |
    perl -e '
        my ($pf, $label) = @ARGV; @ARGV = ();
        open(my $fh, "<", $pf) or exit 2;
        my @re;
        while (<$fh>) { chomp; next if /^\s*(#|$)/; my $r = eval { qr/$_/i }; exit 2 unless $r; push @re, $r; }
        local $/ = "\0"; my $bad = 0;
        my @names = ("author name", "author email", "committer name", "committer email", "message");
        while (my $rec = <STDIN>) {
          chomp $rec;
          my ($sha, @f) = split /\x01/, $rec, 6;
          for my $i (0 .. $#names) {
            my $t = defined $f[$i] ? $f[$i] : "";
            for my $r (@re) { if ($t =~ $r) { print "$label (commit): $sha $names[$i]\n"; $bad = 1; last } }
          }
        }
        exit($bad ? 1 : 0);
      ' "$pats" "$label"
  rc=$?
  [ "$rc" -gt 1 ] && echo "$label: error scanning commit metadata" >&2
  return "$rc"
}

scan_patterns() {
  local pats=$1 label=$2 hits=0 rc out
  out=$(mktemp) || return 2

  # 1. Tracked files in the working tree (binaries skipped).
  git grep -nIP -i -f "$pats" -- . >"$out" 2>/dev/null
  rc=$?
  if [ "$rc" -gt 1 ]; then
    rm -f "$out"
    echo "$label: error running pattern scan (invalid pattern?)" >&2
    return 2
  fi
  if [ "$rc" -eq 0 ]; then
    sed -E 's/^([^:]+:[0-9]+):.*/\1/' "$out" | sort -u | sed "s/^/$label: /"
    hits=1
  fi

  # 1a. Files `git grep -I` treats as binary: anything .gitattributes marks
  #     binary/-diff, UTF-16 text, files containing a NUL byte, and real binaries
  #     (images, databases). Each is reduced to its printable ASCII runs (NULs
  #     dropped first, so UTF-16 collapses to plain text) and matched. Only the
  #     file is reported: a binary has no meaningful line number.
  local bin
  bin=$(mktemp) || return 2
  git ls-files -z >"$bin.all" 2>/dev/null
  git grep -IlzP -e '^' -- . >"$bin.txt" 2>/dev/null
  # Binary-treated = tracked and not listed by `git grep -I`; empty files hold nothing.
  tr '\0' '\n' <"$bin.all" | sort >"$bin.a"
  tr '\0' '\n' <"$bin.txt" | sort >"$bin.b"
  local f binhits=0
  while IFS= read -r f; do
    [ -n "$f" ] && [ -f "$f" ] && [ -s "$f" ] || continue
    LC_ALL=C tr -d '\000' <"$f" | LC_ALL=C tr -c '[:print:]\n' '\n' | _stdin_matches "$pats"
    case $? in
      0) echo "$label: $f (binary-treated file)"; binhits=1 ;;
      1) ;;
      *) rm -f "$out" "$bin" "$bin.all" "$bin.txt" "$bin.a" "$bin.b"
         echo "$label: error running binary scan (invalid pattern?)" >&2
         return 2 ;;
    esac
  done < <(comm -23 "$bin.a" "$bin.b")
  rm -f "$bin" "$bin.all" "$bin.txt" "$bin.a" "$bin.b"
  [ "$binhits" -eq 1 ] && hits=1

  # 1b. Tracked paths (file names are committed content too). Name withheld.
  local paths
  paths=$(mktemp) || return 2
  git -c core.quotepath=off ls-files >"$paths" 2>/dev/null
  if [ -n "${LEAK_BASE:-}" ] && ! [[ "$LEAK_BASE" =~ ^0+$ ]] \
    && git rev-parse -q --verify "$LEAK_BASE^{commit}" >/dev/null 2>&1; then
    git -c core.quotepath=off log --name-only --no-merges --format= "$LEAK_BASE..HEAD" >>"$paths" 2>/dev/null
  fi
  sort -u "$paths" -o "$paths"
  perl -e '
      my $pf = shift @ARGV;
      open(my $fh, "<", $pf) or exit 2;
      my @re;
      while (<$fh>) { chomp; next if /^\s*(#|$)/; my $r = eval { qr/$_/i }; exit 2 unless $r; push @re, $r; }
      open(my $in, "<", shift @ARGV) or exit 2;
      my ($n, $bad) = (0, 0);
      while (<$in>) { chomp; $n++; for my $r (@re) { if ($_ =~ $r) { print "$n\n"; $bad = 1; last } } }
      exit($bad ? 0 : 1);
    ' "$pats" "$paths" >"$out" 2>/dev/null
  rc=$?
  if [ "$rc" -gt 1 ]; then
    rm -f "$out" "$paths"
    echo "$label: error running path scan (invalid pattern?)" >&2
    return 2
  fi
  if [ "$rc" -eq 0 ]; then
    sed "s/^/$label: tracked path #/; s/\$/ (name withheld)/" "$out"
    hits=1
  fi
  rm -f "$paths"

  # 1c. Tracked symlink targets (mode 120000). `git archive` publishes the target
  #     text, and neither the content nor the path scan sees it. Target withheld.
  local links
  links=$(mktemp) || return 2
  git ls-files -s -z 2>/dev/null | perl -0ne 'print "$1\n" if /^120000 [0-9a-f]+ \d\t(.*)$/s' >"$links.names"
  : >"$links"
  while IFS= read -r f; do
    [ -n "$f" ] && [ -L "$f" ] || continue
    printf '%s\n' "$(readlink -- "$f")" >>"$links"
  done <"$links.names"
  perl -e '
      my $pf = shift @ARGV;
      open(my $fh, "<", $pf) or exit 2;
      my @re;
      while (<$fh>) { chomp; next if /^\s*(#|$)/; my $r = eval { qr/$_/i }; exit 2 unless $r; push @re, $r; }
      open(my $in, "<", shift @ARGV) or exit 2;
      open(my $nm, "<", shift @ARGV) or exit 2;
      my $bad = 0;
      while (my $t = <$in>) { my $n = <$nm>; chomp $n; for my $r (@re) { if ($t =~ $r) { print "symlink #" . ($. ) . "\n"; $bad = 1; last } } }
      exit($bad ? 0 : 1);
    ' "$pats" "$links" "$links.names" >"$out" 2>/dev/null
  rc=$?
  rm -f "$links" "$links.names"
  if [ "$rc" -gt 1 ]; then
    rm -f "$out"
    echo "$label: error running symlink-target scan (invalid pattern?)" >&2
    return 2
  fi
  if [ "$rc" -eq 0 ]; then
    sed "s/^symlink #/$label: tracked symlink target #/; s/\$/ (target withheld)/" "$out"
    hits=1
  fi

  # 2. Lines added by the PR/push (catches values removed again before merge).
  if [ -n "${LEAK_BASE:-}" ] && ! [[ "$LEAK_BASE" =~ ^0+$ ]] \
    && git rev-parse -q --verify "$LEAK_BASE^{commit}" >/dev/null 2>&1; then
    git log -p -U0 --no-color --no-ext-diff --no-merges --format= "$LEAK_BASE..HEAD" 2>/dev/null |
      perl -e '
          my ($pf, $label) = @ARGV; @ARGV = ();
          open(my $fh, "<", $pf) or exit 2;
          my @re;
          while (<$fh>) {
            chomp; next if /^\s*(#|$)/;
            my $r = eval { qr/$_/i }; exit 2 unless $r; push @re, $r;
          }
          my ($file, $ln, %seen, $bad);
          while (<STDIN>) {
            if (/^\+\+\+ b\/(.*)$/) { $file = $1; next }
            if (/^\+\+\+ /) { $file = undef; next }
            if (/^@@ -\S+ \+(\d+)/) { $ln = $1; next }
            next unless defined $file && defined $ln;
            if (/^\+(.*)$/s) {
              my $t = $1;
              for my $r (@re) {
                if ($t =~ $r) { my $k = "$file:$ln"; print "$label (diff): $k\n" unless $seen{$k}++; $bad = 1; last }
              }
              $ln++;
            }
          }
          exit($bad ? 1 : 0);
        ' "$pats" "$label" 2>/dev/null
    rc=$?
    if [ "$rc" -eq 1 ]; then
      hits=1
    elif [ "$rc" -gt 1 ]; then
      rm -f "$out"
      echo "$label: error scanning diff" >&2
      return 2
    fi
  fi
  scan_commit_meta "$pats" "$label"
  rc=$?
  if [ "$rc" -eq 1 ]; then hits=1; elif [ "$rc" -gt 1 ]; then rm -f "$out"; return 2; fi
  rm -f "$out"
  return $hits
}

# check_denylist_untracked: the private denylist file must never be committed
# (tree or range). Returns 1 (and prints a message) if it is.
check_denylist_untracked() {
  local bad=0
  if git ls-files --error-unmatch .leak-denylist >/dev/null 2>&1; then bad=1; fi
  if [ -n "${LEAK_BASE:-}" ] && ! [[ "$LEAK_BASE" =~ ^0+$ ]] \
    && git rev-parse -q --verify "$LEAK_BASE^{commit}" >/dev/null 2>&1 \
    && git log --name-only --no-merges --format= "$LEAK_BASE..HEAD" 2>/dev/null | grep -qx '\.leak-denylist'; then
    bad=1
  fi
  if [ "$bad" -eq 1 ]; then
    echo "leak-denylist: FAIL: .leak-denylist is committed (tree or range); its patterns are now public. Remove it and rotate the identifiers." >&2
    return 1
  fi
  return 0
}
