# CI: the leak gate

`.github/workflows/leak-gate.yml` runs on every push and pull request (the full CI job list is in `CONTRIBUTING.md`). It fails on a
committed secret or a homelab-identifying string. Run it locally with `make leakcheck`.

| Step | What it catches | Config |
|---|---|---|
| `make leakcheck-test` | Self-test: scanners fail on seeded fake identifiers and pass a clean tree | `scripts/leak-test.sh` |
| gitleaks (`make leakcheck-gitleaks`) | Committed secrets, full git history (`gitleaks git`). Pinned in `tools/go.mod`. `make leakcheck` and `make ci` instead scan the tracked tree (`scripts/leak-gitleaks.sh`, `gitleaks dir`), so a repo with a pre-cleanup history stays green locally. | `.gitleaks.toml` |
| `scripts/leak-generic.sh` | Always on: any `*.ts.net` host other than `example.ts.net`; any CGNAT (`100.64.0.0/10`) address outside `100.64.0.0/24`; any Tailscale IPv6 host address (`fd7a:115c:a1e0::/48`) | in the script (reviewed allowlist at the top) |
| `scripts/leak-denylist.sh` | Private identifiers: tailnet name, real tailnet IPs, operator username and home path, real project and secret names, Dokploy compose id | private denylist, see below |

## Placeholders

Docs, tests and examples must use only these placeholders. They are the only
things the gitleaks allowlist and the generic check permit:

- `example.ts.net` (and subdomains such as `vault.example.ts.net`)
- `100.64.0.x` (the `100.64.0.0/24` range)
- `$HOME`
- `fd7a:115c:a1e0::` and `fd7a:115c:a1e0::/48` (the Tailscale IPv6 prefix itself)

### Reviewed allowlist

Product code and tests legitimately name the CGNAT ranges and use fake tailnet names.
`scripts/leak-generic.sh` lists the exact fake values it accepts (tailnet labels such as
`tail1234`, addresses such as `100.100.100.100`, the Tailscale DNS service
`fd7a:115c:a1e0::53`). Adding a value is a reviewed change to that file. The allowlist is
by value, not by path, so a real address or tailnet name is caught in any file.
The private denylist has no allowlist.

### Gitleaks allowlist

`.gitleaks.toml` has no path exemptions: a new file, including a new `*_test.go` or
`testdata/` file, is scanned by every rule. It allowlists by value only: the documented
placeholders, and the exact fake values the tests use (`*CANARY*` strings, the RFC TOTP seed,
the fixture age identities, the public WebAuthn AAGUIDs, `llm/anthropic` and a few other
non-credential strings the generic-api-key rule trips on). Add a value only after checking
it is not a real credential; prefer changing the test to use a value that does not trip a rule.

Do not add a `.gitleaksignore`: it would list private-history paths and commit ids in a public file.

Gitleaks scans git history. The public tree is published from `git archive`, which has no
history, so run the gate on an export (`git archive HEAD | tar -x -C DIR`, then
`git init && git add -A && git commit` in `DIR`) to check what will be published.
`scripts/leak-gitleaks.sh --history` (what `make leakcheck-gitleaks` and the workflow run) scans the whole history.

### Fork pull requests

The `LEAK_DENYLIST` secret is not available to workflows from forks, so the denylist step
skips there. Before merging a fork PR, a maintainer must check out the PR head and run
`make leakcheck` locally with their own `.leak-denylist` in the repo root. Do not merge
until it is clean.

## What else is scanned

- Files `git grep -I` would skip as binary (NUL bytes, UTF-16, anything `.gitattributes`
  marks `binary`, images, databases) are reduced to their printable text and matched.
  Only the file name is reported.
- Tracked symlink targets (mode 120000): `git archive` publishes the target text, so it is
  matched too. Reported as `tracked symlink target #N (target withheld)`.
- Commit messages and author/committer names and emails: the commits in `LEAK_BASE..HEAD`,
  or just the tip commit when `LEAK_BASE` is not set.
- MagicDNS short names (`host.<tailnet>` without `.ts.net`) have no generic pattern. Put the
  tailnet name in the private denylist.

## Private denylist

The patterns are real identifiers, so they are never committed. The script holds
only the logic.

- **CI:** repository secret `LEAK_DENYLIST`, newline-separated PCRE regexes.
- **Local:** an untracked, gitignored `.leak-denylist` file in the repo root, same
  format (`#` comments and blank lines allowed).

The operator fills both from the private ops repo. The docs hygiene tests in `cmd/tailvault` read the same `.leak-denylist` or `$LEAK_DENYLIST`. Matching is case-insensitive.

When neither is present (forks, outside contributors) the check prints a warning
and passes. It never fails for lack of a denylist.

## Output

Hits are reported as `leak-<check>: path/to/file:LINE` only (gitleaks: `rule file:line
commit`, redacted). Tracked file *names* are scanned too; a name hit prints
`tracked path #N (name withheld)` where N is the 1-based position in the sorted list
of tracked paths (plus paths touched in the range). The matched value and the pattern
are never printed, so CI logs do not leak what they guard. For PRs and
pushes, every commit in the range is also scanned (`LEAK_BASE`), so a value added
and removed again within a PR is still reported. To reveal a value, open the
reported line locally.

All checks run even if an earlier one failed (`if: !cancelled()` in the workflow;
`make leakcheck` runs all three and fails if any did), so one red check never hides
another.

A committed `.leak-denylist` (in the tree or any commit in the range) is a hard
failure of the denylist check: its patterns are then public. Remove it and rotate
the identifiers.

## Fixing a hit

Replace the value with a placeholder above. If a real secret was committed,
rotate it. Rewriting history does not undo exposure.
