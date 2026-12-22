# Backup snapshot format

A Tailvault snapshot is a SQLite `VACUUM INTO` copy of the vault database, encrypted with
chunked AES-256-GCM under a key derived from the master key. Code: `internal/backup/format.go`.

## Layout

```
offset  size  field
0       6     magic: ASCII "TVBK1\n"
6       4     header length L, big-endian uint32 (1 .. 1 MiB)
10      L     header: JSON object (plaintext, authenticated as AAD of every frame)
10+L    ...   frames until EOF
```

Header JSON fields:

| field | meaning |
|---|---|
| `v` | **format version** (integer). Currently `1`. |
| `created_at` | snapshot time (RFC 3339) |
| `salt` | 16 random bytes; the per-file key is `HKDF-SHA256(backupKey, salt, "tailvault/backup/file/v1")` |
| `mk_wrapped_keyd` | master key wrapped by keyd |
| `mk_wrapped_recovery` | master key wrapped to the recovery kit (age) |

Each frame is `uint32 length || AES-GCM ciphertext` of up to 1 MiB of plaintext. The nonce is the
big-endian frame index with a final-frame flag byte, and the AAD is `SHA-256(header bytes)`, so
truncation, reordering, extension and header edits all fail authentication.

`TVBK1` in the magic identifies the *container family* and never changes. The format version is
the `v` header field. The two are separate on purpose: the magic says "this is a Tailvault
snapshot", `v` says which revision of the layout.

## Versioning rules

1. `v` is a single integer starting at 1. It increments **only for a breaking change**: anything
   an older reader could not correctly restore (changed framing, cipher, key derivation, header
   semantics, database payload encoding).
2. Additive changes (new optional header fields, which readers ignore) do not bump `v`.
3. A change to the *database schema* inside the snapshot does not bump `v` (see below).
4. The magic stays `TVBK1\n`. A reader that does not see it reports the file as not a snapshot.
5. `v` is read before anything else is trusted. A snapshot whose `v` is outside what the binary
   supports fails with `backup.UnsupportedVersionError`. The CLI and API report it as a
   non-retryable `invalid_request` problem (never `internal`), with a message such as
   *"snapshot format version 2 is newer than this tailvault supports (1..1); upgrade tailvault to
   restore it"*. A missing, zero or negative `v` is reported as an unknown or invalid version. Malformed or tampered input still returns the opaque `ErrFormat`, as before.
   The version is plaintext header metadata, so distinguishing it leaks nothing.

## Compatibility promise

A binary that writes format version **N** restores snapshots of format **N and N-1**. It rejects
newer versions (upgrade first) and versions older than N-1 (restore with a release that
supports them, then take a fresh snapshot, which is written as N). Today N = 1 and N-1 does not
exist, so the window is `{1}`. Constants: `backup.FormatVersion`, `backup.MinReadVersion`.

Because `v` bumps only on breaking changes, in practice one binary reads many releases: every
release that wrote the same `v`.

When `v` is bumped to N+1, the same change must:

- raise `FormatVersion`, and raise `MinReadVersion` to N (dropping N-1 support is allowed only by
  the next bump);
- keep the previous reader path and its fixture working;
- note the change in this document and the release notes.

## Schema migrations on restore

Restore opens the decrypted database with the normal `store.Open`, which applies pending schema
migrations, so a snapshot from an older release comes up at the current schema. The restore
checks (integrity check, wrapped-MK match, MK verification, audit-chain verification) run after
that on the migrated database. The snapshot file itself is never modified. There is no downgrade:
a database restored by a newer binary will not be opened by an older one.

## CI

`internal/backup/compat_test.go` runs in `go test ./...`:

- `TestRestoreReleaseFixtures`: restores every committed fixture in
  `internal/backup/testdata/releases/<release>/` (a real snapshot written by that release plus
  its throwaway recovery kit), then checks the secret decrypts and the audit chain verifies.
- `TestBackupRestoreRoundTripHEAD`: snapshot then restore at HEAD.
- `TestRestoreRejectsUnsupportedFormatVersion`: newer and unknown versions are rejected with the
  typed error and nothing is written.

**Cutting a release:** generate and commit a fixture with the release's code:

```
TAILVAULT_UPDATE_FIXTURE=<release-label> go test ./internal/backup -run TestWriteReleaseFixture
```

Fixtures are immutable once committed and contain synthetic data only (no real hostnames, IPs,
or secret names or values). Their recovery kit is a throwaway key that protects nothing.
The current fixture `prerelease-format1-schema3` (format 1, store schema 3) was cut from the pre-release
tree because no release has been tagged yet; it is not a release. At the first tag, cut a fixture
named for that tag (for example `v1.0.0-format1`), as step 3 of [`RELEASING.md`](RELEASING.md).
