# KeePass fixtures

All passwords and secrets in these files are throwaway test data.

| file | made by | KDF / cipher | credentials |
|---|---|---|---|
| `keepassxc-pw.kdbx` | **KeePassXC 2.7.10** CLI | AES-KDF, AES-256, gzip (KDBX 4.0) | password `keepassxc fixture password (throwaway)` |
| `keepassxc-pw-key.kdbx` + `keepassxc-pw-key.keyx` | KeePassXC 2.7.10 | same | password + XML v2 key file |
| `keepassxc-key.kdbx` + `keepassxc-key.keyx` | KeePassXC 2.7.10 | same | key file only |
| `pykeepass-argon2d-aes256.kdbx` | **pykeepass 4.2.0** (independent implementation) | Argon2d 8 MiB/3/2, AES-256 | password `pykeepass fixture password (throwaway)` |
| `pykeepass-argon2d-chacha20.kdbx` | pykeepass | Argon2d, ChaCha20 | same |
| `pykeepass-argon2id-aes256.kdbx` | pykeepass | Argon2id, AES-256 | same |
| `keepassxc-source.xml` | hand-written | – | input of the KeePassXC generator |

The reader is additionally tested with databases built by the test-only writer in `gen_test.go` (all cipher × KDF
× compression × inner-stream combinations, hostile parameters, tampering) and Argon2 against the RFC 9106 test
vectors and `x/crypto/argon2`.

## Generating them

Both generators run on a Docker host in a throwaway compose project (torn down with `down -v`). The scripts are not
shipped in this repository; the steps are:

- KeePassXC: `keepassxc-cli db-create`, import the XML, merge (see the XML for the shape).
- pykeepass: `python:3-slim` + `pip install pykeepass`.

Why the XML carries an entry `CustomData` element: `keepassxc-cli` writes KDBX 3.1 unless the database uses a
KDBX 4 feature, and an entry custom-data item is the smallest such feature. The importer refuses KDBX 3.
