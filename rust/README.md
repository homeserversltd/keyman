# Keyman Rust CLI

The Rust `keyman` command manages service credentials, encrypted-volume keys,
and MGLA attestations. Use standard input for secrets rather than command
arguments.

## Cooked schemas and Alkahest

`keyman schema [id|command]` inspects the embedded schemas; without an
argument it lists the index. `keyman alkahest` reads one `keyman.command.v1`
JSON envelope from stdin and returns a secret-free `keyman.receipt.v1` on
stdout. Supply secrets only in declared secret flags: their values and any
colliding envelope values are redacted, taking precedence over preserving
unknown fields. The ten native CLI verbs retain their existing top-level
receipt fields and add the Alkahest receipt fields for compatibility.

## Native vault verbs

```text
keyman newkey --stdin SERVICE
keyman newkey --stdin SERVICE --replace
keyman export --scoped SERVICE
keyman rotate-suite --stdin
```

`newkey --stdin` accepts exactly `username="<user>"` LF
`password="<password>"` LF, including the final LF and with no trailing bytes.
Each value is nonempty and at most 511 bytes; NUL, CR, LF, and double quote
are refused. There are no escapes, normalization, extra fields, or trailing
bytes. Spaces, `$`, `!`, and Unicode are allowed within the byte limits, and
the accepted bytes are encrypted and exported unchanged. The bounded input
buffer is zeroized.

By default, the key is created exclusively with mode `0600`; an existing file
or symlink is refused. The explicit `--replace` form uses the existing argv
form's safe atomic overwrite semantics and still refuses symlinks. The
exchange directory must be an actual mounted tmpfs even under `KEYMAN_ROOT`.
The existing argv-based `newkey SERVICE USER PASSWORD` form remains for
compatibility.

`export --scoped SERVICE` requires an actual exchange tmpfs and creates
`exchange/SERVICE` exclusively with mode `0600`. It refuses any existing path
and never starts a cleanup child or timer; the caller owns cleanup of its
export. The unscoped export mode and its timer remain unchanged.

`rotate-suite --stdin` reads one bounded JSON object with `current_password`
and `new_password`. It validates and zeroizes the document, checks the current
suite password before mutation, and emits a secret-free native receipt. The
existing argv rotation forms remain unchanged.

## MGLA signatures and licenses

Rust `keyman mgla` implements `keygen SERVICE`, `keyline SERVICE`,
`sign SERVICE`, `verify`, `license`, and `succeed OLD NEW` natively. It never starts
Python or exports a seed. Credentials remain `username="mgla"` and a
64-character lowercase hex seed as the password, encrypted by the ordinary
Keyman service-key helpers. Seed buffers, credential plaintext, and the
Ed25519 signing key are zeroized on drop, including refusal paths.

`keygen` requires a TTY, refuses CI and existing services, and prints only
`key=<id>` and the public MGLA-KEY1 line. `sign` accepts 1–64 LF-separated
MGLA1 bodies, each at most 16 KiB, with an optional final LF; blank records,
CR and non-printable bytes are refused. It decrypts once and validates every
body and key id before signing or writing any output. Signatures cover the
unchanged body bytes. Mint, sign, and succession emit one bounded metadata
deed line to stderr; no body, seed or signature is logged. `keyline` and
`verify` are reads and emit no deed line.

`verify` needs neither a vault nor root. Stdin is a public MGLA-KEY1 line
followed by one or more attestation lines. It prints VALID, INVALID with a
reason, or UNKNOWN for other MGLA-family formats.
Surrounding whitespace and NUL padding are ignored only by verification.
Verification streams bounded records (64 KiB each); an oversized record is
INVALID and does not prevent judging subsequent records. Exit is nonzero
if any record is not VALID. `succeed` retains the old-key-signed MGLA-SUCC1
grammar and refuses identical services or keys.

`license` takes no arguments. Stdin contains exactly two LF-delimited public
records: the MGLA1 identity line first, then its MGLA-KEY1 key line (the last
LF is optional). It reuses the offline verifier, including key-id and
Ed25519 signature checks. Invalid, missing, extra or oversized records refuse
with `mgla-license-line-invalid` and no license output. Like `verify`, it does
not read a vault, private key, or `KEYMAN_ROOT`.

The binary discovers the running root filesystem UUID itself through fixed
`/usr/bin/findmnt -n -o UUID --mountpoint /`, with an empty child environment;
there is no UUID, serial, path or executable override. A missing UUID refuses
with `mgla-license-drive-uuid-unavailable`. It reads only
`/sys/class/dmi/id/board_serial` for the optional board serial and trims it.
Unreadable or empty values, case-insensitive prefixes `default`, `to be
filled`, `not specified`, `none`, `n/a`, `system serial`, and values made of
one repeated character count as absent. It never reads product serial,
product UUID, MAC, TPM, or drive hardware serials.

Success prints only `license=<64 lowercase hex>` and LF. The hash is SHA-256
of the UTF-8 bytes `drive=<uuid>\nboard=<serial or empty>\nline=<identity line>`,
with actual LF separators and no final LF. The identity is literal input
without its LF record delimiter; padding ignored during verification is not
stripped from the hash. One bounded metadata deed goes to stderr, naming
`board_serial_present` but never the UUID, serial, identity or license.
This derives a drive-bound license without writing anything to disk.

## Device and account commands

```text
keyman key-status [--device /dev/path]
keyman create-key --target <vault|external|both> --strategy <safe_rotation|replace_primary|flexible_addition>
keyman update-key --device /dev/path --strategy <safe_rotation|replace_primary|flexible_addition>
keyman admin-password
```

`key-status` takes no secret input. The other commands in this section read exactly one JSON object from stdin, not passwords from command-line arguments. Inputs reject empty values, NUL, CR, newline, double quote, or values longer than 511 bytes to preserve Keyman’s existing quoted credential-file format. Unknown JSON fields are ignored and zeroized with the parsed document. The optional `planned` field defaults to false when absent or null; a non-boolean non-null value is refused. Illustrative payload shapes use placeholders only and are not runnable credentials:

```json
{"password":"<new password>","old_vault_password":"<current vault password>","old_device_passwords":{"/dev/nas-device":"<current drive password>"},"planned":true}
{"current_password":"<current password supplied through protected stdin>","planned":true}
{"old_password":"<old password supplied through protected stdin>","new_password":"<new password supplied through protected stdin>","planned":true}
```

For `create-key`, send `old_vault_password` for `vault` or `both`, and `old_device_passwords` for `external` or `both`. Use each eligible mounted NAS drive's logical backing `/dev/...` path (the `device` in `key-status` for that drive) as its map key. Apply and planned requests verify the current passwords for all selected devices before any slot change or `nas.key` rewrite. A missing password refuses `keyman-current-password-required`; an invalid vault or drive password refuses `keyman-vault-password-invalid` or `keyman-device-password-invalid`, respectively. A missing or unaccepted password for a discovered drive names that drive in `details.device`.

Each command emits one JSON object with `ok`, `operation`, `planned`, `changed`, `details`, and `firstMissingSignal`. Failures return nonzero and use the same secret-free receipt shape. Device operations report per-device plans, before/after slot state, partial changes, and the first failure signal. An incomplete NAS mount observation refuses create-key before any change. After verification, an external apply rewrites `nas.key` once, exports it once through the ephemeral exchange, and attempts each eligible device. Planned mode reports the NAS rewrite as planned and each device's exact plan without writing. A successful key-file rewrite is reported as `nas_key_rewritten: true` even if a later device fails, with `partial_success: true` when any device fails. `key-status` is read-only and leaves no disk receipt or status log.

## Slot rules

- Vault key changes require the dedicated key file to authenticate LUKS slot 1 before planning or changing any slots. They preserve slot 1 and verify it again after a change.
- `safe_rotation` uses slot 2 when slot 1 is occupied; otherwise it uses slot 1. On the vault, the required slot 1 credential means the operation targets slot 2.
- `replace_primary` sets the new credential in slot 0, verifies that exact slot opens with the new credential, then removes other enabled slots while preserving slot 1. If the current credential does not authenticate the target slot, replacement is a guarded kill-target/add-target sequence only when another enabled slot still accepts the current credential; otherwise it refuses without removing the target. It never removes the last usable credential during the transition.
- `flexible_addition` adds to the lowest free slot. If none is available, the receipt signal is `keyman-device-slots-full`.
- External-volume changes also preserve an occupied slot 1. `update-key` first tests `current_password` from stdin against the requested device (so an invalid password is reported before a missing `nas.key`), then obtains the replacement NAS credential by decrypting `nas.key` in process.

For an apply with `--target external` or `--target both`, `create-key` exports the new NAS credential in process through a locked, one-operation tmpfs exchange. It locks the skeleton-key file, creates the exchange directory with mode `0700`, mounts tmpfs, exports and reads the key, clears and unlinks the export, unmounts and removes the directory, then releases the lock. No exchange is created for a planned request, and this export does not launch the delayed-cleanup child.

`admin-password` compares `old_password` in process with the service-suite credential, then re-encrypts the service records without changing their contents and rewrites `service_suite.key`. It updates only the Unix `owner` password and, when `smbpasswd` exists, the Samba `owner` password. Planned and apply receipts include an ordered, secret-free `details.steps` list naming each rewrapped service (never its value), the suite rewrite, owner password action, Samba presence/result, eligible service restarts or rooted-isolation skips, and rollback outcomes. If `chpasswd` fails, original encrypted key bytes are restored from in-memory buffers; incomplete rollback is reported. Restart failures for `ssh.service`, `sshd.service`, or `smbd.service` are reported but are not password-update failures. Root credentials, PINs, PAM files, and human identity keys are outside this operation.

## Scratch root

For the device and account commands above, `KEYMAN_ROOT` must be an existing canonical absolute directory other than `/`. Logical `/dev/...` arguments must resolve to block devices under that root's `dev` directory. Rooted `admin-password` needs an `owner` account in the scratch passwd and shadow files. When `smbpasswd` is available, it also requires a regular `etc/samba/smb.conf` under the scratch root whose passdb storage points into the same tree. Service restarts report `skipped_rooted_isolation`.

Use dedicated scratch block devices, not host devices or live vault/NAS mounts. Do not put credentials in source-control examples, command arguments, receipts, or logs.

Planned requests inspect actual credentials and slot metadata but perform no writes, including no native `newkey`, LUKS changes, or exchange lifecycle. They create no delayed cleanup process. Apply receipts remain truthful about partial state rather than implying rollback where none occurred.
