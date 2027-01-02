# Keyman Rust CLI

The Rust `keyman` command manages service credentials and encrypted-volume keys.
Use standard input for secrets rather than command arguments.

## Cooked schemas and Alkahest

`keyman schema [id|command]` inspects the embedded schemas; without an
argument it lists the index. `keyman alkahest` reads one `keyman.command.v1`
JSON envelope from stdin and returns a secret-free `keyman.receipt.v1` on
stdout. Supply secrets only in declared secret flags: their values and any
colliding envelope values are redacted, taking precedence over preserving
unknown fields. All twelve command seats use the canonical `keyman.receipt.v1`
shape: `envelope`, `observed`, `could_change_to`, `attempt`, and `final_receipt`,
with `first_missing_signal` on refusal and command-specific facts in `payload`.

## Native vault verbs

```text
keyman init-suite --stdin
keyman newkey --stdin SERVICE
keyman newkey --stdin SERVICE --replace
keyman export SERVICE
keyman delete SERVICE
keyman rotate-suite --stdin
```

Keyman reads and writes only V2 credential blobs, using Argon2id and AES-256-GCM.
`init-suite --stdin` creates the service-suite key using the same input format
as `newkey --stdin`, with `service_suite` as the username.

`newkey --stdin` accepts exactly `username="<user>"` LF
`password="<password>"` LF, including the final LF and with no trailing bytes.
Each value is nonempty and at most 511 bytes; NUL, CR, LF, and double quote
are refused. There are no escapes, normalization, extra fields, or trailing
bytes. Spaces, `$`, `!`, and Unicode are allowed within the byte limits, and
the accepted bytes are encrypted and exported unchanged. The bounded input
buffer is zeroized.

By default, the key is created exclusively with mode `0600`; an existing file
or symlink is refused. The explicit `--replace` form writes atomically and still
refuses symlinks. `newkey` writes directly to the vault without an exchange.

`export SERVICE` creates or reuses Keyman's exchange tmpfs and preserves an
existing regular service file. Each export resets the shared 15-second cleanup
window. In `KEYMAN_ROOT` scratch mode the exchange is a directory under that
root; no mount is attempted.

`rotate-suite --stdin` reads one bounded JSON object with `current_password`
and `new_password`. It validates and zeroizes the document, checks the current
suite password before mutation, and emits a secret-free native receipt.

`update-luks` and `update-transmission` accept requests only through a
`keyman.command.v1` envelope on `keyman alkahest` stdin.

## Device and account commands

```text
keyman key-status [--device /dev/path]
keyman create-key --target <vault|external|both> --strategy <safe_rotation|replace_primary|flexible_addition>
keyman update-key --device /dev/path --strategy <safe_rotation|replace_primary|flexible_addition>
keyman admin-password
keyman flip-breaker
```

`key-status` takes no secret input. The other commands in this section read exactly one JSON object from stdin, not passwords from command-line arguments. Inputs reject empty values, NUL, CR, newline, double quote, or values longer than 511 bytes to preserve Keyman’s existing quoted credential-file format. Unknown JSON fields are ignored and zeroized with the parsed document. The optional `planned` field defaults to false when absent or null; a non-boolean non-null value is refused. Illustrative payload shapes use placeholders only and are not runnable credentials:

```json
{"password":"<new password>","old_vault_password":"<current vault password>","old_device_passwords":{"/dev/nas-device":"<current drive password>"},"planned":true}
{"current_password":"<current password supplied through protected stdin>","planned":true}
{"old_password":"<old password supplied through protected stdin>","new_password":"<new password supplied through protected stdin>","planned":true}
{"owner_password":"<owner password supplied through protected stdin>","confirm_evict_factory_skeleton_key":true,"planned":true}
```

For `create-key`, send `old_vault_password` for `vault` or `both`, and `old_device_passwords` for `external` or `both`. Use each eligible mounted NAS drive's logical backing `/dev/...` path (the `device` in `key-status` for that drive) as its map key. Apply and planned requests verify the current passwords for all selected devices before any slot change or `nas.key` rewrite. A missing password refuses `keyman-current-password-required`; an invalid vault or drive password refuses `keyman-vault-password-invalid` or `keyman-device-password-invalid`, respectively. A missing or unaccepted password for a discovered drive names that drive in `details.device`.

Each Crown command emits one `keyman.receipt.v1` JSON object. Direct CLI receipts carry `planned` and `details` in `payload`; Alkahest receipts carry the Crown details directly in `payload`. `key-status` mount observations, when present, appear only in `observed.observations`. Read change state from `final_receipt.changed` and the first failure from `first_missing_signal`. Failures return nonzero and use the same receipt shape, with `secret_free: true` at the top level. Device operations report per-device plans, before/after slot state, partial changes, and the first failure signal. An incomplete NAS mount observation refuses create-key before any change. After verification, an external apply rewrites `nas.key` once, exports it once through the ephemeral exchange, and attempts each eligible device. Planned mode reports the NAS rewrite as planned and each device's exact plan without writing. A successful key-file rewrite is reported as `nas_key_rewritten: true` even if a later device fails, with `partial_success: true` when any device fails. `key-status` is read-only and leaves no disk receipt or status log.

## Slot rules

- Vault key changes require the dedicated key file to authenticate LUKS slot 1 before planning or changing any slots. They preserve slot 1 and verify it again after a change.
- `safe_rotation` uses slot 2 when slot 1 is occupied; otherwise it uses slot 1. On the vault, the required slot 1 credential means the operation targets slot 2.
- `replace_primary` sets the new credential in slot 0, verifies that exact slot opens with the new credential, then removes other enabled slots while preserving slot 1. If the current credential does not authenticate the target slot, replacement is a guarded kill-target/add-target sequence only when another enabled slot still accepts the current credential; otherwise it refuses without removing the target. It never removes the last usable credential during the transition.
- `flexible_addition` adds to the lowest free slot. If none is available, the receipt signal is `keyman-device-slots-full`.
- External-volume changes also preserve an occupied slot 1. `update-key` first tests `current_password` from stdin against the requested device (so an invalid password is reported before a missing `nas.key`), then obtains the replacement NAS credential by decrypting `nas.key` in process.

For an apply with `--target external` or `--target both`, `create-key` uses the same dedicated exchange lock and temporary exchange as `export`. It reads its own short-lived export and removes that file without disturbing other exchange files; the shared cleaner handles any active cleanup window. No exchange is created for a planned request.

`admin-password` compares `old_password` in process with the service-suite credential, then re-encrypts the service records without changing their contents and rewrites `service_suite.key`. It updates the Unix `owner` password and attempts to update the vault's LUKS2 slot 2 (`vault_slot2`), Sunshine credentials in `sunshine_state.json` when present, the Samba `owner` password when `smbpasswd` is available, and the `hermes-dashboard` password when supported. After a successful Sunshine or dashboard update on a live host, it attempts to restart `sunshine@screen.service` or `hermes-dashboard.service`, respectively. Planned and apply receipts include an ordered, secret-free `details.steps` list covering service rewraps, the suite rewrite, credential actions, eligible restarts or rooted-isolation skips, and rollback outcomes. If `chpasswd` fails, Keyman attempts to restore the original encrypted key bytes from in-memory buffers and reports any incomplete rollback. Restart failures are reported separately from credential-update failures. Root credentials, PINs, PAM files, and human identity keys are outside this operation.

## Scratch root

For the device and account commands above, `KEYMAN_ROOT` must be an existing canonical absolute directory other than `/`. Logical `/dev/...` arguments must resolve to block devices under that root's `dev` directory. Rooted `admin-password` needs an `owner` account in the scratch passwd and shadow files. When `smbpasswd` is available, it also requires a regular `etc/samba/smb.conf` under the scratch root whose passdb storage points into the same tree. Service restarts report `skipped_rooted_isolation`.

Use dedicated scratch block devices, not host devices or live vault/NAS mounts. Do not put credentials in source-control examples, command arguments, receipts, or logs.

Planned requests inspect actual credentials and slot metadata but perform no writes, including no native `newkey`, LUKS changes, or exchange lifecycle. They create no delayed cleanup process. Apply receipts remain truthful about partial state rather than implying rollback where none occurred.
