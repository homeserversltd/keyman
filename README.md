# Keyman

Keyman stores service credentials in an encrypted vault and provides a local CLI
for writing, exporting, and rotating them.

## Credential hierarchy

- `/root/key/skeleton.key` holds the master secret that protects the service-suite key.
- `/vault/.keys/service_suite.key` contains the encrypted suite secret.
- `/vault/.keys/<service>.key` stores one service's username and password,
  encrypted with the suite secret.

## Native Rust CLI

| Command | Behavior |
| --- | --- |
| `keyman keystartup --automated --keep-owner-password` | Creates missing skeleton, suite, and NAS keys and verifies the suite and NAS records. This form limits the operation to key handling. It requires root and explicit opt-in with `--automated`. |
| `keyman newkey --stdin SERVICE` | Reads a username and password from standard input and creates an encrypted service record. An existing record is refused unless you explicitly use `--replace`. |
| `keyman export --scoped SERVICE` | Writes the decrypted record to `/mnt/keyexchange/SERVICE`, refusing to overwrite an existing path. The caller removes that export; the scoped form does not start a cleanup timer. The older `keyman export SERVICE` form schedules cleanup. |
| `keyman rotate-suite --stdin` | Reads a JSON object with `current_password` and `new_password`, checks the current suite password, and re-encrypts the service records without changing their contents. |
| `keyman mgla` | Provides `keygen`, `keyline`, `sign`, `verify`, `license`, and `succeed` for Ed25519 keys, signed attestations, drive-bound licenses, and key succession. The native signer does not export private seeds. |

Both `newkey --stdin` and `export --scoped` require the exchange directory to be
an actual mounted tmpfs. See the [Rust CLI reference](rust/README.md) for exact
input formats and the vault and MGLA commands.

## Scratch root

Set `KEYMAN_ROOT` to an existing canonical absolute directory other than `/` to
resolve paths such as `root/key`, `vault/.keys`, and `mnt/keyexchange` under a
separate tree. Invalid roots are refused rather than falling back to the normal
paths. The scoped tmpfs requirement still applies. MGLA `verify` and `license`
do not use `KEYMAN_ROOT`.

## Compatibility

The legacy shell scripts and C helper are retained for compatibility. The
native commands above do not invoke them.
