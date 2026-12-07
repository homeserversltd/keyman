# Keyman Python commands

Use the repository's top-level `index.py` for these commands:

- `python3 index.py plan` prints a redacted JSON plan without applying the
  listed operations.
- `python3 index.py rotate` requests local service-suite rotation, which
  re-encrypts existing service records. It can also change the selected local
  account password when requested. Use `rotate --dry-run` to preview the plan.
  To supply the current and new suite passwords, use the corresponding
  `--current-service-suite-secret-file` and `--new-service-suite-secret-file`
  options with protected files. Python passes the suite passwords to
  `keyman rotate-suite --stdin`, not as command arguments.
- `python3 index.py mgla` provides `keygen SERVICE`, `keyline SERVICE`,
  `sign SERVICE`, and `succeed OLD NEW`. `keygen` requires a terminal and
  refuses to overwrite an existing credential. `keyline` prints the public
  key line, `sign` reads one exact MGLA1 body from standard input, and
  `succeed` signs a succession record with the old key. These commands use a
  mounted exchange tmpfs and the native `keyman` executable. Python's MGLA
  interface does not provide the Rust CLI's `verify` or `license` verbs.

## Scratch root

Set `KEYMAN_ROOT` to an existing canonical absolute directory other than `/`.
Keyman paths, including `root/key`, `vault/.keys`, and `mnt/keyexchange`, then
resolve beneath that directory. An invalid root or an incompatible Keyman path
override is refused rather than falling back to the normal paths. The MGLA
exchange must still be a mounted tmpfs. `KEYMAN_ROOT` redirects Keyman paths;
it does not isolate a requested local account password change.
