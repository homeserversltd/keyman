![Keyman — Zeroizing Credential Vault and Offline Ed25519 Signing](assets/hero.png)

# Keyman

**Zeroizing credential vault and offline Ed25519 signing for appliances you own.**

Keyman is the Rust secret-custody binary behind [HOMESERVER LLC](https://arpaservers.com) appliances (**HomeServer**, **HomeSI**, and **HomeTV**). Service credentials stay encrypted at rest in a two-tier AES-256-CBC hierarchy, leave only through an ephemeral `tmpfs` exchange under a file lock, and wipe every plaintext buffer on exit.

---

## How it works

![How Keyman Protects Secrets — Lock, Mount, Decrypt, Zeroize](assets/how-it-works.png)

- **Lock:** Serializes access with `flock` on `/root/key/skeleton.key`.
- **Mount:** Refuses to run without a real mounted `tmpfs` at `/mnt/keyexchange`.
- **Decrypt:** Exports one scoped mode-`0600` credential record and refuses to overwrite an existing artifact.
- **Zeroize:** Wipes plaintext buffers in memory on drop (including error paths) and removes the export.

### Credential hierarchy

- `/root/key/skeleton.key` — master secret protecting the service-suite key
- `/vault/.keys/service_suite.key` — encrypted suite key
- `/vault/.keys/<service>.key` — per-service username and password encrypted under the suite key

---

## Native Rust CLI

| Command | Behavior |
| --- | --- |
| `keyman newkey --stdin SERVICE` | Reads a bounded credential from stdin and writes an encrypted record (`--replace` to overwrite). |
| `keyman export --scoped SERVICE` | Exports one decrypted record to `/mnt/keyexchange/SERVICE` (`0600`) with caller-owned cleanup. |
| `keyman rotate-suite --stdin` | Verifies the current suite password and re-encrypts every service record in place. |
| `keyman keystartup --automated --keep-owner-password` | Creates missing skeleton, suite, and NAS keys and verifies encrypted records. |
| `keyman mgla <keygen\|keyline\|sign\|verify\|license\|succeed>` | Native Ed25519 signing, offline verification, drive-bound license derivation, and key succession without exporting private seeds. |

Set `KEYMAN_ROOT` to an existing canonical absolute directory other than `/` for isolated scratch runs. See [rust/README.md](rust/README.md) for the complete command and JSON receipt reference.

---

## Part of the Sovereign 3

Keyman is one piece of the [HOMESERVER LLC](https://arpaservers.com) Sovereign 3 appliance stack:

- **[Harmonia](https://github.com/homeserversltd/harmonia)** — Self-healing transactional Rust update engine
- **[Coronatio](https://github.com/homeserversltd/coronatio)** — Rust web crown for HomeServer
- **[Noesis](https://github.com/homeserversltd/noesis)** — Rust web face for HomeSI
- **[Caduceus](https://github.com/homeserversltd/caduceus)** — Single-door Rust control plane and CLI/HTTP API
- **[Rebis](https://github.com/homeserversltd/rebis)** — Zero-dependency Rust fail-closed network posture engine

## License

Licensed under the **GNU General Public License v3.0**. See [LICENSE](LICENSE).
