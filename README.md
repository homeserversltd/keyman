![Keyman — Keep your passwords locked in your own house](assets/hero.png)

# Keyman

**Keep your passwords locked in your own house.** Keyman is the local credential vault built into every **Sovereign 3** appliance. Every password and API key stays encrypted on your box, gets handed to an app one at a time in memory when it asks, and gets wiped clean the second it is used — with zero cloud accounts and zero plaintext files left on disk.

## Why Keyman exists

Most self-hosted setups leave you with two bad choices: scatter plaintext passwords across config files on disk, or hand the keys to your house over to somebody else's cloud vault.

Keyman keeps it simple. Your secrets stay locked on your own hardware, each app only ever sees the key it needs, and nothing sits around in plain text once the handoff is done.

## How it works

![How Keyman keeps secrets safe: Lock, Ask, Hand Off, Wipe](assets/how-it-works.png)

1. **Lock** — Store every password and secret encrypted on your own box.
2. **Ask** — When a service needs a credential, it requests only its own key.
3. **Hand off** — Keyman passes the key in memory only, never writing plaintext to disk.
4. **Wipe** — The memory is erased the second the handoff finishes.

Keyman also handles offline **MGLA** signature verification so appliances can check signed releases with zero activation servers.

## Part of the Sovereign 3

Keyman is part of the **Sovereign 3** appliance suite from **HOMESERVER LLC**:

- **[Coronatio](https://github.com/HOMESERVERSLTD/coronatio)** — The Rust front-door portal for your house
- **[Harmonia](https://github.com/HOMESERVERSLTD/harmonia)** — Self-healing updates for appliances you own
- **[Caduceus](https://github.com/HOMESERVERSLTD/caduceus)** — One verified control plane across web, CLI, and desktop
- **[Noesis](https://github.com/HOMESERVERSLTD/noesis)** — Private AI workbench running on your own hardware
- **[Rebis](https://github.com/HOMESERVERSLTD/rebis)** — Fail-closed network posture for appliances on the road
- **[Documentation](https://github.com/HOMESERVERSLTD/documentation)** — Offline-first owner manual for every Sovereign 3 appliance

Learn more at **[arpaservers.com](https://arpaservers.com)**.

## License

Keyman is licensed under the **GNU General Public License v3.0**. See [LICENSE](LICENSE) for the full terms.
