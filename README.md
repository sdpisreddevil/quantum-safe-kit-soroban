# Quantum-Safe Kit for Soroban

A Soroban smart account signed with ML-DSA, plus hybrid X25519 + ML-KEM-768 encryption for on-chain notes.

Built for [Stellar Hacks: Full Orbit](https://dorahacks.io/hackathon/stellar-hacks-full-orbit).

## Status

**Work in progress. Nothing in this repo runs yet.** This README describes what is being built during the hackathon and will be updated as each part lands.

| Part | State |
| --- | --- |
| ML-DSA smart account contract | Not started |
| Hybrid encryption library | Not started |
| Demo: payment with an encrypted note | Not started |
| Testnet contract IDs and transaction hashes | None yet |

## The problem

Stellar accounts sign with Ed25519, and data that apps encrypt and publish on-chain is usually protected by X25519. A large quantum computer would break both: it could forge an account's signature, and it could read any encrypted note recorded from the chain today. Protocol 30 added ML-DSA verification to Soroban, but there is no ready-made account or encryption kit that an app can pick up.

## What it does

Two parts that work together or on their own.

- **Smart account.** A Soroban account contract whose auth check verifies an ML-DSA signature with the Protocol 30 host function, so the account is controlled by a post-quantum key.
- **Encryption library.** Combines X25519 with ML-KEM-768 and encrypts with AES-GCM. An attacker has to break both key exchanges to read a message. The two key pairs are derived separately from one seed.

The demo sends a testnet payment from the ML-DSA account with an encrypted note that only the recipient can open.

## Who it is for

Wallets, payment apps and anchors on Stellar that need a migration path before Ed25519 is deprecated, and any Soroban team that publishes encrypted data on-chain.

## How to run

No runnable code yet. This section will hold the setup steps, the environment variables (no secrets) and the one command that starts the demo.

## Limits

- Covers Soroban smart accounts only. Classic Stellar accounts still sign with Ed25519.
- A classic account still submits the transaction and pays the fee.
- The library has not had an external security review. Do not use it with real funds.

## Tech stack

Soroban Rust SDK 30.0.0, Protocol 30 ML-DSA verification, TypeScript, ML-KEM-768, X25519, AES-GCM.

## License

MIT. See [LICENSE](LICENSE).
