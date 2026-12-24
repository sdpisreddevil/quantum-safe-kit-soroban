# Quantum-Safe Kit for Soroban

A Soroban smart account signed with ML-DSA, plus hybrid X25519 + ML-KEM-768 encryption for on-chain notes.

Built for [Stellar Hacks: Full Orbit](https://dorahacks.io/hackathon/stellar-hacks-full-orbit).

## Status

**Work in progress. Nothing in this repo runs yet.** This README describes what is being built during the hackathon and will be updated as each part lands.

| Part | State |
| --- | --- |
| ML-DSA smart account contract, with key rotation | Not started |
| Hybrid encryption library (X-Wing), with test vectors | Not started |
| Demo: payment with an encrypted note | Not started |
| ML-DSA measurements on Soroban | Not started |
| Testnet contract IDs and transaction hashes | None yet |

## The problem

Stellar accounts sign with Ed25519, and data that apps encrypt and publish on-chain is usually protected by X25519. A large quantum computer would break both: it could forge an account's signature, and it could read any encrypted note recorded from the chain today. Protocol 30 added ML-DSA verification to Soroban, but there is no ready-made account or encryption kit that an app can pick up.

## What it does

Two parts that work together or on their own.

- **Smart account.** A Soroban account contract whose auth check verifies an ML-DSA signature with the Protocol 30 host function, so the account is controlled by a post-quantum key. The public key lives in contract storage and can be rotated by a call that the current key authorises.
- **Encryption library.** Built on [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/), the published hybrid of ML-KEM-768 and X25519, followed by AES-256-GCM. An attacker has to break both key exchanges to read a message. Both key pairs come from one 32-byte seed, and the library is checked against the X-Wing test vectors.

The demo sends a testnet payment from the ML-DSA account with an encrypted note that only the recipient can open.

## Measurements

What each ML-DSA parameter set costs on Soroban. Key and signature sizes are from FIPS 204; the last two columns will be filled from testnet runs.

| Parameter set | Public key | Signature | CPU instructions per authorisation | Fee per authorisation |
| --- | --- | --- | --- | --- |
| ML-DSA-44 | 1,312 bytes | 2,420 bytes | Not measured yet | Not measured yet |
| ML-DSA-65 | 1,952 bytes | 3,309 bytes | Not measured yet | Not measured yet |
| ML-DSA-87 | 2,592 bytes | 4,627 bytes | Not measured yet | Not measured yet |

## Who it is for

Wallets, payment apps and anchors on Stellar that need a migration path before Ed25519 is deprecated, and any Soroban team that publishes encrypted data on-chain.

## How to run

No runnable code yet. This section will hold the setup steps, the environment variables (no secrets) and the one command that starts the demo.

## Limits

- Covers Soroban smart accounts only. Classic Stellar accounts still sign with Ed25519.
- A classic account still submits the transaction and pays the fee.
- The ML-DSA key is a software key. No hardware wallet or passkey signs ML-DSA today, so the demo keeps the seed in the browser, encrypted under a passphrase.
- There is no account recovery if the key is lost.
- The code has not had an external security review. Testnet only; do not use it with real funds.

## Tech stack

Soroban Rust SDK 30.0.0, Protocol 30 ML-DSA verification, TypeScript, X-Wing (ML-KEM-768 with X25519), AES-256-GCM.

## License

MIT. See [LICENSE](LICENSE).
