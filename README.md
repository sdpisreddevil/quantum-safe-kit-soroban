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

Stellar accounts sign with Ed25519, and data that apps encrypt and publish on-chain is often protected by X25519. A large quantum computer would break both: it could forge an account's signature, and it could read any encrypted note recorded from the chain today.

Protocol 30 added ML-DSA verification to Soroban. SDF's [quantum-readiness page](https://stellar.org/quantum-readiness) already lists three providers that support post-quantum signatures (Crossmint, Utila and Volta Circuit) and links to guides for adding ML-DSA signers to smart accounts. This kit is not a wallet product. It is a small open-source reference for an app team that wants to do the same in its own code: a minimal account contract, the measured cost of each ML-DSA parameter set, and an encryption library for the data the signature change does not protect.

## Why now

SDF plans post-quantum signers for every existing account in Q1 2027. Smart accounts can use ML-DSA today, and SDF tells wallets they can start there. Encryption has no date to wait for: a note encrypted with X25519 alone can be recorded now and decrypted later, whenever the account that sent it moves to a new signature.

## What it does

Two parts that work together or on their own.

- **Smart account.** A Soroban account contract whose auth check verifies an ML-DSA signature with the Protocol 30 host function, so the account is controlled by a post-quantum key. It uses ML-DSA-65, the minimum SDF recommends and the same NIST security category as ML-KEM-768. The public key and its parameter set live in contract storage, and a call that the current key authorises can rotate the key or move it to ML-DSA-87. Each user deploys their own instance. The contract has no admin and no upgrade function, so nobody but the key holder can act for the account or change its code.
- **Encryption library.** Built on [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/), an IETF draft that combines ML-KEM-768 and X25519, followed by AES-256-GCM. An attacker has to break both key exchanges to read a message. Both key pairs come from one 32-byte seed, and the library is checked against the X-Wing test vectors.

### The demo

A testnet payment from one ML-DSA account to another, with an encrypted note that only the recipient can open.

- **Finding the recipient's key.** Each account contract stores its owner's X-Wing public key (1,216 bytes) and returns it from a read call. The sender reads it from the recipient's account contract.
- **Carrying the note.** A Stellar memo holds at most 32 bytes, and the X-Wing ciphertext alone is 1,120 bytes. So the account contract has a payment call that makes the token transfer and publishes the ciphertext and the encrypted note as a contract event, in the same call.
- **Binding the note to the payment.** The sender, recipient, token and amount go into AES-256-GCM as associated data, and the recipient rebuilds them from the event. A note copied onto a different payment fails to decrypt. The sender's ML-DSA signature covers the whole call, note included, so whoever submits the transaction cannot swap the note.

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
- The ML-DSA key is a software key. We know of no released hardware wallet or passkey that signs with ML-DSA, so the demo keeps the seed in the browser, encrypted under a passphrase.
- There is no account recovery if the key is lost, and no upgrade path: a bug fix means deploying a new account and moving the funds.
- Only the note is encrypted. Sender, recipient, token and amount stay public.
- Notes are contract events, which RPC nodes keep for a limited window. A recipient who is offline for longer needs an indexer or an archive node.
- X-Wing is still an IETF draft. The library is pinned to the draft version whose test vectors it passes.
- The code has not had an external security review. Testnet only; do not use it with real funds.

## Tech stack

Soroban Rust SDK 30.0.0, Protocol 30 ML-DSA verification, TypeScript, X-Wing (ML-KEM-768 with X25519), AES-256-GCM.

## License

MIT. See [LICENSE](LICENSE).
