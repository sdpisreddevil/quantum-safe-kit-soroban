//! A Soroban account controlled by an ML-DSA (FIPS 204) key.
//!
//! There is no admin and no upgrade function: only the stored key can act for
//! the account.
//!
//! `__check_auth` follows the `ml_dsa_account` example in
//! <https://github.com/stellar/soroban-examples> (Apache-2.0).
#![no_std]

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractevent, contractimpl, contracttype,
    crypto::Hash,
    token::TokenClient,
    xdr::ToXdr,
    Address, Bytes, BytesN, Env, Vec,
};

/// FIPS 204 context for authorising calls.
pub const AUTH_CONTEXT: &[u8] = b"qsk:auth:v1";
/// FIPS 204 context for proving that a new key is really held.
pub const ROTATE_CONTEXT: &[u8] = b"qsk:rotate:v1";
/// Largest encrypted note `pay` accepts, well under the event size limit.
pub const MAX_NOTE_LEN: u32 = 4096;

/// The account's signing key, tagged with its parameter set.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PublicKey {
    MlDsa65(BytesN<1952>),
    MlDsa87(BytesN<2592>),
}

#[contracttype]
enum DataKey {
    SigningKey,
    EncryptionKey,
    Rotations,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    BadSignatureLength = 1,
    NoteTooLong = 2,
}

/// A payment made by this account. The note is ciphertext the contract never reads.
#[contractevent]
pub struct Payment {
    #[topic]
    pub to: Address,
    pub token: Address,
    pub amount: i128,
    pub note: Bytes,
}

#[contract]
pub struct PqAccount;

#[contractimpl]
impl PqAccount {
    /// `encryption_key` is the owner's X-Wing public key, so senders can find it.
    pub fn __constructor(env: Env, signing_key: PublicKey, encryption_key: BytesN<1216>) {
        let storage = env.storage().instance();
        storage.set(&DataKey::SigningKey, &signing_key);
        storage.set(&DataKey::EncryptionKey, &encryption_key);
    }

    pub fn signing_key(env: Env) -> PublicKey {
        env.storage().instance().get(&DataKey::SigningKey).unwrap()
    }

    pub fn encryption_key(env: Env) -> BytesN<1216> {
        env.storage()
            .instance()
            .get(&DataKey::EncryptionKey)
            .unwrap()
    }

    pub fn set_encryption_key(env: Env, encryption_key: BytesN<1216>) {
        env.current_contract_address().require_auth();
        env.storage()
            .instance()
            .set(&DataKey::EncryptionKey, &encryption_key);
    }

    /// The 32 bytes a new key must sign before `rotate_key` accepts it. Binds
    /// the proof to this account and to the number of rotations so far.
    pub fn rotation_message(env: Env, new_key: PublicKey) -> BytesN<32> {
        let data = (env.current_contract_address(), rotations(&env), new_key).to_xdr(&env);
        env.crypto().sha256(&data).into()
    }

    /// Replaces the signing key. The current key authorises the call, and
    /// `proof` shows the new key can sign, so a wrong public key cannot lock
    /// the owner out.
    pub fn rotate_key(env: Env, new_key: PublicKey, proof: Bytes) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        let message = Self::rotation_message(env.clone(), new_key.clone());
        verify(&env, &new_key, &message.into(), &proof, ROTATE_CONTEXT)?;
        let storage = env.storage().instance();
        storage.set(&DataKey::Rotations, &(rotations(&env) + 1));
        storage.set(&DataKey::SigningKey, &new_key);
        Ok(())
    }

    /// Transfers a token from this account and publishes the encrypted note in
    /// the same call, so one signature covers both.
    pub fn pay(
        env: Env,
        token: Address,
        to: Address,
        amount: i128,
        note: Bytes,
    ) -> Result<(), Error> {
        let from = env.current_contract_address();
        from.require_auth();
        if note.len() > MAX_NOTE_LEN {
            return Err(Error::NoteTooLong);
        }
        TokenClient::new(&env, &token).transfer(&from, &to, &amount);
        Payment {
            to,
            token,
            amount,
            note,
        }
        .publish(&env);
        Ok(())
    }
}

#[contractimpl]
impl CustomAccountInterface for PqAccount {
    type Signature = Bytes;
    type Error = Error;

    #[allow(non_snake_case)]
    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: Self::Signature,
        _auth_contexts: Vec<Context>,
    ) -> Result<(), Self::Error> {
        let key = Self::signing_key(env.clone());
        let message = signature_payload.to_bytes().into();
        verify(&env, &key, &message, &signature, AUTH_CONTEXT)
    }
}

fn rotations(env: &Env) -> u32 {
    env.storage()
        .instance()
        .get(&DataKey::Rotations)
        .unwrap_or(0)
}

/// Traps in the host if the signature does not verify.
fn verify(
    env: &Env,
    key: &PublicKey,
    message: &Bytes,
    signature: &Bytes,
    context: &[u8],
) -> Result<(), Error> {
    let context = Bytes::from_slice(env, context);
    match key {
        PublicKey::MlDsa65(key) => {
            let signature = signature
                .try_into()
                .map_err(|_| Error::BadSignatureLength)?;
            env.crypto()
                .ml_dsa_65_verify(key, message, &signature, &context);
        }
        PublicKey::MlDsa87(key) => {
            let signature = signature
                .try_into()
                .map_err(|_| Error::BadSignatureLength)?;
            env.crypto()
                .ml_dsa_87_verify(key, message, &signature, &context);
        }
    }
    Ok(())
}

#[cfg(test)]
mod test;
