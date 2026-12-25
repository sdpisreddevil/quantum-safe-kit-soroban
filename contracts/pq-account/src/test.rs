#![cfg(test)]
extern crate std;

use std::boxed::Box;

use ml_dsa::{ExpandedSigningKey, MlDsa65, MlDsa87};
use soroban_sdk::{
    testutils::{Address as _, Events as _},
    token::{StellarAssetClient, TokenClient},
    vec, Address, Bytes, BytesN, Env, Event as _, IntoVal,
};

use crate::{
    Error, Payment, PqAccount, PqAccountClient, PublicKey, AUTH_CONTEXT, MAX_NOTE_LEN,
    ROTATE_CONTEXT,
};

/// Test keys come from a fixed one-byte seed and are used nowhere else.
enum Signer {
    MlDsa65(Box<ExpandedSigningKey<MlDsa65>>),
    MlDsa87(Box<ExpandedSigningKey<MlDsa87>>),
}

impl Signer {
    fn ml_dsa_65(seed: u8) -> Self {
        Self::MlDsa65(Box::new(ExpandedSigningKey::from_seed(&[seed; 32].into())))
    }

    fn ml_dsa_87(seed: u8) -> Self {
        Self::MlDsa87(Box::new(ExpandedSigningKey::from_seed(&[seed; 32].into())))
    }

    fn public_key(&self, env: &Env) -> PublicKey {
        match self {
            Self::MlDsa65(key) => PublicKey::MlDsa65(BytesN::from_array(
                env,
                &key.verifying_key().encode().into(),
            )),
            Self::MlDsa87(key) => PublicKey::MlDsa87(BytesN::from_array(
                env,
                &key.verifying_key().encode().into(),
            )),
        }
    }

    fn sign(&self, env: &Env, message: &BytesN<32>, context: &[u8]) -> Bytes {
        let message = message.to_array();
        match self {
            Self::MlDsa65(key) => Bytes::from_slice(
                env,
                &key.sign_deterministic(&message, context).unwrap().encode(),
            ),
            Self::MlDsa87(key) => Bytes::from_slice(
                env,
                &key.sign_deterministic(&message, context).unwrap().encode(),
            ),
        }
    }
}

fn encryption_key(env: &Env, byte: u8) -> BytesN<1216> {
    BytesN::from_array(env, &[byte; 1216])
}

fn register<'a>(env: &Env, signing_key: PublicKey) -> PqAccountClient<'a> {
    let id = env.register(PqAccount, (signing_key, encryption_key(env, 1)));
    PqAccountClient::new(env, &id)
}

fn check_auth(env: &Env, account: &Address, payload: &BytesN<32>, signature: Bytes) -> bool {
    env.try_invoke_contract_check_auth::<Error>(
        account,
        payload,
        signature.into_val(env),
        &vec![env],
    )
    .is_ok()
}

/// Whether `signer` can authorise a fresh payload for the account.
fn can_sign(env: &Env, account: &Address, signer: &Signer) -> bool {
    let payload = BytesN::from_array(env, &[42; 32]);
    check_auth(
        env,
        account,
        &payload,
        signer.sign(env, &payload, AUTH_CONTEXT),
    )
}

fn rotate(env: &Env, account: &PqAccountClient, new: &Signer) {
    let key = new.public_key(env);
    let proof = new.sign(env, &account.rotation_message(&key), ROTATE_CONTEXT);
    env.mock_all_auths();
    account.rotate_key(&key, &proof);
}

#[test]
fn accepts_its_own_key_in_both_parameter_sets() {
    let env = Env::default();
    for signer in [Signer::ml_dsa_65(1), Signer::ml_dsa_87(1)] {
        let account = register(&env, signer.public_key(&env));
        assert!(can_sign(&env, &account.address, &signer));
    }
}

#[test]
fn rejects_wrong_key_payload_context_and_tampering() {
    let env = Env::default();
    let signer = Signer::ml_dsa_65(1);
    let account = register(&env, signer.public_key(&env));
    let payload = BytesN::from_array(&env, &[42; 32]);
    let other = BytesN::from_array(&env, &[43; 32]);
    let good = signer.sign(&env, &payload, AUTH_CONTEXT);

    assert!(check_auth(&env, &account.address, &payload, good.clone()));
    assert!(!can_sign(&env, &account.address, &Signer::ml_dsa_65(2)));
    assert!(!check_auth(&env, &account.address, &other, good.clone()));

    let wrong_context = signer.sign(&env, &payload, ROTATE_CONTEXT);
    assert!(!check_auth(&env, &account.address, &payload, wrong_context));

    let mut tampered = good.clone();
    tampered.set(100, tampered.get(100).unwrap() ^ 1);
    assert!(!check_auth(&env, &account.address, &payload, tampered));
}

#[test]
fn rejects_wrong_signature_length() {
    let env = Env::default();
    let account = register(&env, Signer::ml_dsa_65(1).public_key(&env));
    let result = env.try_invoke_contract_check_auth::<Error>(
        &account.address,
        &BytesN::from_array(&env, &[42; 32]),
        Bytes::from_slice(&env, &[0; 64]).into_val(&env),
        &vec![&env],
    );
    assert_eq!(result, Err(Ok(Error::BadSignatureLength)));
}

#[test]
fn rotation_moves_control_from_ml_dsa_65_to_87() {
    let env = Env::default();
    let old = Signer::ml_dsa_65(1);
    let new = Signer::ml_dsa_87(2);
    let account = register(&env, old.public_key(&env));

    rotate(&env, &account, &new);

    assert_eq!(account.signing_key(), new.public_key(&env));
    assert!(can_sign(&env, &account.address, &new));
    assert!(!can_sign(&env, &account.address, &old));
}

#[test]
fn a_replaced_key_is_rejected_within_the_same_parameter_set() {
    let env = Env::default();
    let old = Signer::ml_dsa_65(1);
    let new = Signer::ml_dsa_65(2);
    let account = register(&env, old.public_key(&env));

    rotate(&env, &account, &new);

    assert!(can_sign(&env, &account.address, &new));
    assert!(!can_sign(&env, &account.address, &old));
}

#[test]
fn rotation_needs_proof_from_the_new_key() {
    let env = Env::default();
    let old = Signer::ml_dsa_65(1);
    let new = Signer::ml_dsa_65(2);
    let account = register(&env, old.public_key(&env));
    let key = new.public_key(&env);
    let message = account.rotation_message(&key);
    env.mock_all_auths();

    for proof in [
        old.sign(&env, &message, ROTATE_CONTEXT),
        new.sign(&env, &message, AUTH_CONTEXT),
        Bytes::from_slice(&env, &[0; 64]),
    ] {
        assert!(account.try_rotate_key(&key, &proof).is_err());
    }
    assert_eq!(account.signing_key(), old.public_key(&env));
}

#[test]
fn rotation_needs_authorisation() {
    let env = Env::default();
    let old = Signer::ml_dsa_65(1);
    let new = Signer::ml_dsa_65(2);
    let account = register(&env, old.public_key(&env));
    let key = new.public_key(&env);
    let proof = new.sign(&env, &account.rotation_message(&key), ROTATE_CONTEXT);

    assert!(account.try_rotate_key(&key, &proof).is_err());
    assert_eq!(account.signing_key(), old.public_key(&env));
}

#[test]
fn rotation_proof_cannot_be_replayed() {
    let env = Env::default();
    let first = Signer::ml_dsa_65(1);
    let second = Signer::ml_dsa_65(2);
    let account = register(&env, first.public_key(&env));
    let other_account = register(&env, first.public_key(&env));
    let key = second.public_key(&env);
    let proof = second.sign(&env, &account.rotation_message(&key), ROTATE_CONTEXT);
    env.mock_all_auths();

    assert!(other_account.try_rotate_key(&key, &proof).is_err());
    account.rotate_key(&key, &proof);
    rotate(&env, &account, &first);
    assert!(account.try_rotate_key(&key, &proof).is_err());
}

#[test]
fn encryption_key_is_readable_and_only_the_account_changes_it() {
    let env = Env::default();
    let account = register(&env, Signer::ml_dsa_65(1).public_key(&env));
    assert_eq!(account.encryption_key(), encryption_key(&env, 1));

    assert!(account
        .try_set_encryption_key(&encryption_key(&env, 2))
        .is_err());

    env.mock_all_auths();
    account.set_encryption_key(&encryption_key(&env, 2));
    assert_eq!(account.encryption_key(), encryption_key(&env, 2));
}

/// Registers an account holding 1,000 units of a test token.
fn funded(env: &Env) -> (PqAccountClient<'_>, Address) {
    let account = register(env, Signer::ml_dsa_65(1).public_key(env));
    let token = env
        .register_stellar_asset_contract_v2(Address::generate(env))
        .address();
    env.mock_all_auths();
    StellarAssetClient::new(env, &token).mint(&account.address, &1_000);
    env.set_auths(&[]);
    (account, token)
}

#[test]
fn pay_moves_the_token_and_publishes_the_note() {
    let env = Env::default();
    let (account, token) = funded(&env);
    let to = Address::generate(&env);
    let note = Bytes::from_slice(&env, b"ciphertext");
    env.mock_all_auths();

    account.pay(&token, &to, &100, &note);

    let event = Payment {
        to: to.clone(),
        token: token.clone(),
        amount: 100,
        note,
    };
    assert_eq!(
        env.events().all().filter_by_contract(&account.address),
        std::vec![event.to_xdr(&env, &account.address)]
    );
    let balances = TokenClient::new(&env, &token);
    assert_eq!(balances.balance(&account.address), 900);
    assert_eq!(balances.balance(&to), 100);
}

#[test]
fn pay_needs_authorisation() {
    let env = Env::default();
    let (account, token) = funded(&env);
    let to = Address::generate(&env);

    assert!(account
        .try_pay(&token, &to, &100, &Bytes::new(&env))
        .is_err());
    assert_eq!(TokenClient::new(&env, &token).balance(&to), 0);
}

#[test]
fn pay_refuses_an_oversized_note() {
    let env = Env::default();
    let (account, token) = funded(&env);
    let note = Bytes::from_slice(&env, &std::vec![0; MAX_NOTE_LEN as usize + 1]);
    env.mock_all_auths();

    let result = account.try_pay(&token, &Address::generate(&env), &100, &note);

    assert_eq!(result, Err(Ok(Error::NoteTooLong)));
}

/// Signatures made by `scripts/make-fixtures.ts` with @noble/post-quantum.
#[test]
fn accepts_signatures_made_in_javascript() {
    macro_rules! fixture {
        ($name:literal, $variant:ident) => {{
            let env = Env::default();
            let key = include_bytes!(concat!("../../../test/fixtures/", $name, ".pk"));
            let message = include_bytes!(concat!("../../../test/fixtures/", $name, ".msg"));
            let signature = include_bytes!(concat!("../../../test/fixtures/", $name, ".sig"));
            let account = register(&env, PublicKey::$variant(BytesN::from_array(&env, key)));
            assert!(check_auth(
                &env,
                &account.address,
                &BytesN::from_array(&env, message),
                Bytes::from_slice(&env, signature),
            ));
        }};
    }
    fixture!("ml-dsa-65", MlDsa65);
    fixture!("ml-dsa-87", MlDsa87);
}
