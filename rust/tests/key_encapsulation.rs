mod support;

use std::sync::Arc;

use noise_hybrid::crypto::{
    DiffieHellmanKeyEncapsulation, KeyEncapsulation, MlKem1024KeyEncapsulation, X448DiffieHellman,
};
use noise_hybrid::{Error, SystemRandom};
use support::key_encapsulation;

const ML_KEM_LENGTH: usize = 1568;
const X448_LENGTH: usize = 56;
const ML_KEM_PRIVATE_KEY_LENGTH: usize = 3168;

fn x448() -> DiffieHellmanKeyEncapsulation {
    DiffieHellmanKeyEncapsulation::new(Arc::new(X448DiffieHellman))
}

fn assert_agrees(kem: &dyn KeyEncapsulation) {
    let key_pair = kem.generate_key_pair(&mut SystemRandom);
    let encapsulation = kem
        .encapsulate(&key_pair.public_key, &mut SystemRandom)
        .unwrap();

    assert_eq!(key_pair.public_key.len(), kem.public_key_length());
    assert_eq!(key_pair.private_key.len(), kem.private_key_length());
    assert_eq!(encapsulation.ciphertext.len(), kem.ciphertext_length());
    assert_eq!(
        kem.decapsulate(&key_pair.private_key, &encapsulation.ciphertext)
            .unwrap(),
        encapsulation.shared_secret
    );
}

#[test]
fn agrees_on_shared_secret() {
    assert_agrees(&MlKem1024KeyEncapsulation);
    assert_agrees(&x448());
    assert_agrees(&key_encapsulation());
}

#[test]
fn names_hybrid_after_its_parts() {
    assert_eq!(MlKem1024KeyEncapsulation.name(), "MLKEM1024");
    assert_eq!(x448().name(), "448");
    assert_eq!(key_encapsulation().name(), "MLKEM1024+448");
}

#[test]
fn concatenates_parts_of_hybrid_values() {
    let kem = key_encapsulation();
    let key_pair = kem.generate_key_pair(&mut SystemRandom);
    let encapsulation = kem
        .encapsulate(&key_pair.public_key, &mut SystemRandom)
        .unwrap();

    let (ml_kem_key, x448_key) = key_pair.private_key.split_at(ML_KEM_PRIVATE_KEY_LENGTH);
    let (ml_kem_ciphertext, x448_ciphertext) = encapsulation.ciphertext.split_at(ML_KEM_LENGTH);
    let ml_kem_secret = MlKem1024KeyEncapsulation
        .decapsulate(ml_kem_key, ml_kem_ciphertext)
        .unwrap();
    let x448_secret = x448().decapsulate(x448_key, x448_ciphertext).unwrap();

    assert_eq!(kem.public_key_length(), ML_KEM_LENGTH + X448_LENGTH);
    assert_eq!(kem.ciphertext_length(), ML_KEM_LENGTH + X448_LENGTH);
    assert_eq!(
        *encapsulation.shared_secret,
        [ml_kem_secret.as_slice(), x448_secret.as_slice()].concat()
    );
    assert_eq!(encapsulation.shared_secret.len(), 32 + X448_LENGTH);
}

#[test]
fn rejects_all_zero_diffie_hellman_output() {
    let kem = x448();
    let key_pair = kem.generate_key_pair(&mut SystemRandom);

    assert!(matches!(
        kem.encapsulate(&[0; X448_LENGTH], &mut SystemRandom),
        Err(Error::InvalidKey(_))
    ));
    assert!(matches!(
        kem.decapsulate(&key_pair.private_key, &[0; X448_LENGTH]),
        Err(Error::InvalidKey(_))
    ));
}

#[test]
fn rejects_values_of_the_wrong_length() {
    let kem = key_encapsulation();
    let key_pair = kem.generate_key_pair(&mut SystemRandom);
    let encapsulation = kem
        .encapsulate(&key_pair.public_key, &mut SystemRandom)
        .unwrap();

    for length in [0, ML_KEM_LENGTH, ML_KEM_LENGTH + X448_LENGTH - 1] {
        assert!(matches!(
            kem.encapsulate(&key_pair.public_key[..length], &mut SystemRandom),
            Err(Error::InvalidKey(_))
        ));
        assert!(matches!(
            kem.decapsulate(&key_pair.private_key, &encapsulation.ciphertext[..length]),
            Err(Error::InvalidMessage(_))
        ));
    }
}
