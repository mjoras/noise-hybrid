mod support;

use noise_hybrid::crypto::{CipherSuite, DiffieHellman, P384DiffieHellman};
use noise_hybrid::{Action, Error, HandshakeState, NoiseProtocol, Role, SystemRandom};
use support::{bytes_of, ScriptedRandom, PAYLOAD};

const ORDER: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
const ML_KEM_LENGTH: usize = 1568;
const PRIVATE_KEY_LENGTH: usize = 48;
const PUBLIC_KEY_LENGTH: usize = 97;

fn assert_rejects(private_key: &[u8], public_key: &[u8]) {
    assert!(matches!(
        P384DiffieHellman.agree(private_key, public_key),
        Err(Error::InvalidKey(_))
    ));
}

#[test]
fn agrees_on_a_48_byte_secret() {
    let alice = P384DiffieHellman.generate_key_pair(&mut SystemRandom);
    let bob = P384DiffieHellman.generate_key_pair(&mut SystemRandom);

    let secret = P384DiffieHellman
        .agree(&alice.private_key, &bob.public_key)
        .unwrap();

    assert_eq!(secret.len(), 48);
    assert_eq!(
        P384DiffieHellman
            .agree(&bob.private_key, &alice.public_key)
            .unwrap(),
        secret
    );
}

#[test]
fn encodes_a_public_key_as_an_uncompressed_point() {
    let key_pair = P384DiffieHellman.generate_key_pair(&mut SystemRandom);

    assert_eq!(key_pair.public_key.len(), PUBLIC_KEY_LENGTH);
    assert_eq!(key_pair.public_key[0], 0x04);
    assert_eq!(key_pair.private_key.len(), PRIVATE_KEY_LENGTH);
    assert_eq!(P384DiffieHellman.public_key_length(), PUBLIC_KEY_LENGTH);
    assert_eq!(P384DiffieHellman.private_key_length(), PRIVATE_KEY_LENGTH);
    assert_eq!(P384DiffieHellman.name(), "P384");
}

#[test]
fn keeps_every_bit_when_drawing_a_private_key() {
    let drawn = format!("ff{}05", "00".repeat(46));
    let mut random = ScriptedRandom::new(&[bytes_of(&drawn)]);
    let key_pair = P384DiffieHellman.generate_key_pair(&mut random);

    assert_eq!(hex::encode(&*key_pair.private_key), drawn);
    assert!(random.is_exhausted());
}

#[test]
fn draws_again_when_a_private_key_is_zero_or_not_below_the_order() {
    let one = format!("{}01", "00".repeat(47));
    let mut random = ScriptedRandom::new(&[
        bytes_of(&"00".repeat(48)),
        bytes_of(ORDER),
        bytes_of(&"ff".repeat(48)),
        bytes_of(&one),
    ]);
    let key_pair = P384DiffieHellman.generate_key_pair(&mut random);

    assert_eq!(hex::encode(&*key_pair.private_key), one);
    assert!(random.is_exhausted());
}

#[test]
fn passes_a_valid_private_key_through_unchanged() {
    let drawn = P384DiffieHellman.generate_key_pair(&mut SystemRandom);
    let mut random = ScriptedRandom::new(&[drawn.private_key.to_vec()]);
    let replayed = P384DiffieHellman.generate_key_pair(&mut random);

    assert_eq!(replayed.private_key, drawn.private_key);
    assert_eq!(replayed.public_key, drawn.public_key);
    assert!(random.is_exhausted());
}

#[test]
fn rejects_a_point_that_is_not_on_the_curve() {
    let key_pair = P384DiffieHellman.generate_key_pair(&mut SystemRandom);
    let mut public_key = P384DiffieHellman
        .generate_key_pair(&mut SystemRandom)
        .public_key;

    public_key[PUBLIC_KEY_LENGTH - 1] ^= 0x01;

    assert_rejects(&key_pair.private_key, &public_key);
}

#[test]
fn rejects_a_coordinate_that_is_not_below_the_field_prime() {
    let key_pair = P384DiffieHellman.generate_key_pair(&mut SystemRandom);
    let public_key = bytes_of(&format!("04{}", "ff".repeat(96)));

    assert_rejects(&key_pair.private_key, &public_key);
}

#[test]
fn rejects_a_compressed_point() {
    let key_pair = P384DiffieHellman.generate_key_pair(&mut SystemRandom);
    let public_key = P384DiffieHellman
        .generate_key_pair(&mut SystemRandom)
        .public_key;

    let sign = 0x02 + (public_key[PUBLIC_KEY_LENGTH - 1] & 0x01);
    let compressed = [&[sign], &public_key[1..49]].concat();
    let padded = [compressed.as_slice(), &[0; 48]].concat();

    assert_eq!(padded.len(), PUBLIC_KEY_LENGTH);
    assert_rejects(&key_pair.private_key, &compressed);
    assert_rejects(&key_pair.private_key, &padded);
}

#[test]
fn rejects_a_public_key_of_the_wrong_length() {
    let key_pair = P384DiffieHellman.generate_key_pair(&mut SystemRandom);
    let longer = [key_pair.public_key.as_slice(), &[0]].concat();

    assert_rejects(&key_pair.private_key, &key_pair.public_key[..96]);
    assert_rejects(&key_pair.private_key, &longer);
    assert_rejects(&key_pair.private_key, &[0x00]);
    assert_rejects(&key_pair.private_key, &[]);
}

#[test]
fn rejects_a_private_key_that_is_not_a_valid_scalar() {
    let key_pair = P384DiffieHellman.generate_key_pair(&mut SystemRandom);

    assert_rejects(&key_pair.private_key[1..], &key_pair.public_key);
    assert_rejects(&[0; PRIVATE_KEY_LENGTH], &key_pair.public_key);
    assert_rejects(&bytes_of(ORDER), &key_pair.public_key);
}

#[test]
fn names_its_suite() {
    let suite = CipherSuite::for_name("MLKEM1024+P384_AESGCM_SHA512").unwrap();

    assert_eq!(suite.name(), "MLKEM1024+P384_AESGCM_SHA512");
    assert_eq!(suite.public_key_length(), ML_KEM_LENGTH + PUBLIC_KEY_LENGTH);

    for name in [
        "MLKEM1024+p384_AESGCM_SHA512",
        "MLKEM1024+P256_AESGCM_SHA512",
        "P384_AESGCM_SHA512",
    ] {
        assert!(
            matches!(
                CipherSuite::for_name(name),
                Err(Error::UnsupportedProtocol(_))
            ),
            "{name}"
        );
    }
}

#[test]
fn fails_a_handshake_whose_ephemeral_key_is_not_on_the_curve() {
    let protocol = NoiseProtocol::for_name("Noise_NNmlkem_MLKEM1024+P384_AESGCM_SHA512").unwrap();
    let mut initiator = HandshakeState::builder(&protocol, Role::Initiator)
        .build()
        .unwrap();
    let mut responder = HandshakeState::builder(&protocol, Role::Responder)
        .build()
        .unwrap();
    let mut message = initiator.write_message(PAYLOAD).unwrap();

    assert_eq!(message[ML_KEM_LENGTH], 0x04);
    message[ML_KEM_LENGTH + PUBLIC_KEY_LENGTH - 1] ^= 0x01;
    responder.read_message(&message).unwrap();

    assert!(matches!(
        responder.write_message(PAYLOAD),
        Err(Error::InvalidKey(_))
    ));
    assert_eq!(responder.action(), Action::Failed);
}
