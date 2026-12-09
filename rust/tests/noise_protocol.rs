use noise_hybrid::{Error, HandshakePattern, NoiseProtocol, SystemRandom};

const NAME: &str = "Noise_NX1mlkem_MLKEM1024+448_AESGCM_SHA512";

#[test]
fn parses_its_own_name() {
    let protocol = NoiseProtocol::for_name(NAME).unwrap();

    assert_eq!(protocol.pattern(), HandshakePattern::NX1);
    assert_eq!(protocol.name(), NAME);
}

#[test]
fn parses_the_name_of_every_pattern() {
    for pattern in HandshakePattern::ALL {
        let separator = match pattern {
            HandshakePattern::KKnoss | HandshakePattern::IKnoss => "+",
            _ => "",
        };
        let name = format!("Noise_{pattern}{separator}mlkem_MLKEM1024+448_AESGCM_SHA512");
        let protocol = NoiseProtocol::for_name(&name).unwrap();

        assert_eq!(protocol.pattern(), pattern);
        assert_eq!(protocol.name(), name);
    }
}

#[test]
fn parses_the_name_of_every_pattern_with_a_nist_curve() {
    for suite in [
        "MLKEM1024+P384_AESGCM_SHA512",
        "MLKEM1024+P521_AESGCM_SHA512",
    ] {
        for pattern in HandshakePattern::ALL {
            let separator = match pattern {
                HandshakePattern::KKnoss | HandshakePattern::IKnoss => "+",
                _ => "",
            };
            let name = format!("Noise_{pattern}{separator}mlkem_{suite}");
            let protocol = NoiseProtocol::for_name(&name).unwrap();

            assert_eq!(protocol.pattern(), pattern);
            assert_eq!(protocol.name(), name);
            assert_eq!(protocol.suite().name(), suite);
        }
    }
}

#[test]
fn joins_a_second_modifier_with_a_plus_sign() {
    let name = "Noise_KKnoss+mlkem_MLKEM1024+448_AESGCM_SHA512";
    let protocol = NoiseProtocol::for_name(name).unwrap();

    assert_eq!(protocol.pattern(), HandshakePattern::KKnoss);
    assert_eq!(protocol.name(), name);
}

#[test]
fn rejects_unsupported_names() {
    let names = [
        "Noise_NX1_MLKEM1024+448_AESGCM_SHA512",
        "Noise_KKnoss_MLKEM1024+448_AESGCM_SHA512",
        "Noise_NX1+mlkem_MLKEM1024+448_AESGCM_SHA512",
        "Noise_KKnossmlkem_MLKEM1024+448_AESGCM_SHA512",
        "Noise_XXmlkem_MLKEM1024+448_AESGCM_SHA512",
        "Noise_KKmlkem_MLKEM1024+448_AESGCM_SHA512",
        "Noise_IKmlkem_MLKEM1024+448_AESGCM_SHA512",
        "Noise_NX1mlkem_448_AESGCM_SHA512",
        "Noise_NX1mlkem_MLKEM1024_AESGCM_SHA512",
        "Noise_NX1mlkem_448+MLKEM1024_AESGCM_SHA512",
        "Noise_NX1mlkem_MLKEM1024+25519_AESGCM_SHA512",
        "Noise_NX1mlkem_MLKEM512+448_AESGCM_SHA512",
        "Noise_NX1mlkem_MLKEM768_AESGCM_SHA512",
        "Noise_NX1mlkem_mlkem768+448_AESGCM_SHA512",
        "Noise_NX1mlkem_MLKEM768+MLKEM1024_AESGCM_SHA512",
        "Noise_NX1mlkem_MLKEM1024+p384_AESGCM_SHA512",
        "Noise_NX1mlkem_MLKEM1024+p521_AESGCM_SHA512",
        "Noise_NX1mlkem_P384_AESGCM_SHA512",
        "Noise_NX1mlkem_MLKEM1024+P256_AESGCM_SHA512",
        "Noise_NX1mlkem_P521_AESGCM_SHA512",
        "Noise_NX1mlkem_MLKEM1024+448+P521_AESGCM_SHA512",
        "Noise_NX1mlkem_MLKEM1024+448_ChaChaPoly_SHA512",
        "Noise_NX1mlkem_MLKEM1024+448_AESGCM_SHA256",
        "Noise_NX1_448_AESGCM_SHA512",
        "Noise_NX1mlkem",
        "NX1mlkem_MLKEM1024+448_AESGCM_SHA512",
        "noise_NX1mlkem_MLKEM1024+448_AESGCM_SHA512",
        "",
    ];

    for name in names {
        assert!(
            matches!(
                NoiseProtocol::for_name(name),
                Err(Error::UnsupportedProtocol(_))
            ),
            "{name}"
        );
    }
}

#[test]
fn serializes_static_public_keys() {
    let protocol = NoiseProtocol::for_name(NAME).unwrap();
    let key_pair = protocol.generate_static_key_pair(&mut SystemRandom);
    let serialized = key_pair.public_key().serialize();

    assert_eq!(serialized.len(), 1568 + 56);
    assert_eq!(
        &protocol.decode_static_public_key(&serialized).unwrap(),
        key_pair.public_key()
    );
    assert!(matches!(
        protocol.decode_static_public_key(&[0; 56]),
        Err(Error::InvalidKey(_))
    ));
}
