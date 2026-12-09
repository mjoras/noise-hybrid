//! Project Wycheproof's ECDH vectors, which are built around the edge cases
//! of curve arithmetic and point decoding.

use std::path::Path;

use noise_hybrid::crypto::{DiffieHellman, P384DiffieHellman, P521DiffieHellman};
use noise_hybrid::Error;
use serde_json::Value;

struct Case {
    description: String,
    public_key: Vec<u8>,
    private_key: Vec<u8>,
    shared: Vec<u8>,
    valid: bool,
}

fn read_cases(curve: &str, private_key_length: usize) -> Vec<Case> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors/wycheproof")
        .join(format!("ecdh_{curve}_ecpoint_test.json"));
    let contents = std::fs::read_to_string(path).expect("vector file is readable");
    let document: Value = serde_json::from_str(&contents).expect("vector file is JSON");

    document["testGroups"]
        .as_array()
        .expect("test groups")
        .iter()
        .flat_map(|group| group["tests"].as_array().expect("tests").clone())
        .map(|each| Case {
            description: format!("tcId {}: {}", each["tcId"], each["comment"]),
            public_key: bytes(&each["public"]),
            private_key: scalar_of(&bytes(&each["private"]), private_key_length),
            shared: bytes(&each["shared"]),
            valid: each["result"] == "valid",
        })
        .collect()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("hex string")).expect("valid hex")
}

/// Wycheproof writes a private key as a number, with or without leading
/// zeros.
fn scalar_of(number: &[u8], length: usize) -> Vec<u8> {
    let digits: Vec<u8> = number.iter().copied().skip_while(|&b| b == 0).collect();
    let mut scalar = vec![0u8; length - digits.len()];
    scalar.extend(digits);

    scalar
}

/// A compressed point is acceptable to Wycheproof but not to this protocol,
/// so only uncompressed points count as valid.
fn check(curve: &str, diffie_hellman: &dyn DiffieHellman) {
    let cases = read_cases(curve, diffie_hellman.private_key_length());
    let (agreements, rejections): (Vec<&Case>, Vec<&Case>) = cases.iter().partition(|each| {
        each.valid && each.public_key.len() == diffie_hellman.public_key_length()
    });

    assert!(agreements.len() > 500);
    assert!(rejections.len() > 15);
    assert!(agreements.iter().filter(|each| each.shared[0] == 0).count() > 20);

    for each in agreements {
        let secret = diffie_hellman
            .agree(&each.private_key, &each.public_key)
            .unwrap_or_else(|_| panic!("{} was rejected", each.description));

        assert_eq!(*secret, each.shared, "{}", each.description);
    }

    for each in rejections {
        assert!(
            matches!(
                diffie_hellman.agree(&each.private_key, &each.public_key),
                Err(Error::InvalidKey(_))
            ),
            "{} was accepted",
            each.description
        );
    }
}

#[test]
fn p384_passes_wycheproof() {
    check("secp384r1", &P384DiffieHellman);
}

#[test]
fn p521_passes_wycheproof() {
    check("secp521r1", &P521DiffieHellman);
}
