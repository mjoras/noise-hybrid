//! Replays the transcripts in vectors/vectors.json, which come from a
//! reference script that shares no code with this library.

mod support;

use std::collections::HashMap;

use noise_hybrid::{
    Action, CipherStatePair, HandshakePattern, HandshakeState, NoiseKeyPair, NoiseProtocol, Role,
};
use serde_json::Value;
use support::{bytes, read_vectors, ScriptedRandom};

const SUITES: [&str; 6] = [
    "MLKEM768+448_AESGCM_SHA512",
    "MLKEM768+P384_AESGCM_SHA512",
    "MLKEM768+P521_AESGCM_SHA512",
    "MLKEM1024+448_AESGCM_SHA512",
    "MLKEM1024+P384_AESGCM_SHA512",
    "MLKEM1024+P521_AESGCM_SHA512",
];

#[test]
fn reproduces_reference_transcripts() {
    let vectors = read_vectors("vectors.json");
    assert_eq!(vectors.len(), SUITES.len() * HandshakePattern::ALL.len());

    for suite in SUITES {
        assert_eq!(
            vectors.iter().filter(|vector| uses(vector, suite)).count(),
            HandshakePattern::ALL.len(),
            "{suite}"
        );
    }

    for vector in &vectors {
        reproduce(vector);
    }
}

/// Whether a vector is for a protocol with the given algorithms.
fn uses(vector: &Value, suite: &str) -> bool {
    let name = vector["protocol_name"].as_str().unwrap();

    name.ends_with(&format!("_{suite}"))
}

/// Each vector is replayed with the algorithms its protocol name calls for.
fn reproduce(vector: &Value) {
    let name = vector["protocol_name"].as_str().unwrap();
    let protocol = NoiseProtocol::for_name(name).unwrap();
    let statics = create_statics(vector, &protocol);
    let randoms = create_randoms(vector);
    let mut handshakes = create_handshakes(vector, &protocol, &statics, &randoms);
    let mut ciphers: HashMap<Role, CipherStatePair> = HashMap::new();

    for message in vector["handshake"].as_array().unwrap() {
        let sender = role_of(&message["sender"]);
        let payload = bytes(&message["payload"]);
        let written = handshakes
            .get_mut(&sender)
            .unwrap()
            .write_message(&payload)
            .unwrap();

        assert_eq!(
            hex::encode(&written),
            message["message"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            handshakes
                .get_mut(&sender.peer())
                .unwrap()
                .read_message(&written)
                .unwrap(),
            payload,
            "{name}"
        );
    }

    for role in Role::ALL {
        let handshake = handshakes.get_mut(&role).unwrap();

        assert_eq!(handshake.action(), Action::Split);
        assert_eq!(
            hex::encode(handshake.handshake_hash().unwrap()),
            vector["handshake_hash"].as_str().unwrap(),
            "{name}"
        );
        assert!(randoms[&role].is_exhausted(), "{name}");

        ciphers.insert(role, handshake.split().unwrap());
    }

    for message in vector["transport"].as_array().unwrap() {
        let sender = role_of(&message["sender"]);
        let payload = bytes(&message["payload"]);
        let encrypted = ciphers
            .get_mut(&sender)
            .unwrap()
            .sender()
            .encrypt_with_ad(b"", &payload)
            .unwrap();

        assert_eq!(
            hex::encode(&encrypted),
            message["message"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            ciphers
                .get_mut(&sender.peer())
                .unwrap()
                .receiver()
                .decrypt_with_ad(b"", &encrypted)
                .unwrap(),
            payload,
            "{name}"
        );
    }
}

fn create_statics(vector: &Value, protocol: &NoiseProtocol) -> HashMap<Role, NoiseKeyPair> {
    let pattern = protocol.pattern();
    let mut statics = HashMap::new();

    for role in Role::ALL
        .into_iter()
        .filter(|role| pattern.has_static(*role))
    {
        let key = &party_of(vector, role)["static"];
        let mut random = ScriptedRandom::new(&key_randomness(key));
        let key_pair = protocol.generate_static_key_pair(&mut random);

        assert_eq!(
            hex::encode(key_pair.public_key().serialize()),
            key["public"].as_str().unwrap()
        );
        assert!(random.is_exhausted());
        statics.insert(role, key_pair);
    }

    statics
}

/// A party draws randomness for its ephemeral key if it has one, then for
/// each encapsulation in turn.
fn create_randoms(vector: &Value) -> HashMap<Role, ScriptedRandom> {
    Role::ALL
        .into_iter()
        .map(|role| {
            let party = party_of(vector, role);
            let ephemeral = party.get("ephemeral").map(key_randomness);
            let encapsulations = party["encapsulations"]
                .as_array()
                .unwrap()
                .iter()
                .map(encapsulation_randomness);
            let script: Vec<Vec<u8>> = ephemeral
                .into_iter()
                .chain(encapsulations)
                .flatten()
                .collect();

            (role, ScriptedRandom::new(&script))
        })
        .collect()
}

/// A key pair takes the ML-KEM key generation seed, then the Diffie-Hellman
/// private key.
fn key_randomness(key: &Value) -> Vec<Vec<u8>> {
    vec![bytes(&key["kem_seed"]), bytes(&key["dh_private"])]
}

/// An encapsulation takes the ML-KEM randomness, then the private key of the
/// fresh Diffie-Hellman pair.
fn encapsulation_randomness(encapsulation: &Value) -> Vec<Vec<u8>> {
    vec![
        bytes(&encapsulation["kem_random"]),
        bytes(&encapsulation["dh_private"]),
    ]
}

fn create_handshakes(
    vector: &Value,
    protocol: &NoiseProtocol,
    statics: &HashMap<Role, NoiseKeyPair>,
    randoms: &HashMap<Role, ScriptedRandom>,
) -> HashMap<Role, HandshakeState> {
    let pattern = protocol.pattern();

    Role::ALL
        .into_iter()
        .map(|role| {
            let mut builder = HandshakeState::builder(protocol, role)
                .prologue(&bytes(&vector["prologue"]))
                .random(randoms[&role].clone());

            if pattern.has_static(role) {
                builder = builder.local_static_key_pair(statics[&role].clone());
            }

            if pattern.is_static_known_in_advance(role.peer()) {
                builder = builder.remote_static_key(statics[&role.peer()].public_key().clone());
            }

            (role, builder.build().unwrap())
        })
        .collect()
}

fn party_of(vector: &Value, role: Role) -> &Value {
    match role {
        Role::Initiator => &vector["initiator"],
        Role::Responder => &vector["responder"],
    }
}

fn role_of(sender: &Value) -> Role {
    match sender.as_str().unwrap() {
        "initiator" => Role::Initiator,
        _ => Role::Responder,
    }
}
