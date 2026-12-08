#![allow(dead_code)]

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use noise_hybrid::crypto::{
    AesGcmCipher, CipherSuite, DiffieHellmanKeyEncapsulation, HybridKeyEncapsulation,
    MlKem1024KeyEncapsulation, Sha512Hash, X448DiffieHellman,
};
use noise_hybrid::{
    HandshakePattern, HandshakeState, NoiseKeyPair, NoiseProtocol, RandomSource, Role, SystemRandom,
};
use serde_json::Value;

pub const SUITE: &str = "MLKEM1024+448_AESGCM_SHA512";
pub const PAYLOAD: &[u8] = b"payload";

pub fn read_vectors(file: &str) -> Vec<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors")
        .join(file);
    let contents = std::fs::read_to_string(path).expect("vector file is readable");
    let document: Value = serde_json::from_str(&contents).expect("vector file is JSON");

    document["vectors"].as_array().expect("vectors").clone()
}

pub fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("hex string")).expect("valid hex")
}

pub fn bytes_of(hex: &str) -> Vec<u8> {
    hex::decode(hex).expect("valid hex")
}

/// ML-KEM-1024 followed by X448 used as a KEM.
pub fn key_encapsulation() -> HybridKeyEncapsulation {
    HybridKeyEncapsulation::new(
        Arc::new(MlKem1024KeyEncapsulation),
        Arc::new(DiffieHellmanKeyEncapsulation::new(Arc::new(
            X448DiffieHellman,
        ))),
    )
}

pub fn suite() -> CipherSuite {
    CipherSuite::new(
        Arc::new(key_encapsulation()),
        Arc::new(AesGcmCipher),
        Arc::new(Sha512Hash),
    )
}

/// A source of "randomness" that hands out a fixed script of bytes, so that
/// a handshake can be reproduced exactly. Clones share the same script.
#[derive(Clone)]
pub struct ScriptedRandom {
    script: Arc<Mutex<(Vec<u8>, usize)>>,
}

impl ScriptedRandom {
    pub fn new(parts: &[Vec<u8>]) -> Self {
        Self {
            script: Arc::new(Mutex::new((parts.concat(), 0))),
        }
    }

    pub fn is_exhausted(&self) -> bool {
        let script = self.script.lock().unwrap();
        script.1 == script.0.len()
    }
}

impl RandomSource for ScriptedRandom {
    fn fill(&mut self, bytes: &mut [u8]) {
        let mut script = self.script.lock().unwrap();
        let (start, end) = (script.1, script.1 + bytes.len());

        assert!(end <= script.0.len(), "script exhausted");

        bytes.copy_from_slice(&script.0[start..end]);
        script.1 = end;
    }
}

/// Both sides of a handshake, with whatever static keys the pattern calls for.
pub struct Parties {
    pub pattern: HandshakePattern,
    pub statics: HashMap<Role, NoiseKeyPair>,
    pub handshakes: HashMap<Role, HandshakeState>,
}

impl Parties {
    pub fn new(pattern: HandshakePattern) -> Self {
        let protocol = NoiseProtocol::new(pattern, suite());
        let statics: HashMap<Role, NoiseKeyPair> = Role::ALL
            .into_iter()
            .filter(|role| pattern.has_static(*role))
            .map(|role| (role, protocol.generate_static_key_pair(&mut SystemRandom)))
            .collect();

        let handshakes = Role::ALL
            .into_iter()
            .map(|role| {
                let mut builder = HandshakeState::builder(&protocol, role);

                if pattern.has_static(role) {
                    builder = builder.local_static_key_pair(statics[&role].clone());
                }

                if pattern.is_static_known_in_advance(role.peer()) {
                    builder = builder.remote_static_key(statics[&role.peer()].public_key().clone());
                }

                (role, builder.build().expect("valid configuration"))
            })
            .collect();

        Self {
            pattern,
            statics,
            handshakes,
        }
    }

    pub fn get(&mut self, role: Role) -> &mut HandshakeState {
        self.handshakes.get_mut(&role).unwrap()
    }

    pub fn run_handshake(&mut self) -> Result<(), noise_hybrid::Error> {
        let message = self.write_up_to(0)?;
        self.finish_from(0, &message)
    }

    /// Exchanges the messages before the target, then writes the target
    /// message without delivering it.
    pub fn write_up_to(&mut self, target: usize) -> Result<Vec<u8>, noise_hybrid::Error> {
        for index in 0..target {
            let message = self.write(index)?;
            self.deliver(index, &message)?;
        }

        self.write(target)
    }

    /// Delivers the target message, then exchanges the rest and sends a
    /// transport message each way.
    pub fn finish_from(
        &mut self,
        target: usize,
        message: &[u8],
    ) -> Result<(), noise_hybrid::Error> {
        self.deliver(target, message)?;

        for index in target + 1..self.pattern.messages().len() {
            let message = self.write(index)?;
            self.deliver(index, &message)?;
        }

        let mut initiator = self.get(Role::Initiator).split()?;
        let mut responder = self.get(Role::Responder).split()?;

        let to_responder = initiator.sender().encrypt_with_ad(b"", PAYLOAD)?;
        responder.receiver().decrypt_with_ad(b"", &to_responder)?;

        let to_initiator = responder.sender().encrypt_with_ad(b"", PAYLOAD)?;
        initiator.receiver().decrypt_with_ad(b"", &to_initiator)?;

        Ok(())
    }

    fn write(&mut self, index: usize) -> Result<Vec<u8>, noise_hybrid::Error> {
        let sender = self.pattern.messages()[index].sender();
        self.get(sender).write_message(PAYLOAD)
    }

    fn deliver(&mut self, index: usize, message: &[u8]) -> Result<(), noise_hybrid::Error> {
        let receiver = self.pattern.messages()[index].sender().peer();
        self.get(receiver).read_message(message).map(|_| ())
    }
}
