use alloc::boxed::Box;
use alloc::vec::Vec;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

use super::{AeadCipher, AeadKey};
use crate::Error;

const KEY_LENGTH: usize = 32;
const TAG_LENGTH: usize = 16;
const NONCE_LENGTH: usize = 12;

/// AES-256-GCM, as "AESGCM" in a Noise protocol name.
#[derive(Debug, Clone, Copy, Default)]
pub struct AesGcmCipher;

impl AeadCipher for AesGcmCipher {
    fn name(&self) -> &'static str {
        "AESGCM"
    }

    fn key_length(&self) -> usize {
        KEY_LENGTH
    }

    fn tag_length(&self) -> usize {
        TAG_LENGTH
    }

    fn create_key(&self, raw_key: &[u8]) -> Box<dyn AeadKey> {
        Box::new(AesGcmKey {
            cipher: Aes256Gcm::new_from_slice(raw_key).expect("key is 32 bytes"),
        })
    }
}

struct AesGcmKey {
    cipher: Aes256Gcm,
}

impl AesGcmKey {
    /// Four zero bytes followed by the nonce, big-endian.
    fn encode_nonce(nonce: u64) -> [u8; NONCE_LENGTH] {
        let mut encoded = [0u8; NONCE_LENGTH];
        encoded[4..].copy_from_slice(&nonce.to_be_bytes());

        encoded
    }
}

impl AeadKey for AesGcmKey {
    fn encrypt(&self, nonce: u64, associated_data: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let nonce = Self::encode_nonce(nonce);
        let payload = Payload {
            msg: plaintext,
            aad: associated_data,
        };

        self.cipher
            .encrypt(Nonce::from_slice(&nonce), payload)
            .expect("message is within the cipher's limits")
    }

    fn decrypt(
        &self,
        nonce: u64,
        associated_data: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let nonce = Self::encode_nonce(nonce);
        let payload = Payload {
            msg: ciphertext,
            aad: associated_data,
        };

        self.cipher
            .decrypt(Nonce::from_slice(&nonce), payload)
            .map_err(|_| Error::InvalidMessage("message does not authenticate"))
    }
}
