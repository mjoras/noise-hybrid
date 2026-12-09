use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use zeroize::Zeroizing;

use super::{DiffieHellman, Encapsulation, KeyEncapsulation, RandomSource, RawKeyPair};
use crate::Error;

/// A Diffie-Hellman function used as a KEM.
///
/// A ciphertext is the public key of a key pair made for that one
/// encapsulation, and the shared secret is the Diffie-Hellman of that pair
/// with the recipient's.
#[derive(Clone)]
pub struct DiffieHellmanKeyEncapsulation {
    diffie_hellman: Arc<dyn DiffieHellman>,
}

impl DiffieHellmanKeyEncapsulation {
    pub fn new(diffie_hellman: Arc<dyn DiffieHellman>) -> Self {
        Self { diffie_hellman }
    }
}

impl KeyEncapsulation for DiffieHellmanKeyEncapsulation {
    fn name(&self) -> String {
        self.diffie_hellman.name().to_string()
    }

    fn public_key_length(&self) -> usize {
        self.diffie_hellman.public_key_length()
    }

    fn private_key_length(&self) -> usize {
        self.diffie_hellman.private_key_length()
    }

    fn ciphertext_length(&self) -> usize {
        self.diffie_hellman.public_key_length()
    }

    fn generate_key_pair(&self, random: &mut dyn RandomSource) -> RawKeyPair {
        self.diffie_hellman.generate_key_pair(random)
    }

    fn encapsulate(
        &self,
        public_key: &[u8],
        random: &mut dyn RandomSource,
    ) -> Result<Encapsulation, Error> {
        let fresh = self.diffie_hellman.generate_key_pair(random);
        let shared_secret = self.diffie_hellman.agree(&fresh.private_key, public_key)?;

        Ok(Encapsulation {
            ciphertext: fresh.public_key,
            shared_secret,
        })
    }

    fn decapsulate(
        &self,
        private_key: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        if ciphertext.len() != self.ciphertext_length() {
            return Err(Error::InvalidMessage(
                "Diffie-Hellman ciphertext has the wrong length",
            ));
        }

        self.diffie_hellman.agree(private_key, ciphertext)
    }
}
