use alloc::string::String;
use alloc::vec::Vec;

use super::{RandomSource, RawKeyPair};
use crate::Error;

/// The result of encapsulating to a public key: a ciphertext for its owner,
/// and the secret the ciphertext carries.
pub struct Encapsulation {
    pub ciphertext: Vec<u8>,
    pub shared_secret: Vec<u8>,
}

/// A key encapsulation mechanism, with public keys and ciphertexts in their
/// wire encoding.
pub trait KeyEncapsulation: Send + Sync {
    /// The mechanism's name in a Noise protocol name.
    fn name(&self) -> String;

    fn public_key_length(&self) -> usize;

    fn private_key_length(&self) -> usize;

    fn ciphertext_length(&self) -> usize;

    fn generate_key_pair(&self, random: &mut dyn RandomSource) -> RawKeyPair;

    /// Fails with [`Error::InvalidKey`] if the public key is malformed or is
    /// one that must not be encapsulated to.
    fn encapsulate(
        &self,
        public_key: &[u8],
        random: &mut dyn RandomSource,
    ) -> Result<Encapsulation, Error>;

    /// Fails with [`Error::InvalidKey`] if the private key is malformed or
    /// the ciphertext is one that must not be decapsulated, and with
    /// [`Error::InvalidMessage`] if the ciphertext is the wrong length.
    fn decapsulate(&self, private_key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error>;
}
