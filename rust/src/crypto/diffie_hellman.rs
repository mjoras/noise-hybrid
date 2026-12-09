use alloc::vec::Vec;

use zeroize::Zeroizing;

use super::RandomSource;
use crate::Error;

/// A key pair of a single algorithm, in its raw encoding.
///
/// The private key is erased from memory when the pair is dropped.
pub struct RawKeyPair {
    pub public_key: Vec<u8>,
    pub private_key: Zeroizing<Vec<u8>>,
}

/// A Diffie-Hellman function, with public keys in their wire encoding.
pub trait DiffieHellman: Send + Sync {
    /// The function's name in a Noise protocol name.
    fn name(&self) -> &'static str;

    fn public_key_length(&self) -> usize;

    fn private_key_length(&self) -> usize;

    fn generate_key_pair(&self, random: &mut dyn RandomSource) -> RawKeyPair;

    /// The shared secret, erased from memory when it is dropped.
    ///
    /// Fails with [`Error::InvalidKey`] if either key is malformed or the
    /// shared secret is all zeros.
    fn agree(&self, private_key: &[u8], public_key: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error>;
}
