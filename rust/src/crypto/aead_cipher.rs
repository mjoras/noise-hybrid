use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::Error;

/// An AEAD cipher keyed by a Noise 64-bit nonce.
pub trait AeadCipher: Send + Sync {
    /// The cipher's name in a Noise protocol name.
    fn name(&self) -> &'static str;

    fn key_length(&self) -> usize;

    fn tag_length(&self) -> usize;

    /// Prepares a key of [`key_length`](Self::key_length) bytes for use.
    fn create_key(&self, raw_key: &[u8]) -> Box<dyn AeadKey>;
}

/// A key that has been prepared for use with its cipher.
///
/// A key is dropped when the handshake or channel that holds it is done
/// with it, and should erase itself from memory then.
pub trait AeadKey: Send {
    fn encrypt(&self, nonce: u64, associated_data: &[u8], plaintext: &[u8]) -> Vec<u8>;

    /// Fails with [`Error::InvalidMessage`] if the ciphertext does not
    /// authenticate.
    fn decrypt(
        &self,
        nonce: u64,
        associated_data: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Error>;
}
