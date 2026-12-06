use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::crypto::{AeadCipher, AeadKey};
use crate::{Error, MAX_MESSAGE_LENGTH};

const RESERVED_NONCE: u64 = u64::MAX;

/// One direction of an encrypted channel: a key and the count of messages
/// encrypted under it.
///
/// Messages must be decrypted in the order they were encrypted.
pub struct CipherState {
    key: Box<dyn AeadKey>,
    tag_length: usize,
    nonce: u64,
}

impl CipherState {
    pub fn new(cipher: &dyn AeadCipher, key: &[u8]) -> Self {
        Self {
            key: cipher.create_key(key),
            tag_length: cipher.tag_length(),
            nonce: 0,
        }
    }

    /// Encrypts a message, authenticating the associated data with it. The
    /// ciphertext is longer than the plaintext by the cipher's tag.
    pub fn encrypt_with_ad(
        &mut self,
        associated_data: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if plaintext.len() + self.tag_length > MAX_MESSAGE_LENGTH {
            return Err(Error::MessageTooLong);
        }

        let ciphertext = self
            .key
            .encrypt(self.next_nonce()?, associated_data, plaintext);
        self.nonce += 1;

        Ok(ciphertext)
    }

    /// Decrypts a message, failing with [`Error::InvalidMessage`] if it does
    /// not authenticate.
    ///
    /// A message that fails to decrypt does not count: the next message is
    /// decrypted with the same nonce.
    pub fn decrypt_with_ad(
        &mut self,
        associated_data: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if ciphertext.len() > MAX_MESSAGE_LENGTH {
            return Err(Error::InvalidMessage("ciphertext too long"));
        }

        let plaintext = self
            .key
            .decrypt(self.next_nonce()?, associated_data, ciphertext)?;
        self.nonce += 1;

        Ok(plaintext)
    }

    fn next_nonce(&self) -> Result<u64, Error> {
        if self.nonce == RESERVED_NONCE {
            return Err(Error::NoncesExhausted);
        }

        Ok(self.nonce)
    }
}
