use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use zeroize::Zeroizing;

use super::{Encapsulation, KeyEncapsulation, RandomSource, RawKeyPair};
use crate::Error;

/// Two KEMs combined into one, so that a shared secret is safe while either
/// of them is.
///
/// Every key, ciphertext and shared secret is the first KEM's value followed
/// by the second's, and randomness is drawn for the first KEM before the
/// second.
#[derive(Clone)]
pub struct HybridKeyEncapsulation {
    first: Arc<dyn KeyEncapsulation>,
    second: Arc<dyn KeyEncapsulation>,
}

impl HybridKeyEncapsulation {
    pub fn new(first: Arc<dyn KeyEncapsulation>, second: Arc<dyn KeyEncapsulation>) -> Self {
        Self { first, second }
    }

    /// The first KEM's part of a value and the second's.
    fn split(value: &[u8], first_length: usize, too_short: Error) -> Result<(&[u8], &[u8]), Error> {
        value.split_at_checked(first_length).ok_or(too_short)
    }
}

impl KeyEncapsulation for HybridKeyEncapsulation {
    fn name(&self) -> String {
        format!("{}+{}", self.first.name(), self.second.name())
    }

    fn public_key_length(&self) -> usize {
        self.first.public_key_length() + self.second.public_key_length()
    }

    fn private_key_length(&self) -> usize {
        self.first.private_key_length() + self.second.private_key_length()
    }

    fn ciphertext_length(&self) -> usize {
        self.first.ciphertext_length() + self.second.ciphertext_length()
    }

    fn generate_key_pair(&self, random: &mut dyn RandomSource) -> RawKeyPair {
        let first = self.first.generate_key_pair(random);
        let second = self.second.generate_key_pair(random);

        RawKeyPair {
            public_key: [first.public_key, second.public_key].concat(),
            private_key: Zeroizing::new(
                [first.private_key.as_slice(), second.private_key.as_slice()].concat(),
            ),
        }
    }

    fn encapsulate(
        &self,
        public_key: &[u8],
        random: &mut dyn RandomSource,
    ) -> Result<Encapsulation, Error> {
        let (first_key, second_key) = Self::split(
            public_key,
            self.first.public_key_length(),
            Error::InvalidKey("hybrid public key is too short"),
        )?;

        let first = self.first.encapsulate(first_key, random)?;
        let second = self.second.encapsulate(second_key, random)?;

        Ok(Encapsulation {
            ciphertext: [first.ciphertext, second.ciphertext].concat(),
            shared_secret: Zeroizing::new(
                [
                    first.shared_secret.as_slice(),
                    second.shared_secret.as_slice(),
                ]
                .concat(),
            ),
        })
    }

    fn decapsulate(
        &self,
        private_key: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let (first_key, second_key) = Self::split(
            private_key,
            self.first.private_key_length(),
            Error::InvalidKey("hybrid private key is too short"),
        )?;
        let (first_ciphertext, second_ciphertext) = Self::split(
            ciphertext,
            self.first.ciphertext_length(),
            Error::InvalidMessage("hybrid ciphertext is too short"),
        )?;

        let first = self.first.decapsulate(first_key, first_ciphertext)?;
        let second = self.second.decapsulate(second_key, second_ciphertext)?;

        Ok(Zeroizing::new(
            [first.as_slice(), second.as_slice()].concat(),
        ))
    }
}
