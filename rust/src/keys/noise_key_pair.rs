use alloc::vec::Vec;

use zeroize::Zeroizing;

use super::NoisePublicKey;

/// A public key and the private key that decapsulates what is encapsulated
/// to it.
///
/// The private key is in the encoding of the protocol's KEM, which is never
/// sent, and is erased from memory when the pair is dropped.
#[derive(Clone)]
pub struct NoiseKeyPair {
    public_key: NoisePublicKey,
    private_key: Zeroizing<Vec<u8>>,
}

impl NoiseKeyPair {
    pub fn new(public_key: NoisePublicKey, private_key: impl Into<Zeroizing<Vec<u8>>>) -> Self {
        Self {
            public_key,
            private_key: private_key.into(),
        }
    }

    pub fn public_key(&self) -> &NoisePublicKey {
        &self.public_key
    }

    pub fn private_key(&self) -> &[u8] {
        &self.private_key
    }
}
