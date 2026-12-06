use alloc::vec::Vec;

/// A public key as it appears on the wire: the public key of a protocol's
/// KEM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoisePublicKey {
    bytes: Vec<u8>,
}

impl NoisePublicKey {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// A copy of the key's bytes, to store or to send by other means.
    pub fn serialize(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}
