use alloc::vec::Vec;

use zeroize::Zeroizing;

/// A hash function, and the HKDF built on it.
pub trait Hash: Send + Sync {
    /// The function's name in a Noise protocol name.
    fn name(&self) -> &'static str;

    fn length(&self) -> usize;

    /// The hash of the concatenation of the parts.
    fn digest(&self, parts: &[&[u8]]) -> Vec<u8>;

    /// The Noise HKDF with two outputs, each of [`length`](Self::length)
    /// bytes. Both outputs are key material, and are erased from memory
    /// when they are dropped.
    fn derive_keys(
        &self,
        chaining_key: &[u8],
        input_key_material: &[u8],
    ) -> (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);
}
