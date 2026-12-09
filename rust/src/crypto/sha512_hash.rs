use alloc::vec::Vec;

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use super::Hash;

/// SHA-512, as "SHA512" in a Noise protocol name.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sha512Hash;

impl Sha512Hash {
    fn hmac(key: &[u8], parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
        let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts keys of any length");

        for part in parts {
            mac.update(part);
        }

        let mut bytes = mac.finalize().into_bytes();
        let key = Zeroizing::new(bytes.to_vec());
        bytes.zeroize();

        key
    }
}

impl Hash for Sha512Hash {
    fn name(&self) -> &'static str {
        "SHA512"
    }

    fn length(&self) -> usize {
        64
    }

    fn digest(&self, parts: &[&[u8]]) -> Vec<u8> {
        let mut digest = Sha512::new();

        for part in parts {
            digest.update(part);
        }

        digest.finalize().to_vec()
    }

    fn derive_keys(
        &self,
        chaining_key: &[u8],
        input_key_material: &[u8],
    ) -> (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>) {
        let temp_key = Self::hmac(chaining_key, &[input_key_material]);
        let first = Self::hmac(&temp_key, &[&[0x01]]);
        let second = Self::hmac(&temp_key, &[&first, &[0x02]]);

        (first, second)
    }
}
