use alloc::vec::Vec;

use x448::{x448, X448_BASEPOINT_BYTES};
use zeroize::Zeroizing;

use super::{DiffieHellman, RandomSource, RawKeyPair};
use crate::Error;

const KEY_LENGTH: usize = 56;

/// X448, as "448" in a Noise protocol name.
#[derive(Debug, Clone, Copy, Default)]
pub struct X448DiffieHellman;

impl DiffieHellman for X448DiffieHellman {
    fn name(&self) -> &'static str {
        "448"
    }

    fn public_key_length(&self) -> usize {
        KEY_LENGTH
    }

    fn private_key_length(&self) -> usize {
        KEY_LENGTH
    }

    fn generate_key_pair(&self, random: &mut dyn RandomSource) -> RawKeyPair {
        let mut private_key = Zeroizing::new([0u8; KEY_LENGTH]);
        random.fill(&mut *private_key);

        let public_key = x448(*private_key, X448_BASEPOINT_BYTES)
            .expect("the base point does not have small order");

        RawKeyPair {
            public_key: public_key.to_vec(),
            private_key: Zeroizing::new(private_key.to_vec()),
        }
    }

    /// A shared secret that is all zeros is rejected, as the specification
    /// requires of this protocol.
    fn agree(&self, private_key: &[u8], public_key: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let private_key: [u8; KEY_LENGTH] = private_key
            .try_into()
            .map_err(|_| Error::InvalidKey("X448 private key has the wrong length"))?;
        let private_key = Zeroizing::new(private_key);
        let public_key: [u8; KEY_LENGTH] = public_key
            .try_into()
            .map_err(|_| Error::InvalidKey("X448 public key has the wrong length"))?;

        let shared_secret = Zeroizing::new(
            x448(*private_key, public_key)
                .ok_or(Error::InvalidKey("X448 point has small order"))?,
        );

        if shared_secret.iter().all(|byte| *byte == 0) {
            return Err(Error::InvalidKey("X448 point has small order"));
        }

        Ok(Zeroizing::new(shared_secret.to_vec()))
    }
}
