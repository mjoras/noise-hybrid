use alloc::string::{String, ToString};
use alloc::vec::Vec;

use libcrux_ml_kem::mlkem1024::{
    self, MlKem1024Ciphertext, MlKem1024PrivateKey, MlKem1024PublicKey,
};
use zeroize::Zeroizing;

use super::{Encapsulation, KeyEncapsulation, RandomSource, RawKeyPair};
use crate::Error;

const PUBLIC_KEY_LENGTH: usize = 1568;
const PRIVATE_KEY_LENGTH: usize = 3168;
const CIPHERTEXT_LENGTH: usize = 1568;
const KEY_SEED_LENGTH: usize = 64;
const ENCAPSULATION_LENGTH: usize = 32;
const COEFFICIENTS_LENGTH: usize = 1536;
const MODULUS: u16 = 3329;

/// ML-KEM-1024, as "MLKEM1024" in a Noise protocol name.
#[derive(Debug, Clone, Copy, Default)]
pub struct MlKem1024KeyEncapsulation;

impl MlKem1024KeyEncapsulation {
    /// The modulus check FIPS 203 requires before encapsulating: every
    /// coefficient of the key must be less than the modulus.
    ///
    /// Coefficients are 12 bits each, packed little-endian two to every
    /// three bytes.
    fn is_reduced(public_key: &[u8]) -> bool {
        public_key[..COEFFICIENTS_LENGTH]
            .chunks_exact(3)
            .all(|bytes| {
                let first = u16::from(bytes[0]) | (u16::from(bytes[1] & 0x0F) << 8);
                let second = u16::from(bytes[1] >> 4) | (u16::from(bytes[2]) << 4);

                first < MODULUS && second < MODULUS
            })
    }
}

impl KeyEncapsulation for MlKem1024KeyEncapsulation {
    fn name(&self) -> String {
        "MLKEM1024".to_string()
    }

    fn public_key_length(&self) -> usize {
        PUBLIC_KEY_LENGTH
    }

    fn private_key_length(&self) -> usize {
        PRIVATE_KEY_LENGTH
    }

    fn ciphertext_length(&self) -> usize {
        CIPHERTEXT_LENGTH
    }

    fn generate_key_pair(&self, random: &mut dyn RandomSource) -> RawKeyPair {
        let mut seed = [0u8; KEY_SEED_LENGTH];
        random.fill(&mut seed);

        let key_pair = mlkem1024::generate_key_pair(seed);

        RawKeyPair {
            public_key: key_pair.pk().to_vec(),
            private_key: Zeroizing::new(key_pair.sk().to_vec()),
        }
    }

    fn encapsulate(
        &self,
        public_key: &[u8],
        random: &mut dyn RandomSource,
    ) -> Result<Encapsulation, Error> {
        let key = MlKem1024PublicKey::try_from(public_key)
            .map_err(|_| Error::InvalidKey("ML-KEM public key has the wrong length"))?;

        if !Self::is_reduced(public_key) || !mlkem1024::validate_public_key(&key) {
            return Err(Error::InvalidKey(
                "coefficients in ML-KEM public key not in specified range",
            ));
        }

        let mut randomness = [0u8; ENCAPSULATION_LENGTH];
        random.fill(&mut randomness);

        let (ciphertext, shared_secret) = mlkem1024::encapsulate(&key, randomness);

        Ok(Encapsulation {
            ciphertext: ciphertext.as_ref().to_vec(),
            shared_secret: shared_secret.to_vec(),
        })
    }

    fn decapsulate(&self, private_key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        let private_key = MlKem1024PrivateKey::try_from(private_key)
            .map_err(|_| Error::InvalidKey("ML-KEM private key has the wrong length"))?;
        let ciphertext = MlKem1024Ciphertext::try_from(ciphertext)
            .map_err(|_| Error::InvalidMessage("ML-KEM ciphertext has the wrong length"))?;

        Ok(mlkem1024::decapsulate(&private_key, &ciphertext).to_vec())
    }
}
