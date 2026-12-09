//! What the ML-KEM parameter sets share.

const PUBLIC_SEED_LENGTH: usize = 32;
const MODULUS: u16 = 3329;

pub(super) const KEY_SEED_LENGTH: usize = 64;
pub(super) const ENCAPSULATION_LENGTH: usize = 32;

/// The modulus check FIPS 203 requires before encapsulating: every
/// coefficient of the key must be less than the modulus.
///
/// Coefficients are 12 bits each, packed little-endian two to every three
/// bytes. They fill the key up to the seed that ends it.
pub(super) fn is_reduced(public_key: &[u8]) -> bool {
    public_key[..public_key.len() - PUBLIC_SEED_LENGTH]
        .chunks_exact(3)
        .all(|bytes| {
            let first = u16::from(bytes[0]) | (u16::from(bytes[1] & 0x0F) << 8);
            let second = u16::from(bytes[1] >> 4) | (u16::from(bytes[2]) << 4);

            first < MODULUS && second < MODULUS
        })
}

/// Implements [`KeyEncapsulation`](super::KeyEncapsulation) for a type with
/// one parameter set of `libcrux_ml_kem`, whose modules differ in nothing
/// but their names and lengths.
macro_rules! impl_ml_kem {
    (
        $type:ident,
        name: $name:literal,
        module: $module:ident,
        public_key: $public_key:ident / $public_key_length:literal,
        private_key: $private_key:ident / $private_key_length:literal,
        ciphertext: $ciphertext:ident / $ciphertext_length:literal $(,)?
    ) => {
        impl $crate::crypto::KeyEncapsulation for $type {
            fn name(&self) -> alloc::string::String {
                alloc::string::String::from($name)
            }

            fn public_key_length(&self) -> usize {
                $public_key_length
            }

            fn private_key_length(&self) -> usize {
                $private_key_length
            }

            fn ciphertext_length(&self) -> usize {
                $ciphertext_length
            }

            fn generate_key_pair(
                &self,
                random: &mut dyn $crate::crypto::RandomSource,
            ) -> $crate::crypto::RawKeyPair {
                let mut seed = [0u8; $crate::crypto::ml_kem::KEY_SEED_LENGTH];
                random.fill(&mut seed);

                let key_pair = libcrux_ml_kem::$module::generate_key_pair(seed);

                $crate::crypto::RawKeyPair {
                    public_key: key_pair.pk().to_vec(),
                    private_key: zeroize::Zeroizing::new(key_pair.sk().to_vec()),
                }
            }

            fn encapsulate(
                &self,
                public_key: &[u8],
                random: &mut dyn $crate::crypto::RandomSource,
            ) -> Result<$crate::crypto::Encapsulation, $crate::Error> {
                use libcrux_ml_kem::$module;

                let key = $module::$public_key::try_from(public_key).map_err(|_| {
                    $crate::Error::InvalidKey("ML-KEM public key has the wrong length")
                })?;

                if !$crate::crypto::ml_kem::is_reduced(public_key)
                    || !$module::validate_public_key(&key)
                {
                    return Err($crate::Error::InvalidKey(
                        "coefficients in ML-KEM public key not in specified range",
                    ));
                }

                let mut randomness = [0u8; $crate::crypto::ml_kem::ENCAPSULATION_LENGTH];
                random.fill(&mut randomness);

                let (ciphertext, shared_secret) = $module::encapsulate(&key, randomness);

                Ok($crate::crypto::Encapsulation {
                    ciphertext: ciphertext.as_ref().to_vec(),
                    shared_secret: shared_secret.to_vec(),
                })
            }

            fn decapsulate(
                &self,
                private_key: &[u8],
                ciphertext: &[u8],
            ) -> Result<alloc::vec::Vec<u8>, $crate::Error> {
                use libcrux_ml_kem::$module;

                let private_key = $module::$private_key::try_from(private_key).map_err(|_| {
                    $crate::Error::InvalidKey("ML-KEM private key has the wrong length")
                })?;
                let ciphertext = $module::$ciphertext::try_from(ciphertext).map_err(|_| {
                    $crate::Error::InvalidMessage("ML-KEM ciphertext has the wrong length")
                })?;

                Ok($module::decapsulate(&private_key, &ciphertext).to_vec())
            }
        }
    };
}

pub(super) use impl_ml_kem;
