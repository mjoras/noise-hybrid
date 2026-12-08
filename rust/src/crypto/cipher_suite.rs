use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;

use super::{
    AeadCipher, AesGcmCipher, DiffieHellman, DiffieHellmanKeyEncapsulation, Hash,
    HybridKeyEncapsulation, KeyEncapsulation, MlKem1024KeyEncapsulation, P384DiffieHellman,
    P521DiffieHellman, RandomSource, Sha512Hash, X448DiffieHellman,
};
use crate::keys::{NoiseKeyPair, NoisePublicKey};
use crate::Error;

/// The algorithms of a Noise protocol, and the keys built from them.
///
/// Every key is a key of the suite's KEM.
#[derive(Clone)]
pub struct CipherSuite {
    key_encapsulation: Arc<dyn KeyEncapsulation>,
    cipher: Arc<dyn AeadCipher>,
    hash: Arc<dyn Hash>,
}

impl CipherSuite {
    pub fn new(
        key_encapsulation: Arc<dyn KeyEncapsulation>,
        cipher: Arc<dyn AeadCipher>,
        hash: Arc<dyn Hash>,
    ) -> Self {
        Self {
            key_encapsulation,
            cipher,
            hash,
        }
    }

    /// Finds a suite by the algorithm sections of a Noise protocol name,
    /// one of `"MLKEM1024+448_AESGCM_SHA512"`,
    /// `"MLKEM1024+P384_AESGCM_SHA512"` or `"MLKEM1024+P521_AESGCM_SHA512"`.
    pub fn for_name(name: &str) -> Result<CipherSuite, Error> {
        Self::named_suites()
            .into_iter()
            .find(|suite| suite.name() == name)
            .ok_or_else(|| Error::UnsupportedProtocol(name.to_string()))
    }

    pub fn name(&self) -> String {
        format!(
            "{}_{}_{}",
            self.key_encapsulation.name(),
            self.cipher.name(),
            self.hash.name()
        )
    }

    pub fn key_encapsulation(&self) -> &dyn KeyEncapsulation {
        self.key_encapsulation.as_ref()
    }

    pub fn cipher(&self) -> &dyn AeadCipher {
        self.cipher.as_ref()
    }

    pub fn hash(&self) -> &dyn Hash {
        self.hash.as_ref()
    }

    pub fn public_key_length(&self) -> usize {
        self.key_encapsulation.public_key_length()
    }

    pub fn generate_key_pair(&self, random: &mut dyn RandomSource) -> NoiseKeyPair {
        let key_pair = self.key_encapsulation.generate_key_pair(random);

        NoiseKeyPair::new(
            NoisePublicKey::new(key_pair.public_key),
            key_pair.private_key,
        )
    }

    /// Fails with [`Error::InvalidKey`] if the bytes are not the length of a
    /// public key.
    pub fn decode_public_key(&self, serialized: &[u8]) -> Result<NoisePublicKey, Error> {
        if serialized.len() != self.public_key_length() {
            return Err(Error::InvalidKey("public key has the wrong length"));
        }

        Ok(NoisePublicKey::new(serialized.to_vec()))
    }

    /// The suites with a name: one for each Diffie-Hellman function.
    fn named_suites() -> [CipherSuite; 3] {
        [
            Self::ml_kem_1024_with(Arc::new(X448DiffieHellman)),
            Self::ml_kem_1024_with(Arc::new(P384DiffieHellman)),
            Self::ml_kem_1024_with(Arc::new(P521DiffieHellman)),
        ]
    }

    /// ML-KEM-1024 followed by a Diffie-Hellman function as a KEM, with
    /// AES-256-GCM and SHA-512.
    fn ml_kem_1024_with(diffie_hellman: Arc<dyn DiffieHellman>) -> CipherSuite {
        let diffie_hellman = DiffieHellmanKeyEncapsulation::new(diffie_hellman);
        let key_encapsulation = HybridKeyEncapsulation::new(
            Arc::new(MlKem1024KeyEncapsulation),
            Arc::new(diffie_hellman),
        );

        CipherSuite::new(
            Arc::new(key_encapsulation),
            Arc::new(AesGcmCipher),
            Arc::new(Sha512Hash),
        )
    }
}
