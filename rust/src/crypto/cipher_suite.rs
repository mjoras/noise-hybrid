use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;

use super::{
    AeadCipher, AesGcmCipher, DiffieHellman, DiffieHellmanKeyEncapsulation, Hash,
    HybridKeyEncapsulation, KeyEncapsulation, MlKem1024KeyEncapsulation, MlKem768KeyEncapsulation,
    P384DiffieHellman, P521DiffieHellman, RandomSource, Sha512Hash, X448DiffieHellman,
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
    /// such as `"MLKEM1024+448_AESGCM_SHA512"`. The KEM is `MLKEM768` or
    /// `MLKEM1024`, a plus sign, and `448`, `P384` or `P521`.
    pub fn for_name(name: &str) -> Result<CipherSuite, Error> {
        Self::named_suites()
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

    /// The suites with a name: one for each ML-KEM parameter set with each
    /// Diffie-Hellman function.
    fn named_suites() -> impl Iterator<Item = CipherSuite> {
        let ml_kems: [Arc<dyn KeyEncapsulation>; 2] = [
            Arc::new(MlKem768KeyEncapsulation),
            Arc::new(MlKem1024KeyEncapsulation),
        ];
        let diffie_hellmans: [Arc<dyn DiffieHellman>; 3] = [
            Arc::new(X448DiffieHellman),
            Arc::new(P384DiffieHellman),
            Arc::new(P521DiffieHellman),
        ];

        ml_kems.into_iter().flat_map(move |ml_kem| {
            diffie_hellmans
                .clone()
                .into_iter()
                .map(move |diffie_hellman| Self::hybrid_of(ml_kem.clone(), diffie_hellman))
        })
    }

    /// ML-KEM followed by a Diffie-Hellman function as a KEM, with
    /// AES-256-GCM and SHA-512.
    fn hybrid_of(
        ml_kem: Arc<dyn KeyEncapsulation>,
        diffie_hellman: Arc<dyn DiffieHellman>,
    ) -> CipherSuite {
        let diffie_hellman = DiffieHellmanKeyEncapsulation::new(diffie_hellman);
        let key_encapsulation = HybridKeyEncapsulation::new(ml_kem, Arc::new(diffie_hellman));

        CipherSuite::new(
            Arc::new(key_encapsulation),
            Arc::new(AesGcmCipher),
            Arc::new(Sha512Hash),
        )
    }
}
