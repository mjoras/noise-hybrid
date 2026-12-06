use alloc::format;
use alloc::string::{String, ToString};

use crate::crypto::{CipherSuite, RandomSource};
use crate::keys::{NoiseKeyPair, NoisePublicKey};
use crate::pattern::HandshakePattern;
use crate::Error;

const PREFIX: &str = "Noise";
const MODIFIER: &str = "mlkem";
const MODIFIER_SEPARATOR: &str = "+";

/// A Noise protocol: a handshake pattern and the algorithms that carry it
/// out, as named by a string such as
///
/// ```text
/// Noise_NX1mlkem_MLKEM1024+448_AESGCM_SHA512
/// ```
///
/// Every protocol has the `mlkem` pattern modifier, which a pattern name
/// that already ends in a modifier takes after a plus sign, as in
/// `KKnoss+mlkem`.
#[derive(Clone)]
pub struct NoiseProtocol {
    pattern: HandshakePattern,
    suite: CipherSuite,
}

impl NoiseProtocol {
    pub fn new(pattern: HandshakePattern, suite: CipherSuite) -> Self {
        Self { pattern, suite }
    }

    /// Finds a protocol by name, failing with
    /// [`Error::UnsupportedProtocol`] if the name is not that of a supported
    /// protocol.
    pub fn for_name(name: &str) -> Result<NoiseProtocol, Error> {
        let unsupported = || Error::UnsupportedProtocol(name.to_string());

        let mut sections = name.splitn(3, '_');
        let prefix = sections.next().ok_or_else(unsupported)?;
        let pattern = sections.next().ok_or_else(unsupported)?;
        let suite = sections.next().ok_or_else(unsupported)?;

        if prefix != PREFIX {
            return Err(unsupported());
        }

        let suite = CipherSuite::for_name(suite).map_err(|_| unsupported())?;
        let pattern = HandshakePattern::ALL
            .into_iter()
            .find(|candidate| Self::modified_name(*candidate) == pattern)
            .ok_or_else(unsupported)?;

        Ok(NoiseProtocol::new(pattern, suite))
    }

    /// The full protocol name, as mixed into the handshake hash.
    pub fn name(&self) -> String {
        format!(
            "{PREFIX}_{}_{}",
            Self::modified_name(self.pattern),
            self.suite.name()
        )
    }

    pub fn pattern(&self) -> HandshakePattern {
        self.pattern
    }

    pub fn suite(&self) -> &CipherSuite {
        &self.suite
    }

    /// Generates a new key pair suitable for use as a static key.
    pub fn generate_static_key_pair(&self, random: &mut dyn RandomSource) -> NoiseKeyPair {
        self.suite.generate_key_pair(random)
    }

    /// Decodes a static public key, as given by
    /// [`NoisePublicKey::serialize`]. Fails with [`Error::InvalidKey`] if the
    /// bytes are not the length of a static public key.
    pub fn decode_static_public_key(&self, serialized: &[u8]) -> Result<NoisePublicKey, Error> {
        self.suite.decode_public_key(serialized)
    }

    /// The pattern's name with the modifier. A name that ends in a lowercase
    /// letter already ends in a modifier.
    fn modified_name(pattern: HandshakePattern) -> String {
        let name = pattern.name();

        if name.ends_with(|last: char| last.is_ascii_lowercase()) {
            format!("{name}{MODIFIER_SEPARATOR}{MODIFIER}")
        } else {
            format!("{name}{MODIFIER}")
        }
    }
}
