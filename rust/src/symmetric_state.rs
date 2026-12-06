use alloc::vec::Vec;

use crate::crypto::CipherSuite;
use crate::pattern::Role;
use crate::{CipherState, CipherStatePair, Error};

/// The running state of a handshake: a hash of everything sent and received,
/// and a chaining key that absorbs each shared secret.
pub(crate) struct SymmetricState {
    suite: CipherSuite,
    chaining_key: Vec<u8>,
    handshake_hash: Vec<u8>,
    cipher_state: Option<CipherState>,
}

impl SymmetricState {
    pub(crate) fn new(suite: CipherSuite, protocol_name: &str) -> Self {
        let handshake_hash = Self::create_initial_hash(&suite, protocol_name.as_bytes());

        Self {
            suite,
            chaining_key: handshake_hash.clone(),
            handshake_hash,
            cipher_state: None,
        }
    }

    pub(crate) fn mix_hash(&mut self, data: &[u8]) {
        self.handshake_hash = self.suite.hash().digest(&[&self.handshake_hash, data]);
    }

    pub(crate) fn mix_key(&mut self, input_key_material: &[u8]) {
        let (chaining_key, cipher_key) = self
            .suite
            .hash()
            .derive_keys(&self.chaining_key, input_key_material);

        self.chaining_key = chaining_key;
        self.cipher_state = Some(self.create_cipher_state(&cipher_key));
    }

    /// Returns the ciphertext, or the plaintext itself if no key has been
    /// mixed yet.
    pub(crate) fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let ciphertext = match &mut self.cipher_state {
            Some(cipher_state) => cipher_state.encrypt_with_ad(&self.handshake_hash, plaintext)?,
            None => plaintext.to_vec(),
        };

        self.mix_hash(&ciphertext);

        Ok(ciphertext)
    }

    pub(crate) fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        let plaintext = match &mut self.cipher_state {
            Some(cipher_state) => cipher_state.decrypt_with_ad(&self.handshake_hash, ciphertext)?,
            None => ciphertext.to_vec(),
        };

        self.mix_hash(ciphertext);

        Ok(plaintext)
    }

    /// The length `encrypt_and_hash` would currently give a plaintext of the
    /// given length.
    pub(crate) fn encrypted_length(&self, plaintext_length: usize) -> usize {
        match self.cipher_state {
            Some(_) => plaintext_length + self.suite.cipher().tag_length(),
            None => plaintext_length,
        }
    }

    /// The transport states, arranged for the given role.
    pub(crate) fn split(&self, role: Role) -> CipherStatePair {
        let (first, second) = self.suite.hash().derive_keys(&self.chaining_key, &[]);
        let initiator_to_responder = self.create_cipher_state(&first);
        let responder_to_initiator = self.create_cipher_state(&second);

        match role {
            Role::Initiator => CipherStatePair::new(initiator_to_responder, responder_to_initiator),
            Role::Responder => CipherStatePair::new(responder_to_initiator, initiator_to_responder),
        }
    }

    pub(crate) fn handshake_hash(&self) -> &[u8] {
        &self.handshake_hash
    }

    fn create_initial_hash(suite: &CipherSuite, protocol_name: &[u8]) -> Vec<u8> {
        let hash_length = suite.hash().length();

        if protocol_name.len() > hash_length {
            return suite.hash().digest(&[protocol_name]);
        }

        let mut padded = protocol_name.to_vec();
        padded.resize(hash_length, 0);

        padded
    }

    fn create_cipher_state(&self, derived_key: &[u8]) -> CipherState {
        let cipher = self.suite.cipher();

        CipherState::new(cipher, &derived_key[..cipher.key_length()])
    }
}
