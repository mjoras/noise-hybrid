use alloc::boxed::Box;
use alloc::format;
use alloc::vec::Vec;

use crate::crypto::{CipherSuite, Encapsulation, RandomSource};
use crate::keys::{NoiseKeyPair, NoisePublicKey};
use crate::message_reader::MessageReader;
use crate::pattern::{MessagePattern, PatternValidator, Role, Token};
use crate::symmetric_state::SymmetricState;
use crate::{CipherStatePair, Error, NoiseProtocol, MAX_MESSAGE_LENGTH};

/// What the caller of a handshake must do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    WriteMessage,
    ReadMessage,
    Split,
    Complete,
    Failed,
}

/// One party's side of a Noise handshake.
///
/// The caller follows [`action`](Self::action): writing and reading messages
/// in turn until it calls for a split, which yields the transport ciphers.
/// Once anything fails, the handshake reports [`Action::Failed`] and cannot
/// be continued.
pub struct HandshakeState {
    role: Role,
    protocol: NoiseProtocol,
    messages: Vec<MessagePattern>,
    symmetric_state: SymmetricState,
    random: Box<dyn RandomSource + Send>,

    local_static: Option<NoiseKeyPair>,
    local_ephemeral: Option<NoiseKeyPair>,
    remote_static: Option<NoisePublicKey>,
    remote_ephemeral: Option<NoisePublicKey>,

    message_index: usize,
    split: bool,
    failed: bool,
}

impl HandshakeState {
    pub fn builder(protocol: &NoiseProtocol, role: Role) -> HandshakeStateBuilder {
        HandshakeStateBuilder::new(protocol.clone(), role)
    }

    /// What the caller must do next.
    pub fn action(&self) -> Action {
        if self.failed {
            Action::Failed
        } else if self.split {
            Action::Complete
        } else if self.is_handshake_finished() {
            Action::Split
        } else if self.messages[self.message_index].sender() == self.role {
            Action::WriteMessage
        } else {
            Action::ReadMessage
        }
    }

    /// Writes the next handshake message, carrying the payload, which may be
    /// empty. How well the payload is protected depends on the pattern and
    /// the message.
    ///
    /// Fails with [`Error::InvalidKey`] if a key received from the peer is
    /// invalid.
    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        self.require_action(Action::WriteMessage)?;

        let message = self.create_message(payload);
        self.advance(message)
    }

    /// Reads the next handshake message from the peer, returning the payload
    /// it carries.
    ///
    /// Fails with [`Error::InvalidMessage`] if the message is malformed or
    /// does not authenticate, and with [`Error::InvalidKey`] if a key
    /// received from the peer is invalid.
    pub fn read_message(&mut self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.require_action(Action::ReadMessage)?;

        let payload = self.process_message(message);
        self.advance(payload)
    }

    /// Yields the ciphers for the established channel.
    pub fn split(&mut self) -> Result<CipherStatePair, Error> {
        self.require_action(Action::Split)?;
        self.split = true;

        Ok(self.symmetric_state.split(self.role))
    }

    /// The peer's static public key, once it has been received or if it was
    /// known in advance.
    pub fn remote_static_key(&self) -> Option<&NoisePublicKey> {
        self.remote_static.as_ref()
    }

    /// A value that is unique to this handshake and equal for both parties,
    /// for binding the channel to other protocols. `None` until the
    /// handshake is finished.
    pub fn handshake_hash(&self) -> Option<&[u8]> {
        self.is_handshake_finished()
            .then(|| self.symmetric_state.handshake_hash())
    }

    // Writing

    fn create_message(&mut self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let mut message = Vec::new();

        for token in self.current_tokens() {
            message.extend(self.write_token(token)?);
        }

        message.extend(self.symmetric_state.encrypt_and_hash(payload)?);

        if message.len() > MAX_MESSAGE_LENGTH {
            return Err(Error::MessageTooLong);
        }

        Ok(message)
    }

    fn write_token(&mut self, token: Token) -> Result<Vec<u8>, Error> {
        match token {
            Token::E => Ok(self.write_ephemeral()),
            Token::S => self.write_static(),
            Token::Ekem => self.write_ephemeral_encapsulation(),
            Token::Skem => self.write_static_encapsulation(),
        }
    }

    fn write_ephemeral(&mut self) -> Vec<u8> {
        let ephemeral = self
            .protocol
            .suite()
            .generate_key_pair(self.random.as_mut());
        let public_key = ephemeral.public_key().serialize();

        self.symmetric_state.mix_hash(&public_key);
        self.local_ephemeral = Some(ephemeral);

        public_key
    }

    fn write_static(&mut self) -> Result<Vec<u8>, Error> {
        let public_key = Self::require(&self.local_static)?.public_key().serialize();

        self.symmetric_state.encrypt_and_hash(&public_key)
    }

    /// The ciphertext of an encapsulation to the peer's ephemeral key is
    /// sent as it is, whether or not a cipher key is set.
    fn write_ephemeral_encapsulation(&mut self) -> Result<Vec<u8>, Error> {
        let remote_key = Self::require(&self.remote_ephemeral)?;
        let encapsulation = Self::encapsulate(&self.protocol, remote_key, self.random.as_mut())?;

        self.symmetric_state.mix_hash(&encapsulation.ciphertext);
        self.symmetric_state.mix_key(&encapsulation.shared_secret);

        Ok(encapsulation.ciphertext)
    }

    fn write_static_encapsulation(&mut self) -> Result<Vec<u8>, Error> {
        let remote_key = Self::require(&self.remote_static)?;
        let encapsulation = Self::encapsulate(&self.protocol, remote_key, self.random.as_mut())?;
        let ciphertext = self
            .symmetric_state
            .encrypt_and_hash(&encapsulation.ciphertext)?;

        self.symmetric_state.mix_key(&encapsulation.shared_secret);

        Ok(ciphertext)
    }

    fn encapsulate(
        protocol: &NoiseProtocol,
        remote_key: &NoisePublicKey,
        random: &mut dyn RandomSource,
    ) -> Result<Encapsulation, Error> {
        protocol
            .suite()
            .key_encapsulation()
            .encapsulate(remote_key.as_bytes(), random)
    }

    // Reading

    fn process_message(&mut self, message: &[u8]) -> Result<Vec<u8>, Error> {
        if message.len() > MAX_MESSAGE_LENGTH {
            return Err(Error::InvalidMessage("message too long"));
        }

        let mut reader = MessageReader::new(message);

        for token in self.current_tokens() {
            self.read_token(token, &mut reader)?;
        }

        self.symmetric_state
            .decrypt_and_hash(reader.read_remaining())
    }

    fn read_token(&mut self, token: Token, reader: &mut MessageReader) -> Result<(), Error> {
        match token {
            Token::E => self.read_ephemeral(reader),
            Token::S => self.read_static(reader),
            Token::Ekem => self.read_ephemeral_encapsulation(reader),
            Token::Skem => self.read_static_encapsulation(reader),
        }
    }

    fn read_ephemeral(&mut self, reader: &mut MessageReader) -> Result<(), Error> {
        let public_key = reader.read(self.suite().public_key_length())?;

        self.symmetric_state.mix_hash(public_key);
        self.remote_ephemeral = Some(self.suite().decode_public_key(public_key)?);

        Ok(())
    }

    fn read_static(&mut self, reader: &mut MessageReader) -> Result<(), Error> {
        let length = self.suite().public_key_length();
        let encrypted = reader.read(self.symmetric_state.encrypted_length(length))?;
        let public_key = self.symmetric_state.decrypt_and_hash(encrypted)?;

        self.remote_static = Some(self.suite().decode_public_key(&public_key)?);

        Ok(())
    }

    fn read_ephemeral_encapsulation(&mut self, reader: &mut MessageReader) -> Result<(), Error> {
        let ciphertext = reader.read(self.suite().key_encapsulation().ciphertext_length())?;
        self.symmetric_state.mix_hash(ciphertext);

        let shared_secret = self.decapsulate(Self::require(&self.local_ephemeral)?, ciphertext)?;
        self.symmetric_state.mix_key(&shared_secret);

        Ok(())
    }

    fn read_static_encapsulation(&mut self, reader: &mut MessageReader) -> Result<(), Error> {
        let length = self.suite().key_encapsulation().ciphertext_length();
        let encrypted = reader.read(self.symmetric_state.encrypted_length(length))?;
        let ciphertext = self.symmetric_state.decrypt_and_hash(encrypted)?;
        let shared_secret = self.decapsulate(Self::require(&self.local_static)?, &ciphertext)?;

        self.symmetric_state.mix_key(&shared_secret);

        Ok(())
    }

    fn decapsulate(&self, key_pair: &NoiseKeyPair, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        self.suite()
            .key_encapsulation()
            .decapsulate(key_pair.private_key(), ciphertext)
    }

    // Keys

    /// Static keys known in advance are hashed as if they had been sent: the
    /// initiator's first.
    fn mix_pre_messages(&mut self) -> Result<(), Error> {
        for owner in Role::ALL {
            if self.protocol.pattern().is_static_known_in_advance(owner) {
                let public_key = self.static_of(owner)?.serialize();
                self.symmetric_state.mix_hash(&public_key);
            }
        }

        Ok(())
    }

    fn static_of(&self, owner: Role) -> Result<&NoisePublicKey, Error> {
        if owner == self.role {
            Self::require(&self.local_static).map(NoiseKeyPair::public_key)
        } else {
            Self::require(&self.remote_static)
        }
    }

    // State

    fn suite(&self) -> &CipherSuite {
        self.protocol.suite()
    }

    fn current_tokens(&self) -> Vec<Token> {
        self.messages[self.message_index].tokens().to_vec()
    }

    fn is_handshake_finished(&self) -> bool {
        self.message_index == self.messages.len()
    }

    fn require_action(&self, requested: Action) -> Result<(), Error> {
        match self.action() {
            expected if expected == requested => Ok(()),
            expected => Err(Error::UnexpectedAction {
                expected,
                requested,
            }),
        }
    }

    /// Moves to the next message if the current one succeeded, and otherwise
    /// fails the handshake for good.
    fn advance<T>(&mut self, result: Result<T, Error>) -> Result<T, Error> {
        match result {
            Ok(_) => self.message_index += 1,
            Err(_) => self.failed = true,
        }

        result
    }

    /// A key a valid pattern guarantees is present by the time it is used.
    fn require<T>(key: &Option<T>) -> Result<&T, Error> {
        key.as_ref().ok_or(Error::InvalidKey(
            "pattern uses a key before it is available",
        ))
    }
}

/// Gathers the keys and data a party brings to a handshake.
pub struct HandshakeStateBuilder {
    protocol: NoiseProtocol,
    role: Role,
    local_static: Option<NoiseKeyPair>,
    remote_static: Option<NoisePublicKey>,
    prologue: Vec<u8>,
    random: Option<Box<dyn RandomSource + Send>>,
}

impl HandshakeStateBuilder {
    fn new(protocol: NoiseProtocol, role: Role) -> Self {
        Self {
            protocol,
            role,
            local_static: None,
            remote_static: None,
            prologue: Vec::new(),
            random: None,
        }
    }

    /// Required exactly when the pattern gives this party a static key.
    pub fn local_static_key_pair(mut self, local_static: NoiseKeyPair) -> Self {
        self.local_static = Some(local_static);
        self
    }

    /// Required exactly when the pattern has this party know the peer's
    /// static key in advance. In other patterns the peer sends its key, and
    /// the caller must check [`HandshakeState::remote_static_key`] itself.
    pub fn remote_static_key(mut self, remote_static: NoisePublicKey) -> Self {
        self.remote_static = Some(remote_static);
        self
    }

    /// Data both parties must agree on for the handshake to succeed.
    pub fn prologue(mut self, prologue: &[u8]) -> Self {
        self.prologue = prologue.to_vec();
        self
    }

    /// Where the handshake draws randomness from. Required unless the `std`
    /// feature is enabled, in which case it defaults to the operating
    /// system's generator.
    pub fn random(mut self, random: impl RandomSource + Send + 'static) -> Self {
        self.random = Some(Box::new(random));
        self
    }

    /// Fails with [`Error::InvalidConfiguration`] if the builder was given a
    /// key the pattern does not use, or not given one it needs.
    pub fn build(self) -> Result<HandshakeState, Error> {
        let pattern = self.protocol.pattern();

        self.require_valid_pattern()?;
        self.require_key(
            "local static key pair",
            pattern.has_static(self.role),
            self.local_static.is_some(),
        )?;
        self.require_key(
            "remote static key",
            pattern.is_static_known_in_advance(self.role.peer()),
            self.remote_static.is_some(),
        )?;
        self.require_key_length(self.local_static.as_ref().map(NoiseKeyPair::public_key))?;
        self.require_key_length(self.remote_static.as_ref())?;

        let mut symmetric_state =
            SymmetricState::new(self.protocol.suite().clone(), &self.protocol.name());
        symmetric_state.mix_hash(&self.prologue);

        let mut handshake = HandshakeState {
            role: self.role,
            messages: pattern.messages(),
            symmetric_state,
            random: Self::random_or_default(self.random)?,
            local_static: self.local_static,
            local_ephemeral: None,
            remote_static: self.remote_static,
            remote_ephemeral: None,
            message_index: 0,
            split: false,
            failed: false,
            protocol: self.protocol,
        };

        handshake.mix_pre_messages()?;

        Ok(handshake)
    }

    /// Every defined pattern is valid, so this guards against a mistake in
    /// a pattern's definition rather than in the caller's use of it.
    fn require_valid_pattern(&self) -> Result<(), Error> {
        let pattern = self.protocol.pattern();

        if !PatternValidator::is_valid(&pattern.pre_messages(), &pattern.messages()) {
            return Err(Error::InvalidConfiguration(format!(
                "{pattern} cannot be carried out"
            )));
        }

        Ok(())
    }

    fn require_key(&self, description: &str, required: bool, present: bool) -> Result<(), Error> {
        let name = self.protocol.name();
        let role = self.role;

        match (required, present) {
            (true, false) => Err(Error::InvalidConfiguration(format!(
                "{name} requires a {description} for the {role:?}"
            ))),
            (false, true) => Err(Error::InvalidConfiguration(format!(
                "{name} does not use a {description} for the {role:?}"
            ))),
            _ => Ok(()),
        }
    }

    fn require_key_length(&self, key: Option<&NoisePublicKey>) -> Result<(), Error> {
        let length = self.protocol.suite().public_key_length();

        match key {
            Some(key) if key.as_bytes().len() != length => {
                Err(Error::InvalidConfiguration(format!(
                    "{} static public keys are {length} bytes long",
                    self.protocol.name()
                )))
            }
            _ => Ok(()),
        }
    }

    #[cfg(feature = "std")]
    fn random_or_default(
        random: Option<Box<dyn RandomSource + Send>>,
    ) -> Result<Box<dyn RandomSource + Send>, Error> {
        Ok(random.unwrap_or_else(|| Box::new(crate::crypto::SystemRandom)))
    }

    #[cfg(not(feature = "std"))]
    fn random_or_default(
        random: Option<Box<dyn RandomSource + Send>>,
    ) -> Result<Box<dyn RandomSource + Send>, Error> {
        random.ok_or_else(|| {
            Error::InvalidConfiguration(alloc::string::String::from("a random source is required"))
        })
    }
}
