use alloc::string::String;
use core::fmt;

use crate::handshake_state::Action;

/// The ways a handshake or an established channel can fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A received message is truncated, too long, or does not authenticate.
    InvalidMessage(&'static str),

    /// A key is malformed, or is one that a handshake must not proceed with.
    InvalidKey(&'static str),

    /// A message to send would be longer than Noise allows.
    MessageTooLong,

    /// A cipher has encrypted as many messages as its key permits.
    NoncesExhausted,

    /// The handshake was asked to do something other than what its
    /// [`Action`] calls for.
    UnexpectedAction { expected: Action, requested: Action },

    /// A handshake was configured with a key its pattern does not use, or
    /// without one it needs.
    InvalidConfiguration(String),

    /// A protocol name is not that of a supported protocol.
    UnsupportedProtocol(String),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidMessage(reason) => write!(formatter, "invalid message: {reason}"),
            Error::InvalidKey(reason) => write!(formatter, "invalid key: {reason}"),
            Error::MessageTooLong => write!(formatter, "message too long"),
            Error::NoncesExhausted => write!(formatter, "nonces exhausted"),
            Error::UnexpectedAction {
                expected,
                requested,
            } => write!(formatter, "expected {expected:?}, not {requested:?}"),
            Error::InvalidConfiguration(reason) => write!(formatter, "{reason}"),
            Error::UnsupportedProtocol(name) => write!(formatter, "unsupported protocol: {name}"),
        }
    }
}

impl core::error::Error for Error {}
