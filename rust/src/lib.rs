//! Noise handshakes with the `mlkem` pattern modifier.
//!
//! Every key agreement in a handshake is an encapsulation to a key of a
//! hybrid KEM, ML-KEM-768 or ML-KEM-1024 followed by X448, NIST P-384 or
//! NIST P-521, as described in the repository's `README.md`. A party drives a
//! [`HandshakeState`] by following its [`Action`]: writing and reading
//! messages in turn until it calls for a split, which yields the transport
//! ciphers.
//!
//! ```
//! use noise_hybrid::{HandshakeState, NoiseProtocol, Role, SystemRandom};
//!
//! # fn main() -> Result<(), noise_hybrid::Error> {
//! let protocol = NoiseProtocol::for_name("Noise_NX1mlkem_MLKEM1024+448_AESGCM_SHA512")?;
//! let static_key = protocol.generate_static_key_pair(&mut SystemRandom);
//!
//! let mut initiator = HandshakeState::builder(&protocol, Role::Initiator).build()?;
//! let mut responder = HandshakeState::builder(&protocol, Role::Responder)
//!     .local_static_key_pair(static_key)
//!     .build()?;
//!
//! let message = initiator.write_message(b"")?;
//! responder.read_message(&message)?;
//!
//! let message = responder.write_message(b"attestation")?;
//! let attestation = initiator.read_message(&message)?;
//! let server_key = initiator.remote_static_key().expect("sent in message 2");
//! # let _ = (attestation, server_key);
//!
//! let message = initiator.write_message(b"")?;
//! responder.read_message(&message)?;
//!
//! let mut client = initiator.split()?;
//! let mut server = responder.split()?;
//!
//! let ciphertext = client.sender().encrypt_with_ad(b"", b"hello")?;
//! assert_eq!(server.receiver().decrypt_with_ad(b"", &ciphertext)?, b"hello");
//! # Ok(())
//! # }
//! ```

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod crypto;
pub mod keys;
pub mod pattern;

mod cipher_state;
mod cipher_state_pair;
mod error;
mod handshake_state;
mod message_reader;
mod noise_protocol;
mod symmetric_state;

pub use cipher_state::CipherState;
pub use cipher_state_pair::CipherStatePair;
pub use error::Error;
pub use handshake_state::{Action, HandshakeState, HandshakeStateBuilder};
pub use noise_protocol::NoiseProtocol;

pub use crypto::CipherSuite;
pub use crypto::RandomSource;
#[cfg(feature = "std")]
pub use crypto::SystemRandom;
pub use keys::{NoiseKeyPair, NoisePublicKey};
pub use pattern::{HandshakePattern, Role};

/// The longest message Noise allows, in a handshake or after it.
pub const MAX_MESSAGE_LENGTH: usize = 65535;
