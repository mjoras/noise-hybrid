mod support;

use noise_hybrid::{
    Action, Error, HandshakePattern, HandshakeState, NoiseProtocol, NoisePublicKey, Role,
    SystemRandom,
};
use support::{Parties, PAYLOAD, SUITE};

/// An ML-KEM-1024 encapsulation key and ciphertext are the same length, and
/// each is followed by an X448 public key.
const ML_KEM_LENGTH: usize = 1568;
const COEFFICIENTS_LENGTH: usize = 1536;
const PUBLIC_KEY_LENGTH: usize = ML_KEM_LENGTH + 56;
const CIPHERTEXT_LENGTH: usize = ML_KEM_LENGTH + 56;

#[test]
fn establishes_channel() {
    for pattern in HandshakePattern::ALL {
        let mut parties = Parties::new(pattern);

        for message in pattern.messages() {
            let written = parties
                .get(message.sender())
                .write_message(PAYLOAD)
                .unwrap();
            let read = parties
                .get(message.sender().peer())
                .read_message(&written)
                .unwrap();

            assert_eq!(read, PAYLOAD, "{pattern}");
        }

        assert_eq!(
            parties
                .get(Role::Initiator)
                .handshake_hash()
                .unwrap()
                .to_vec(),
            parties
                .get(Role::Responder)
                .handshake_hash()
                .unwrap()
                .to_vec()
        );

        let mut initiator = parties.get(Role::Initiator).split().unwrap();
        let mut responder = parties.get(Role::Responder).split().unwrap();

        let to_responder = initiator.sender().encrypt_with_ad(b"", PAYLOAD).unwrap();
        let to_initiator = responder.sender().encrypt_with_ad(b"", PAYLOAD).unwrap();

        assert_eq!(
            responder
                .receiver()
                .decrypt_with_ad(b"", &to_responder)
                .unwrap(),
            PAYLOAD
        );
        assert_eq!(
            initiator
                .receiver()
                .decrypt_with_ad(b"", &to_initiator)
                .unwrap(),
            PAYLOAD
        );

        assert_eq!(parties.get(Role::Initiator).action(), Action::Complete);
        assert_eq!(parties.get(Role::Responder).action(), Action::Complete);
    }
}

#[test]
fn learns_remote_static_keys() {
    for pattern in HandshakePattern::ALL {
        let mut parties = Parties::new(pattern);
        parties.run_handshake().unwrap();

        for role in Role::ALL {
            let expected = parties
                .statics
                .get(&role)
                .map(|key_pair| key_pair.public_key().clone());
            let learned = parties.get(role.peer()).remote_static_key().cloned();

            assert_eq!(learned, expected, "{pattern}");
        }
    }
}

#[test]
fn rejects_message_altered_anywhere() {
    for pattern in HandshakePattern::ALL {
        for target in 0..pattern.messages().len() {
            let length = Parties::new(pattern).write_up_to(target).unwrap().len();

            for position in [0, length / 2, length - 1] {
                let mut parties = Parties::new(pattern);
                let mut message = parties.write_up_to(target).unwrap();

                message[position] ^= 0x01;

                let failure = parties.finish_from(target, &message).unwrap_err();
                let actions = [
                    parties.get(Role::Initiator).action(),
                    parties.get(Role::Responder).action(),
                ];

                assert!(
                    matches!(failure, Error::InvalidMessage(_) | Error::InvalidKey(_)),
                    "{pattern} message {target} byte {position}: {failure}"
                );
                assert!(
                    actions.contains(&Action::Failed),
                    "{pattern} message {target} byte {position}"
                );
            }
        }
    }
}

#[test]
fn rejects_truncated_message() {
    for pattern in HandshakePattern::ALL {
        let mut parties = Parties::new(pattern);
        let message = parties.write_up_to(0).unwrap();
        let truncated = &message[..message.len() - PAYLOAD.len() - 1];

        assert!(matches!(
            parties.get(Role::Responder).read_message(truncated),
            Err(Error::InvalidMessage(_))
        ));
        assert_eq!(parties.get(Role::Responder).action(), Action::Failed);
    }
}

#[test]
fn rejects_wrong_remote_static_key() {
    let protocol = NoiseProtocol::for_name(&format!("Noise_NKmlkem_{SUITE}")).unwrap();
    let static_key = protocol.generate_static_key_pair(&mut SystemRandom);
    let other_key = protocol.generate_static_key_pair(&mut SystemRandom);

    let mut initiator = HandshakeState::builder(&protocol, Role::Initiator)
        .remote_static_key(other_key.public_key().clone())
        .build()
        .unwrap();
    let mut responder = HandshakeState::builder(&protocol, Role::Responder)
        .local_static_key_pair(static_key)
        .build()
        .unwrap();

    let message = initiator.write_message(PAYLOAD).unwrap();

    assert!(matches!(
        responder.read_message(&message),
        Err(Error::InvalidMessage(_))
    ));
    assert_eq!(responder.action(), Action::Failed);
}

#[test]
fn rejects_all_zero_diffie_hellman_key() {
    assert_rejects_ephemeral(|message| message[ML_KEM_LENGTH..PUBLIC_KEY_LENGTH].fill(0));
}

#[test]
fn rejects_all_zero_diffie_hellman_value_in_ciphertext() {
    let mut parties = Parties::new(HandshakePattern::NN);
    let mut message = parties.write_up_to(1).unwrap();

    message[ML_KEM_LENGTH..CIPHERTEXT_LENGTH].fill(0);

    assert!(matches!(
        parties.get(Role::Initiator).read_message(&message),
        Err(Error::InvalidKey(_))
    ));
    assert_eq!(parties.get(Role::Initiator).action(), Action::Failed);
}

#[test]
fn rejects_unreduced_encapsulation_key() {
    assert_rejects_ephemeral(|message| message[..COEFFICIENTS_LENGTH].fill(0xFF));
}

#[test]
fn rejects_encapsulation_key_with_coefficient_equal_to_modulus() {
    assert_rejects_ephemeral(|message| {
        message[0] = 0x01;
        message[1] = (message[1] & 0xF0) | 0x0D;
    });
}

#[test]
fn rejects_encapsulation_key_with_last_coefficient_above_modulus() {
    assert_rejects_ephemeral(|message| {
        message[COEFFICIENTS_LENGTH - 2] |= 0xF0;
        message[COEFFICIENTS_LENGTH - 1] = 0xFF;
    });
}

#[test]
fn rejects_mismatched_prologue() {
    let protocol = NoiseProtocol::for_name(&format!("Noise_NNmlkem_{SUITE}")).unwrap();
    let mut initiator = HandshakeState::builder(&protocol, Role::Initiator)
        .prologue(b"one")
        .build()
        .unwrap();
    let mut responder = HandshakeState::builder(&protocol, Role::Responder)
        .prologue(b"two")
        .build()
        .unwrap();

    let message = initiator.write_message(PAYLOAD).unwrap();
    responder.read_message(&message).unwrap();
    let reply = responder.write_message(PAYLOAD).unwrap();

    assert!(matches!(
        initiator.read_message(&reply),
        Err(Error::InvalidMessage(_))
    ));
}

#[test]
fn rejects_actions_out_of_turn() {
    let mut parties = Parties::new(HandshakePattern::NX1);

    assert_eq!(parties.get(Role::Initiator).action(), Action::WriteMessage);
    assert_eq!(parties.get(Role::Responder).action(), Action::ReadMessage);

    assert!(matches!(
        parties.get(Role::Initiator).read_message(b""),
        Err(Error::UnexpectedAction { .. })
    ));
    assert!(matches!(
        parties.get(Role::Responder).write_message(PAYLOAD),
        Err(Error::UnexpectedAction { .. })
    ));
    assert!(matches!(
        parties.get(Role::Initiator).split(),
        Err(Error::UnexpectedAction { .. })
    ));
    assert!(parties.get(Role::Initiator).handshake_hash().is_none());

    assert_eq!(parties.get(Role::Initiator).action(), Action::WriteMessage);
}

#[test]
fn requires_exactly_the_keys_the_pattern_uses() {
    let protocol = NoiseProtocol::for_name(&format!("Noise_NX1mlkem_{SUITE}")).unwrap();
    let key_pair = protocol.generate_static_key_pair(&mut SystemRandom);

    let missing = HandshakeState::builder(&protocol, Role::Responder).build();
    let unused_local = HandshakeState::builder(&protocol, Role::Initiator)
        .local_static_key_pair(key_pair.clone())
        .build();
    let unused_remote = HandshakeState::builder(&protocol, Role::Initiator)
        .remote_static_key(key_pair.public_key().clone())
        .build();

    assert!(matches!(missing, Err(Error::InvalidConfiguration(_))));
    assert!(matches!(unused_local, Err(Error::InvalidConfiguration(_))));
    assert!(matches!(unused_remote, Err(Error::InvalidConfiguration(_))));
}

#[test]
fn requires_static_keys_of_the_right_length() {
    let protocol = NoiseProtocol::for_name(&format!("Noise_NKmlkem_{SUITE}")).unwrap();
    let truncated = NoisePublicKey::new(vec![0; PUBLIC_KEY_LENGTH - 1]);

    let malformed = HandshakeState::builder(&protocol, Role::Initiator)
        .remote_static_key(truncated)
        .build();

    assert!(matches!(malformed, Err(Error::InvalidConfiguration(_))));
}

/// Alters the initiator's ephemeral key in the first message of NN, and
/// expects the responder to refuse to reply to it.
fn assert_rejects_ephemeral(alter: impl Fn(&mut [u8])) {
    let mut parties = Parties::new(HandshakePattern::NN);
    let mut message = parties.write_up_to(0).unwrap();

    alter(&mut message);
    parties.get(Role::Responder).read_message(&message).unwrap();

    assert!(matches!(
        parties.get(Role::Responder).write_message(PAYLOAD),
        Err(Error::InvalidKey(_))
    ));
    assert_eq!(parties.get(Role::Responder).action(), Action::Failed);
}
