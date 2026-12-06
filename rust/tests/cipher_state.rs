use noise_hybrid::crypto::AesGcmCipher;
use noise_hybrid::{CipherState, Error, MAX_MESSAGE_LENGTH};

const KEY: [u8; 32] = [0; 32];
const MESSAGE: &[u8] = b"message";

fn create_state() -> CipherState {
    CipherState::new(&AesGcmCipher, &KEY)
}

#[test]
fn encrypts_each_message_differently() {
    let mut sender = create_state();

    let first = sender.encrypt_with_ad(b"", MESSAGE).unwrap();
    let second = sender.encrypt_with_ad(b"", MESSAGE).unwrap();

    assert_eq!(first.len(), MESSAGE.len() + 16);
    assert_ne!(first, second);
}

#[test]
fn decrypts_in_order_only() {
    let mut sender = create_state();
    let mut receiver = create_state();

    let first = sender.encrypt_with_ad(b"", MESSAGE).unwrap();
    let second = sender.encrypt_with_ad(b"", MESSAGE).unwrap();

    assert!(matches!(
        receiver.decrypt_with_ad(b"", &second),
        Err(Error::InvalidMessage(_))
    ));
    assert_eq!(receiver.decrypt_with_ad(b"", &first).unwrap(), MESSAGE);
    assert_eq!(receiver.decrypt_with_ad(b"", &second).unwrap(), MESSAGE);
    assert!(matches!(
        receiver.decrypt_with_ad(b"", &second),
        Err(Error::InvalidMessage(_))
    ));
}

#[test]
fn authenticates_associated_data() {
    let encrypted = create_state().encrypt_with_ad(b"one", MESSAGE).unwrap();

    assert!(matches!(
        create_state().decrypt_with_ad(b"two", &encrypted),
        Err(Error::InvalidMessage(_))
    ));
}

#[test]
fn limits_message_length() {
    let mut state = create_state();

    let longest = state
        .encrypt_with_ad(b"", &vec![0; MAX_MESSAGE_LENGTH - 16])
        .unwrap();

    assert_eq!(longest.len(), MAX_MESSAGE_LENGTH);
    assert_eq!(
        state
            .encrypt_with_ad(b"", &vec![0; MAX_MESSAGE_LENGTH - 15])
            .err(),
        Some(Error::MessageTooLong)
    );
    assert!(matches!(
        state.decrypt_with_ad(b"", &vec![0; MAX_MESSAGE_LENGTH + 1]),
        Err(Error::InvalidMessage(_))
    ));
}
