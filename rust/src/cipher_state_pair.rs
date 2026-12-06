use crate::CipherState;

/// The two directions of an established channel, from one party's side.
pub struct CipherStatePair {
    sender: CipherState,
    receiver: CipherState,
}

impl CipherStatePair {
    pub fn new(sender: CipherState, receiver: CipherState) -> Self {
        Self { sender, receiver }
    }

    /// The state that encrypts messages to the peer.
    pub fn sender(&mut self) -> &mut CipherState {
        &mut self.sender
    }

    /// The state that decrypts messages from the peer.
    pub fn receiver(&mut self) -> &mut CipherState {
        &mut self.receiver
    }

    /// Separates the sender from the receiver, so that each can be owned by
    /// a different task.
    pub fn into_parts(self) -> (CipherState, CipherState) {
        (self.sender, self.receiver)
    }
}
