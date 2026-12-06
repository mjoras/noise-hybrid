package org.moxie.noise;

/**
 * The two directions of an established channel, from one party's side.
 */
public class CipherStatePair {

  private final CipherState sender;
  private final CipherState receiver;

  public CipherStatePair(CipherState sender, CipherState receiver) {
    this.sender   = sender;
    this.receiver = receiver;
  }

  /**
   * @return the state that encrypts messages to the peer
   */
  public CipherState getSender() {
    return sender;
  }

  /**
   * @return the state that decrypts messages from the peer
   */
  public CipherState getReceiver() {
    return receiver;
  }
}
