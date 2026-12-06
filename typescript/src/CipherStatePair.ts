import { CipherState } from './CipherState.js';

/**
 * The two directions of an established channel, from one party's side.
 */
export class CipherStatePair {

  private readonly sender:   CipherState;
  private readonly receiver: CipherState;

  constructor(sender: CipherState, receiver: CipherState) {
    this.sender   = sender;
    this.receiver = receiver;
  }

  /**
   * @returns the state that encrypts messages to the peer
   */
  getSender(): CipherState {
    return this.sender;
  }

  /**
   * @returns the state that decrypts messages from the peer
   */
  getReceiver(): CipherState {
    return this.receiver;
  }
}
