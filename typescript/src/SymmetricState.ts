import { CipherState } from './CipherState.js';
import { CipherStatePair } from './CipherStatePair.js';
import { CipherSuite } from './crypto/CipherSuite.js';
import { Role } from './pattern/Role.js';

const NO_KEY_MATERIAL = new Uint8Array(0);

/**
 * The running state of a handshake: a hash of everything sent and received,
 * and a chaining key that absorbs each shared secret.
 */
export class SymmetricState {

  private readonly suite: CipherSuite;

  private chainingKey:   Uint8Array;
  private handshakeHash: Uint8Array;
  private cipherState:   CipherState | null;

  constructor(suite: CipherSuite, protocolName: string) {
    this.suite         = suite;
    this.handshakeHash = this.createInitialHash(new TextEncoder().encode(protocolName));
    this.chainingKey   = this.handshakeHash;
    this.cipherState   = null;
  }

  mixHash(data: Uint8Array): void {
    this.handshakeHash = this.suite.getHash().digest(this.handshakeHash, data);
  }

  mixKey(inputKeyMaterial: Uint8Array): void {
    const [chainingKey, cipherKey] = this.suite.getHash().deriveKeys(this.chainingKey, inputKeyMaterial);

    this.chainingKey = chainingKey;
    this.cipherState = this.createCipherState(cipherKey);
  }

  /**
   * @returns the ciphertext, or the plaintext itself if no key has been mixed yet
   */
  async encryptAndHash(plaintext: Uint8Array): Promise<Uint8Array> {
    const ciphertext = this.cipherState ? await this.cipherState.encryptWithAd(this.handshakeHash, plaintext) : plaintext;
    this.mixHash(ciphertext);

    return ciphertext;
  }

  async decryptAndHash(ciphertext: Uint8Array): Promise<Uint8Array> {
    const plaintext = this.cipherState ? await this.cipherState.decryptWithAd(this.handshakeHash, ciphertext) : ciphertext;
    this.mixHash(ciphertext);

    return plaintext;
  }

  /**
   * @returns the length {@link encryptAndHash} would currently give a plaintext of the given length
   */
  getEncryptedLength(plaintextLength: number): number {
    return this.cipherState ? plaintextLength + this.suite.getCipher().getTagLength() : plaintextLength;
  }

  /**
   * @returns the transport states, arranged for the given role
   */
  split(role: Role): CipherStatePair {
    const [first, second]      = this.suite.getHash().deriveKeys(this.chainingKey, NO_KEY_MATERIAL);
    const initiatorToResponder = this.createCipherState(first);
    const responderToInitiator = this.createCipherState(second);

    return role === Role.INITIATOR ? new CipherStatePair(initiatorToResponder, responderToInitiator)
                                   : new CipherStatePair(responderToInitiator, initiatorToResponder);
  }

  getHandshakeHash(): Uint8Array {
    return this.handshakeHash.slice();
  }

  private createInitialHash(protocolName: Uint8Array): Uint8Array {
    const hashLength = this.suite.getHash().getLength();

    if (protocolName.length > hashLength) {
      return this.suite.getHash().digest(protocolName);
    }

    const padded = new Uint8Array(hashLength);
    padded.set(protocolName);

    return padded;
  }

  private createCipherState(derivedKey: Uint8Array): CipherState {
    return new CipherState(this.suite.getCipher(), derivedKey.slice(0, this.suite.getCipher().getKeyLength()));
  }
}
