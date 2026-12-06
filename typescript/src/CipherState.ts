import { AeadCipher, AeadKey } from './crypto/AeadCipher.js';
import { InvalidMessageError } from './errors.js';

const RESERVED_NONCE     = 0xFFFFFFFFFFFFFFFFn;
const NO_ASSOCIATED_DATA = new Uint8Array(0);

/**
 * One direction of an encrypted channel: a key and the count of messages
 * encrypted under it.
 *
 * Messages must be decrypted in the order they were encrypted. Calls are
 * carried out one at a time in the order they are made, so they need not be
 * awaited before the next is made.
 */
export class CipherState {

  static readonly MAX_MESSAGE_LENGTH = 65535;

  private readonly tagLength: number;
  private readonly key:       Promise<AeadKey>;

  private nonce: bigint;
  private queue: Promise<unknown>;

  constructor(cipher: AeadCipher, key: Uint8Array) {
    this.tagLength = cipher.getTagLength();
    this.key       = cipher.createKey(key);
    this.nonce     = 0n;
    this.queue     = Promise.resolve();
  }

  /**
   * @param associatedData data to authenticate but not encrypt, or null for none
   * @returns the ciphertext, longer than the plaintext by the cipher's tag
   */
  encryptWithAd(associatedData: Uint8Array | null, plaintext: Uint8Array): Promise<Uint8Array> {
    if (plaintext.length + this.tagLength > CipherState.MAX_MESSAGE_LENGTH) {
      return Promise.reject(new Error(`Plaintext too long: ${plaintext.length}`));
    }

    return this.enqueue(() => this.encrypt(associatedData ?? NO_ASSOCIATED_DATA, plaintext));
  }

  /**
   * A message that fails to decrypt does not count: the next message is
   * decrypted with the same nonce.
   *
   * @param associatedData the data authenticated with the message, or null for none
   * @throws InvalidMessageError if the ciphertext does not authenticate
   */
  decryptWithAd(associatedData: Uint8Array | null, ciphertext: Uint8Array): Promise<Uint8Array> {
    if (ciphertext.length > CipherState.MAX_MESSAGE_LENGTH) {
      return Promise.reject(new InvalidMessageError(`Ciphertext too long: ${ciphertext.length}`));
    }

    return this.enqueue(() => this.decrypt(associatedData ?? NO_ASSOCIATED_DATA, ciphertext));
  }

  private async encrypt(associatedData: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array> {
    const key        = await this.key;
    const ciphertext = await key.encrypt(this.nextNonce(), associatedData, plaintext);
    this.nonce++;

    return ciphertext;
  }

  private async decrypt(associatedData: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array> {
    const key       = await this.key;
    const plaintext = await this.authenticate(key, this.nextNonce(), associatedData, ciphertext);
    this.nonce++;

    return plaintext;
  }

  private async authenticate(key: AeadKey, nonce: bigint, associatedData: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array> {
    try {
      return await key.decrypt(nonce, associatedData, ciphertext);
    } catch (error) {
      throw new InvalidMessageError('Message does not authenticate', { cause: error });
    }
  }

  private nextNonce(): bigint {
    if (this.nonce === RESERVED_NONCE) {
      throw new Error('Nonces exhausted');
    }

    return this.nonce;
  }

  /**
   * Runs an operation once every earlier one has finished, whether or not
   * it succeeded.
   */
  private enqueue<T>(operation: () => Promise<T>): Promise<T> {
    const result = this.queue.then(operation);
    this.queue = result.catch(() => undefined);

    return result;
  }
}
