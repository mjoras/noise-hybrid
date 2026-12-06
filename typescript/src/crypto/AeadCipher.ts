/**
 * An AEAD cipher keyed by a Noise 64-bit nonce.
 *
 * Encryption is asynchronous so that an implementation can use the
 * platform's native cipher.
 */
export interface AeadCipher {

  /**
   * @returns the cipher's name in a Noise protocol name
   */
  getName(): string;

  getKeyLength(): number;

  getTagLength(): number;

  /**
   * @param rawKey a key of {@link getKeyLength} bytes
   */
  createKey(rawKey: Uint8Array): Promise<AeadKey>;

}

/**
 * A key that has been prepared for use with its cipher.
 */
export interface AeadKey {

  encrypt(nonce: bigint, associatedData: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array>;

  /**
   * Rejects if the ciphertext does not authenticate.
   */
  decrypt(nonce: bigint, associatedData: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array>;

}
