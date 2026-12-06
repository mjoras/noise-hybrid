import { Encapsulation } from './Encapsulation.js';
import { RawKeyPair } from './RawKeyPair.js';

/**
 * A key encapsulation mechanism, with public keys and ciphertexts in their
 * wire encoding.
 */
export interface KeyEncapsulation {

  /**
   * @returns the mechanism's name in a Noise protocol name
   */
  getName(): string;

  getPublicKeyLength(): number;

  getPrivateKeyLength(): number;

  getCiphertextLength(): number;

  generateKeyPair(): RawKeyPair;

  /**
   * @throws InvalidKeyError if the public key is malformed
   */
  encapsulate(publicKey: Uint8Array): Encapsulation;

  /**
   * @param ciphertext a ciphertext of exactly {@link getCiphertextLength} bytes
   * @throws InvalidKeyError if the ciphertext carries a malformed key
   */
  decapsulate(privateKey: Uint8Array, ciphertext: Uint8Array): Uint8Array;

}
