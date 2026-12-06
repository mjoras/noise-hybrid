import { RawKeyPair } from './RawKeyPair.js';

/**
 * A Diffie-Hellman function, with public keys in their wire encoding.
 */
export interface DiffieHellman {

  /**
   * @returns the function's name in a Noise protocol name
   */
  getName(): string;

  getPublicKeyLength(): number;

  getPrivateKeyLength(): number;

  generateKeyPair(): RawKeyPair;

  /**
   * @throws InvalidKeyError if the public key is malformed or the shared secret is all zeros
   */
  agree(privateKey: Uint8Array, publicKey: Uint8Array): Uint8Array;

}
