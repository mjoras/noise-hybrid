import { DiffieHellman } from './DiffieHellman.js';
import { Encapsulation } from './Encapsulation.js';
import { KeyEncapsulation } from './KeyEncapsulation.js';
import { RawKeyPair } from './RawKeyPair.js';

/**
 * A Diffie-Hellman function used as a KEM.
 *
 * To encapsulate is to make a key pair for the occasion: its public key is
 * the ciphertext, and its agreement with the recipient's key is the secret.
 */
export class DiffieHellmanKeyEncapsulation implements KeyEncapsulation {

  private readonly diffieHellman: DiffieHellman;

  constructor(diffieHellman: DiffieHellman) {
    this.diffieHellman = diffieHellman;
  }

  getName(): string {
    return this.diffieHellman.getName();
  }

  getPublicKeyLength(): number {
    return this.diffieHellman.getPublicKeyLength();
  }

  getPrivateKeyLength(): number {
    return this.diffieHellman.getPrivateKeyLength();
  }

  getCiphertextLength(): number {
    return this.diffieHellman.getPublicKeyLength();
  }

  generateKeyPair(): RawKeyPair {
    return this.diffieHellman.generateKeyPair();
  }

  encapsulate(publicKey: Uint8Array): Encapsulation {
    const fresh = this.diffieHellman.generateKeyPair();

    return new Encapsulation(fresh.publicKey, this.diffieHellman.agree(fresh.privateKey, publicKey));
  }

  decapsulate(privateKey: Uint8Array, ciphertext: Uint8Array): Uint8Array {
    return this.diffieHellman.agree(privateKey, ciphertext);
  }
}
