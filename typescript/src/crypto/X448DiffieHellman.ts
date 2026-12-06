import { x448 } from '@noble/curves/ed448.js';
import { InvalidKeyError } from '../errors.js';
import { DiffieHellman } from './DiffieHellman.js';
import { RandomSource, systemRandom } from './RandomSource.js';
import { RawKeyPair } from './RawKeyPair.js';

const KEY_LENGTH = 56;

/**
 * X448, as "448" in a Noise protocol name.
 */
export class X448DiffieHellman implements DiffieHellman {

  private readonly random: RandomSource;

  constructor(random: RandomSource = systemRandom) {
    this.random = random;
  }

  getName(): string {
    return '448';
  }

  getPublicKeyLength(): number {
    return KEY_LENGTH;
  }

  getPrivateKeyLength(): number {
    return KEY_LENGTH;
  }

  generateKeyPair(): RawKeyPair {
    const privateKey = this.random(KEY_LENGTH);

    return { privateKey, publicKey: x448.getPublicKey(privateKey) };
  }

  /**
   * A shared secret that is all zeros is rejected, as the specification
   * requires.
   */
  agree(privateKey: Uint8Array, publicKey: Uint8Array): Uint8Array {
    if (publicKey.length !== KEY_LENGTH) {
      throw new InvalidKeyError(`Expected ${KEY_LENGTH} bytes for X448 public key, got ${publicKey.length}`);
    }

    const sharedSecret = this.computeSharedSecret(privateKey, publicKey);

    if (sharedSecret.every(byte => byte === 0)) {
      throw new InvalidKeyError('Point has small order');
    }

    return sharedSecret;
  }

  private computeSharedSecret(privateKey: Uint8Array, publicKey: Uint8Array): Uint8Array {
    try {
      return x448.getSharedSecret(privateKey, publicKey);
    } catch (error) {
      throw new InvalidKeyError('Invalid X448 public key', { cause: error });
    }
  }
}
