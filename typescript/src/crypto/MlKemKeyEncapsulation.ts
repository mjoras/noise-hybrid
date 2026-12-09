import { InvalidKeyError } from '../errors.js';
import { Encapsulation } from './Encapsulation.js';
import { KeyEncapsulation } from './KeyEncapsulation.js';
import { RandomSource } from './RandomSource.js';
import { RawKeyPair } from './RawKeyPair.js';

const KEY_SEED_LENGTH      = 64;
const ENCAPSULATION_LENGTH = 32;
const PUBLIC_SEED_LENGTH   = 32;
const MODULUS              = 3329;

/**
 * The parts of an ML-KEM implementation that key encapsulation needs.
 */
export interface MlKem {
  keygen(seed: Uint8Array): { publicKey: Uint8Array, secretKey: Uint8Array };
  encapsulate(publicKey: Uint8Array, randomness: Uint8Array): { cipherText: Uint8Array, sharedSecret: Uint8Array };
  decapsulate(ciphertext: Uint8Array, privateKey: Uint8Array): Uint8Array;
}

/**
 * ML-KEM, with one of the parameter sets of FIPS 203.
 */
export abstract class MlKemKeyEncapsulation implements KeyEncapsulation {

  private readonly name:             string;
  private readonly kem:              MlKem;
  private readonly publicKeyLength:  number;
  private readonly privateKeyLength: number;
  private readonly ciphertextLength: number;
  private readonly random:           RandomSource;

  protected constructor(name: string, kem: MlKem, publicKeyLength: number, privateKeyLength: number, ciphertextLength: number, random: RandomSource) {
    this.name             = name;
    this.kem              = kem;
    this.publicKeyLength  = publicKeyLength;
    this.privateKeyLength = privateKeyLength;
    this.ciphertextLength = ciphertextLength;
    this.random           = random;
  }

  getName(): string {
    return this.name;
  }

  getPublicKeyLength(): number {
    return this.publicKeyLength;
  }

  getPrivateKeyLength(): number {
    return this.privateKeyLength;
  }

  getCiphertextLength(): number {
    return this.ciphertextLength;
  }

  generateKeyPair(): RawKeyPair {
    const { publicKey, secretKey } = this.kem.keygen(this.random(KEY_SEED_LENGTH));

    return { publicKey, privateKey: secretKey };
  }

  encapsulate(publicKey: Uint8Array): Encapsulation {
    if (publicKey.length !== this.publicKeyLength) {
      throw new InvalidKeyError(`Expected ${this.publicKeyLength} bytes for ML-KEM public key, got ${publicKey.length}`);
    }

    if (!this.isReduced(publicKey)) {
      throw new InvalidKeyError('Coefficients in ML-KEM public key not in specified range');
    }

    const { cipherText, sharedSecret } = this.kem.encapsulate(publicKey, this.random(ENCAPSULATION_LENGTH));

    return new Encapsulation(cipherText, sharedSecret);
  }

  decapsulate(privateKey: Uint8Array, ciphertext: Uint8Array): Uint8Array {
    return this.kem.decapsulate(ciphertext, privateKey);
  }

  /**
   * The modulus check FIPS 203 requires before encapsulating: every
   * coefficient of the key must be less than the modulus. The underlying
   * library does not reject keys that fail it.
   *
   * Coefficients are 12 bits each, packed little-endian two to every three
   * bytes. They fill the key up to the seed that ends it.
   */
  private isReduced(publicKey: Uint8Array): boolean {
    for (let i = 0; i < this.publicKeyLength - PUBLIC_SEED_LENGTH; i += 3) {
      const first  = publicKey[i] | ((publicKey[i + 1] & 0x0F) << 8);
      const second = (publicKey[i + 1] >> 4) | (publicKey[i + 2] << 4);

      if (first >= MODULUS || second >= MODULUS) {
        return false;
      }
    }

    return true;
  }
}
