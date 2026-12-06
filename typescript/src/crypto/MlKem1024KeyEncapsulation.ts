import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { InvalidKeyError } from '../errors.js';
import { Encapsulation } from './Encapsulation.js';
import { KeyEncapsulation } from './KeyEncapsulation.js';
import { RandomSource, systemRandom } from './RandomSource.js';
import { RawKeyPair } from './RawKeyPair.js';

const PUBLIC_KEY_LENGTH    = 1568;
const PRIVATE_KEY_LENGTH   = 3168;
const CIPHERTEXT_LENGTH    = 1568;
const KEY_SEED_LENGTH      = 64;
const ENCAPSULATION_LENGTH = 32;
const COEFFICIENTS_LENGTH  = 1536;
const MODULUS              = 3329;

/**
 * ML-KEM-1024, as "MLKEM1024" in a Noise protocol name.
 */
export class MlKem1024KeyEncapsulation implements KeyEncapsulation {

  private readonly random: RandomSource;

  constructor(random: RandomSource = systemRandom) {
    this.random = random;
  }

  getName(): string {
    return 'MLKEM1024';
  }

  getPublicKeyLength(): number {
    return PUBLIC_KEY_LENGTH;
  }

  getPrivateKeyLength(): number {
    return PRIVATE_KEY_LENGTH;
  }

  getCiphertextLength(): number {
    return CIPHERTEXT_LENGTH;
  }

  generateKeyPair(): RawKeyPair {
    const { publicKey, secretKey } = ml_kem1024.keygen(this.random(KEY_SEED_LENGTH));

    return { publicKey, privateKey: secretKey };
  }

  encapsulate(publicKey: Uint8Array): Encapsulation {
    if (publicKey.length !== PUBLIC_KEY_LENGTH) {
      throw new InvalidKeyError(`Expected ${PUBLIC_KEY_LENGTH} bytes for ML-KEM public key, got ${publicKey.length}`);
    }

    if (!this.isReduced(publicKey)) {
      throw new InvalidKeyError('Coefficients in ML-KEM public key not in specified range');
    }

    const { cipherText, sharedSecret } = ml_kem1024.encapsulate(publicKey, this.random(ENCAPSULATION_LENGTH));

    return new Encapsulation(cipherText, sharedSecret);
  }

  decapsulate(privateKey: Uint8Array, ciphertext: Uint8Array): Uint8Array {
    return ml_kem1024.decapsulate(ciphertext, privateKey);
  }

  /**
   * The modulus check FIPS 203 requires before encapsulating: every
   * coefficient of the key must be less than the modulus. The underlying
   * library does not reject keys that fail it.
   *
   * Coefficients are 12 bits each, packed little-endian two to every three
   * bytes.
   */
  private isReduced(publicKey: Uint8Array): boolean {
    for (let i = 0; i < COEFFICIENTS_LENGTH; i += 3) {
      const first  = publicKey[i] | ((publicKey[i + 1] & 0x0F) << 8);
      const second = (publicKey[i + 1] >> 4) | (publicKey[i + 2] << 4);

      if (first >= MODULUS || second >= MODULUS) {
        return false;
      }
    }

    return true;
  }
}
