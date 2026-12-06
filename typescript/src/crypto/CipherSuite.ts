import { InvalidKeyError } from '../errors.js';
import { NoiseKeyPair } from '../keys/NoiseKeyPair.js';
import { NoisePublicKey } from '../keys/NoisePublicKey.js';
import { AeadCipher } from './AeadCipher.js';
import { DiffieHellmanKeyEncapsulation } from './DiffieHellmanKeyEncapsulation.js';
import { Hash } from './Hash.js';
import { HybridKeyEncapsulation } from './HybridKeyEncapsulation.js';
import { KeyEncapsulation } from './KeyEncapsulation.js';
import { MlKem1024KeyEncapsulation } from './MlKem1024KeyEncapsulation.js';
import { RandomSource, systemRandom } from './RandomSource.js';
import { Sha512Hash } from './Sha512Hash.js';
import { WebCryptoAesGcmCipher } from './WebCryptoAesGcmCipher.js';
import { X448DiffieHellman } from './X448DiffieHellman.js';

/**
 * The algorithms of a Noise protocol, and the keys built from them.
 */
export class CipherSuite {

  private readonly keyEncapsulation: KeyEncapsulation;
  private readonly cipher:           AeadCipher;
  private readonly hash:             Hash;

  constructor(keyEncapsulation: KeyEncapsulation, cipher: AeadCipher, hash: Hash) {
    this.keyEncapsulation = keyEncapsulation;
    this.cipher           = cipher;
    this.hash             = hash;
  }

  /**
   * @param name the algorithm sections of a Noise protocol name, such as
   *             "MLKEM1024+448_AESGCM_SHA512"
   * @param cipher the AES-GCM implementation to use, for platforms without
   *               the Web Cryptography API
   * @throws Error if the suite is not supported
   */
  static forName(name: string, cipher: AeadCipher = new WebCryptoAesGcmCipher()): CipherSuite {
    const suite = CipherSuite.create(cipher);

    if (suite.getName() !== name) {
      throw new Error(`Unsupported cipher suite: ${name}`);
    }

    return suite;
  }

  /**
   * @param cipher the AES-GCM implementation to use
   * @param random the source of randomness for keys and encapsulations
   * @returns the suite of ML-KEM-1024 with X448, AES-256-GCM and SHA-512
   */
  static create(cipher: AeadCipher = new WebCryptoAesGcmCipher(), random: RandomSource = systemRandom): CipherSuite {
    const keyEncapsulation = new HybridKeyEncapsulation(new MlKem1024KeyEncapsulation(random), new DiffieHellmanKeyEncapsulation(new X448DiffieHellman(random)));

    return new CipherSuite(keyEncapsulation, cipher, new Sha512Hash());
  }

  getName(): string {
    return `${this.keyEncapsulation.getName()}_${this.cipher.getName()}_${this.hash.getName()}`;
  }

  getKeyEncapsulation(): KeyEncapsulation {
    return this.keyEncapsulation;
  }

  getCipher(): AeadCipher {
    return this.cipher;
  }

  getHash(): Hash {
    return this.hash;
  }

  getPublicKeyLength(): number {
    return this.keyEncapsulation.getPublicKeyLength();
  }

  generateKeyPair(): NoiseKeyPair {
    const keyPair = this.keyEncapsulation.generateKeyPair();

    return new NoiseKeyPair(new NoisePublicKey(keyPair.publicKey), keyPair.privateKey);
  }

  /**
   * @throws InvalidKeyError if the bytes are not the length of a public key
   */
  decodePublicKey(serialized: Uint8Array): NoisePublicKey {
    if (serialized.length !== this.getPublicKeyLength()) {
      throw new InvalidKeyError(`Expected ${this.getPublicKeyLength()} byte public key, got ${serialized.length}`);
    }

    return new NoisePublicKey(serialized);
  }
}
