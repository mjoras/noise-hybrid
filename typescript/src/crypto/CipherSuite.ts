import { InvalidKeyError } from '../errors.js';
import { NoiseKeyPair } from '../keys/NoiseKeyPair.js';
import { NoisePublicKey } from '../keys/NoisePublicKey.js';
import { AeadCipher } from './AeadCipher.js';
import { DiffieHellman } from './DiffieHellman.js';
import { DiffieHellmanKeyEncapsulation } from './DiffieHellmanKeyEncapsulation.js';
import { Hash } from './Hash.js';
import { HybridKeyEncapsulation } from './HybridKeyEncapsulation.js';
import { KeyEncapsulation } from './KeyEncapsulation.js';
import { MlKem1024KeyEncapsulation } from './MlKem1024KeyEncapsulation.js';
import { MlKem768KeyEncapsulation } from './MlKem768KeyEncapsulation.js';
import { P384DiffieHellman } from './P384DiffieHellman.js';
import { P521DiffieHellman } from './P521DiffieHellman.js';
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
   *             "MLKEM1024+448_AESGCM_SHA512". The KEM is "MLKEM768" or
   *             "MLKEM1024", a plus sign, and "448", "P384" or "P521".
   * @param cipher the AES-GCM implementation to use, for platforms without
   *               the Web Cryptography API
   * @param random the source of randomness for keys and encapsulations
   * @throws Error if the suite is not supported
   */
  static forName(name: string, cipher: AeadCipher = new WebCryptoAesGcmCipher(), random: RandomSource = systemRandom): CipherSuite {
    const suite = [new MlKem768KeyEncapsulation(random), new MlKem1024KeyEncapsulation(random)]
      .flatMap(mlKem => [new X448DiffieHellman(random), new P384DiffieHellman(random), new P521DiffieHellman(random)]
        .map(diffieHellman => CipherSuite.withHybrid(mlKem, diffieHellman, cipher)))
      .find(candidate => candidate.getName() === name);

    if (!suite) {
      throw new Error(`Unsupported cipher suite: ${name}`);
    }

    return suite;
  }

  private static withHybrid(mlKem: KeyEncapsulation, diffieHellman: DiffieHellman, cipher: AeadCipher): CipherSuite {
    const keyEncapsulation = new HybridKeyEncapsulation(mlKem, new DiffieHellmanKeyEncapsulation(diffieHellman));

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
