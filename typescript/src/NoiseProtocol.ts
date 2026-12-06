import { AeadCipher } from './crypto/AeadCipher.js';
import { CipherSuite } from './crypto/CipherSuite.js';
import { WebCryptoAesGcmCipher } from './crypto/WebCryptoAesGcmCipher.js';
import { NoiseKeyPair } from './keys/NoiseKeyPair.js';
import { NoisePublicKey } from './keys/NoisePublicKey.js';
import { HandshakePattern } from './pattern/HandshakePattern.js';

const PREFIX   = 'Noise';
const MODIFIER = 'mlkem';

/**
 * A Noise protocol: a handshake pattern and the algorithms that carry it
 * out, as named by a string such as
 *
 *   Noise_NX1mlkem_MLKEM1024+448_AESGCM_SHA512
 */
export class NoiseProtocol {

  private readonly pattern: HandshakePattern;
  private readonly suite:   CipherSuite;

  constructor(pattern: HandshakePattern, suite: CipherSuite) {
    this.pattern = pattern;
    this.suite   = suite;
  }

  /**
   * @param cipher the AES-GCM implementation to use, for platforms without
   *               the Web Cryptography API
   * @throws Error if the name is not that of a supported protocol
   */
  static forName(name: string, cipher: AeadCipher = new WebCryptoAesGcmCipher()): NoiseProtocol {
    const sections = NoiseProtocol.splitName(name);
    const suite    = CipherSuite.forName(sections.suite, cipher);
    const pattern  = HandshakePattern.values().find(candidate => candidate.getNameWith(MODIFIER) === sections.pattern);

    if (!pattern) {
      throw new Error(`Unsupported pattern: ${sections.pattern}`);
    }

    return new NoiseProtocol(pattern, suite);
  }

  /**
   * @returns the full protocol name, as mixed into the handshake hash
   */
  getName(): string {
    return `${PREFIX}_${this.pattern.getNameWith(MODIFIER)}_${this.suite.getName()}`;
  }

  getPattern(): HandshakePattern {
    return this.pattern;
  }

  getSuite(): CipherSuite {
    return this.suite;
  }

  /**
   * @returns a new key pair suitable for use as a static key
   */
  generateStaticKeyPair(): NoiseKeyPair {
    return this.suite.generateKeyPair();
  }

  /**
   * @param serialized a static public key, as given by {@link NoisePublicKey.serialize}
   * @throws InvalidKeyError if the bytes are not the length of a static public key
   */
  decodeStaticPublicKey(serialized: Uint8Array): NoisePublicKey {
    return this.suite.decodePublicKey(serialized);
  }

  private static splitName(name: string): { pattern: string, suite: string } {
    const [prefix, pattern, ...suite] = name.split('_');

    if (prefix !== PREFIX || pattern === undefined || suite.length === 0) {
      throw new Error(`Not a Noise protocol name: ${name}`);
    }

    return { pattern, suite: suite.join('_') };
  }
}
