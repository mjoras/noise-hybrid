import { InvalidKeyError } from '../errors.js';
import { DiffieHellman } from './DiffieHellman.js';
import { RandomSource } from './RandomSource.js';
import { RawKeyPair } from './RawKeyPair.js';

const UNCOMPRESSED = 0x04;

/**
 * The parts of a NIST curve implementation that Diffie-Hellman needs.
 */
export interface NistCurve {
  getPublicKey(privateKey: Uint8Array, isCompressed: boolean): Uint8Array;
  getSharedSecret(privateKey: Uint8Array, publicKey: Uint8Array, isCompressed: boolean): Uint8Array;
  utils: { isValidSecretKey(privateKey: Uint8Array): boolean };
}

/**
 * Diffie-Hellman on a NIST curve.
 *
 * A private key is a big-endian scalar. A public key is an uncompressed
 * point: the byte 0x04, then the x and y coordinates, each the length of a
 * scalar. A shared secret is the x-coordinate of the agreed point.
 */
export abstract class NistDiffieHellman implements DiffieHellman {

  private readonly name:         string;
  private readonly curve:        NistCurve;
  private readonly scalarLength: number;
  private readonly topByteMask:  number;
  private readonly random:       RandomSource;

  /**
   * @param topByteMask the bits of a scalar's first byte that the group
   *                    order reaches
   */
  protected constructor(name: string, curve: NistCurve, scalarLength: number, topByteMask: number, random: RandomSource) {
    this.name         = name;
    this.curve        = curve;
    this.scalarLength = scalarLength;
    this.topByteMask  = topByteMask;
    this.random       = random;
  }

  getName(): string {
    return this.name;
  }

  getPublicKeyLength(): number {
    return 1 + 2 * this.scalarLength;
  }

  getPrivateKeyLength(): number {
    return this.scalarLength;
  }

  generateKeyPair(): RawKeyPair {
    const privateKey = this.generatePrivateKey();

    return { privateKey, publicKey: this.curve.getPublicKey(privateKey, false) };
  }

  /**
   * A point that is not on the curve is rejected. The curve has prime
   * order, so there are no points of small order to rule out.
   */
  agree(privateKey: Uint8Array, publicKey: Uint8Array): Uint8Array {
    if (publicKey.length !== this.getPublicKeyLength() || publicKey[0] !== UNCOMPRESSED) {
      throw new InvalidKeyError(`Expected a ${this.getPublicKeyLength()} byte uncompressed point for ${this.name} public key`);
    }

    try {
      return this.curve.getSharedSecret(privateKey, publicKey, true).slice(1);
    } catch (error) {
      throw new InvalidKeyError(`Invalid ${this.name} public key`, { cause: error });
    }
  }

  /**
   * Draws a scalar's worth of bytes and clears any bits above the group
   * order's length, then draws again in the unlikely case that the result
   * is zero or not below the order.
   */
  private generatePrivateKey(): Uint8Array {
    for (;;) {
      const candidate = Uint8Array.from(this.random(this.scalarLength));
      candidate[0]! &= this.topByteMask;

      if (this.curve.utils.isValidSecretKey(candidate)) {
        return candidate;
      }
    }
  }
}
