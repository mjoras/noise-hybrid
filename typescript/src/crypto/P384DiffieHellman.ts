import { p384 } from '@noble/curves/nist.js';
import { NistDiffieHellman } from './NistDiffieHellman.js';
import { RandomSource, systemRandom } from './RandomSource.js';

/**
 * NIST P-384, as "P384" in a Noise protocol name.
 *
 * Private keys are 48 bytes, public keys are 97 bytes and shared secrets
 * are 48.
 */
export class P384DiffieHellman extends NistDiffieHellman {

  constructor(random: RandomSource = systemRandom) {
    super('P384', p384, 48, 0xff, random);
  }
}
