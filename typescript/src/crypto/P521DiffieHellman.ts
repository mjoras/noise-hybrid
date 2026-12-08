import { p521 } from '@noble/curves/nist.js';
import { NistDiffieHellman } from './NistDiffieHellman.js';
import { RandomSource, systemRandom } from './RandomSource.js';

/**
 * NIST P-521, as "P521" in a Noise protocol name.
 *
 * Private keys are 66 bytes, of which the group order reaches 521 bits.
 * Public keys are 133 bytes and shared secrets are 66.
 */
export class P521DiffieHellman extends NistDiffieHellman {

  constructor(random: RandomSource = systemRandom) {
    super('P521', p521, 66, 0x01, random);
  }
}
