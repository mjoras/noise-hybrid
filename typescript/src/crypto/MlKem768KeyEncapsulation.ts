import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { MlKemKeyEncapsulation } from './MlKemKeyEncapsulation.js';
import { RandomSource, systemRandom } from './RandomSource.js';

/**
 * ML-KEM-768, as "MLKEM768" in a Noise protocol name.
 *
 * Public keys are 1184 bytes, ciphertexts are 1088 bytes and shared
 * secrets are 32.
 */
export class MlKem768KeyEncapsulation extends MlKemKeyEncapsulation {

  constructor(random: RandomSource = systemRandom) {
    super('MLKEM768', ml_kem768, 1184, 2400, 1088, random);
  }
}
