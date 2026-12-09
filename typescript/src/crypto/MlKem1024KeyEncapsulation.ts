import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { MlKemKeyEncapsulation } from './MlKemKeyEncapsulation.js';
import { RandomSource, systemRandom } from './RandomSource.js';

/**
 * ML-KEM-1024, as "MLKEM1024" in a Noise protocol name.
 *
 * Public keys are 1568 bytes, ciphertexts are 1568 bytes and shared
 * secrets are 32.
 */
export class MlKem1024KeyEncapsulation extends MlKemKeyEncapsulation {

  constructor(random: RandomSource = systemRandom) {
    super('MLKEM1024', ml_kem1024, 1568, 3168, 1568, random);
  }
}
