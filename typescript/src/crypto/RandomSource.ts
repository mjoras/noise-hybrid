import { randomBytes } from '@noble/hashes/utils.js';

/**
 * A source of random bytes.
 */
export type RandomSource = (length: number) => Uint8Array;

/**
 * The platform's cryptographic random number generator.
 */
export const systemRandom: RandomSource = length => randomBytes(length);
