/**
 * A hash function, and the HKDF built on it.
 */
export interface Hash {

  /**
   * @returns the function's name in a Noise protocol name
   */
  getName(): string;

  getLength(): number;

  /**
   * @returns the hash of the concatenation of the parts
   */
  digest(...parts: Uint8Array[]): Uint8Array;

  /**
   * The Noise HKDF with two outputs.
   *
   * @returns two keys, each of {@link getLength} bytes
   */
  deriveKeys(chainingKey: Uint8Array, inputKeyMaterial: Uint8Array): [Uint8Array, Uint8Array];

}
