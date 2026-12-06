/**
 * A key pair of a single algorithm, in its raw encoding.
 */
export interface RawKeyPair {
  readonly publicKey:  Uint8Array;
  readonly privateKey: Uint8Array;
}
