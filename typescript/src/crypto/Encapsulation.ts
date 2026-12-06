/**
 * The result of encapsulating to a public key: a ciphertext for its owner,
 * and the secret the ciphertext carries.
 */
export class Encapsulation {

  private readonly ciphertext:   Uint8Array;
  private readonly sharedSecret: Uint8Array;

  constructor(ciphertext: Uint8Array, sharedSecret: Uint8Array) {
    this.ciphertext   = ciphertext;
    this.sharedSecret = sharedSecret;
  }

  getCiphertext(): Uint8Array {
    return this.ciphertext;
  }

  getSharedSecret(): Uint8Array {
    return this.sharedSecret;
  }
}
