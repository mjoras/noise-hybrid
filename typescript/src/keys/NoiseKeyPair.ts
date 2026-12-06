import { NoisePublicKey } from './NoisePublicKey.js';

/**
 * A public key and its private key.
 */
export class NoiseKeyPair {

  private readonly publicKey:  NoisePublicKey;
  private readonly privateKey: Uint8Array;

  constructor(publicKey: NoisePublicKey, privateKey: Uint8Array) {
    this.publicKey  = publicKey;
    this.privateKey = privateKey;
  }

  getPublicKey(): NoisePublicKey {
    return this.publicKey;
  }

  getPrivateKey(): Uint8Array {
    return this.privateKey;
  }
}
