/**
 * A public key as it appears on the wire.
 */
export class NoisePublicKey {

  private readonly key: Uint8Array;

  constructor(key: Uint8Array) {
    this.key = key.slice();
  }

  serialize(): Uint8Array {
    return this.key.slice();
  }

  equals(other: NoisePublicKey): boolean {
    return this.key.length === other.key.length && this.key.every((byte, index) => byte === other.key[index]);
  }
}
