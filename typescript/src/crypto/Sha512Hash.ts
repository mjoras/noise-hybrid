import { hmac } from '@noble/hashes/hmac.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { Hash } from './Hash.js';

/**
 * SHA-512, as "SHA512" in a Noise protocol name.
 */
export class Sha512Hash implements Hash {

  getName(): string {
    return 'SHA512';
  }

  getLength(): number {
    return 64;
  }

  digest(...parts: Uint8Array[]): Uint8Array {
    const digest = sha512.create();

    for (const part of parts) {
      digest.update(part);
    }

    return digest.digest();
  }

  deriveKeys(chainingKey: Uint8Array, inputKeyMaterial: Uint8Array): [Uint8Array, Uint8Array] {
    const tempKey = this.hmac(chainingKey, inputKeyMaterial);
    const first   = this.hmac(tempKey, Uint8Array.of(0x01));
    const second  = this.hmac(tempKey, first, Uint8Array.of(0x02));

    return [first, second];
  }

  private hmac(key: Uint8Array, ...parts: Uint8Array[]): Uint8Array {
    const mac = hmac.create(sha512, key);

    for (const part of parts) {
      mac.update(part);
    }

    return mac.digest();
  }
}
