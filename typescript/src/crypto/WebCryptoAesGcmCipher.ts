import { AeadCipher, AeadKey } from './AeadCipher.js';

const ALGORITHM    = 'AES-GCM';
const KEY_LENGTH   = 32;
const TAG_LENGTH   = 16;
const NONCE_LENGTH = 12;

/**
 * AES-256-GCM, as "AESGCM" in a Noise protocol name, using the Web
 * Cryptography API.
 */
export class WebCryptoAesGcmCipher implements AeadCipher {

  getName(): string {
    return 'AESGCM';
  }

  getKeyLength(): number {
    return KEY_LENGTH;
  }

  getTagLength(): number {
    return TAG_LENGTH;
  }

  async createKey(rawKey: Uint8Array): Promise<AeadKey> {
    return new WebCryptoAesGcmKey(await crypto.subtle.importKey('raw', copy(rawKey), ALGORITHM, false, ['encrypt', 'decrypt']));
  }
}

class WebCryptoAesGcmKey implements AeadKey {

  private readonly key: CryptoKey;

  constructor(key: CryptoKey) {
    this.key = key;
  }

  async encrypt(nonce: bigint, associatedData: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array> {
    return new Uint8Array(await crypto.subtle.encrypt(this.createParameters(nonce, associatedData), this.key, copy(plaintext)));
  }

  async decrypt(nonce: bigint, associatedData: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array> {
    return new Uint8Array(await crypto.subtle.decrypt(this.createParameters(nonce, associatedData), this.key, copy(ciphertext)));
  }

  private createParameters(nonce: bigint, associatedData: Uint8Array): AesGcmParams {
    return { name: ALGORITHM, iv: this.encodeNonce(nonce), additionalData: copy(associatedData), tagLength: TAG_LENGTH * 8 };
  }

  /**
   * @returns four zero bytes followed by the nonce, big-endian
   */
  private encodeNonce(nonce: bigint): Uint8Array<ArrayBuffer> {
    const encoded = new Uint8Array(NONCE_LENGTH);
    new DataView(encoded.buffer).setBigUint64(4, nonce);

    return encoded;
  }
}

/**
 * The Web Cryptography API only accepts views of an ArrayBuffer, which a
 * Uint8Array is not guaranteed to be.
 */
function copy(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Uint8Array(bytes);
}
