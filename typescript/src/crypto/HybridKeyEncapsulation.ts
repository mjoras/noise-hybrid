import { InvalidKeyError } from '../errors.js';
import { Encapsulation } from './Encapsulation.js';
import { KeyEncapsulation } from './KeyEncapsulation.js';
import { RawKeyPair } from './RawKeyPair.js';

/**
 * Two KEMs used as one.
 *
 * Every public key, private key, ciphertext and shared secret is the first
 * mechanism's followed by the second's, so the shared secret is unknown to
 * anyone who has not broken both.
 */
export class HybridKeyEncapsulation implements KeyEncapsulation {

  private readonly first:  KeyEncapsulation;
  private readonly second: KeyEncapsulation;

  constructor(first: KeyEncapsulation, second: KeyEncapsulation) {
    this.first  = first;
    this.second = second;
  }

  getName(): string {
    return `${this.first.getName()}+${this.second.getName()}`;
  }

  getPublicKeyLength(): number {
    return this.first.getPublicKeyLength() + this.second.getPublicKeyLength();
  }

  getPrivateKeyLength(): number {
    return this.first.getPrivateKeyLength() + this.second.getPrivateKeyLength();
  }

  getCiphertextLength(): number {
    return this.first.getCiphertextLength() + this.second.getCiphertextLength();
  }

  generateKeyPair(): RawKeyPair {
    const first  = this.first.generateKeyPair();
    const second = this.second.generateKeyPair();

    return { publicKey: concat(first.publicKey, second.publicKey), privateKey: concat(first.privateKey, second.privateKey) };
  }

  encapsulate(publicKey: Uint8Array): Encapsulation {
    if (publicKey.length !== this.getPublicKeyLength()) {
      throw new InvalidKeyError(`Expected ${this.getPublicKeyLength()} bytes for ${this.getName()} public key, got ${publicKey.length}`);
    }

    const split  = this.first.getPublicKeyLength();
    const first  = this.first.encapsulate(publicKey.slice(0, split));
    const second = this.second.encapsulate(publicKey.slice(split));

    return new Encapsulation(concat(first.getCiphertext(), second.getCiphertext()), concat(first.getSharedSecret(), second.getSharedSecret()));
  }

  decapsulate(privateKey: Uint8Array, ciphertext: Uint8Array): Uint8Array {
    const keySplit        = this.first.getPrivateKeyLength();
    const ciphertextSplit = this.first.getCiphertextLength();
    const first           = this.first.decapsulate(privateKey.slice(0, keySplit), ciphertext.slice(0, ciphertextSplit));
    const second          = this.second.decapsulate(privateKey.slice(keySplit), ciphertext.slice(ciphertextSplit));

    return concat(first, second);
  }
}

function concat(first: Uint8Array, second: Uint8Array): Uint8Array {
  const joined = new Uint8Array(first.length + second.length);
  joined.set(first, 0);
  joined.set(second, first.length);

  return joined;
}
