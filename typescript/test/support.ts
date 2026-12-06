import { readFileSync } from 'node:fs';
import { RandomSource } from '../src/crypto/RandomSource.js';

export const hex   = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');
export const bytes = (hexString: string): Uint8Array => new Uint8Array(Buffer.from(hexString, 'hex'));
export const utf8  = (text: string): Uint8Array => new TextEncoder().encode(text);

export function readVectors<T>(file: string): T[] {
  return JSON.parse(readFileSync(new URL(`../../vectors/${file}`, import.meta.url), 'utf8')).vectors;
}

/**
 * A source of "randomness" that hands out a fixed script of bytes, so that
 * a handshake can be reproduced exactly.
 */
export class ScriptedRandom {

  private readonly script: Uint8Array;

  private offset: number;

  constructor(...parts: Uint8Array[]) {
    this.script = new Uint8Array(Buffer.concat(parts));
    this.offset = 0;
  }

  readonly source: RandomSource = length => {
    if (length > this.script.length - this.offset) {
      throw new Error('Script exhausted');
    }

    const random = this.script.slice(this.offset, this.offset + length);
    this.offset += length;

    return random;
  };

  isExhausted(): boolean {
    return this.offset === this.script.length;
  }
}
