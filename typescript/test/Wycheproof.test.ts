import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';
import { DiffieHellman } from '../src/crypto/DiffieHellman.js';
import { P384DiffieHellman } from '../src/crypto/P384DiffieHellman.js';
import { P521DiffieHellman } from '../src/crypto/P521DiffieHellman.js';
import { InvalidKeyError } from '../src/errors.js';
import { bytes, hex } from './support.js';

interface Case  { tcId: number, comment: string, public: string, private: string, shared: string, result: string }
interface Group { tests: Case[] }

const CURVES: [string, DiffieHellman][] = [
  ['secp384r1', new P384DiffieHellman()],
  ['secp521r1', new P521DiffieHellman()],
];

/**
 * Project Wycheproof's ECDH vectors, which are built around the edge cases
 * of curve arithmetic and point decoding.
 */
describe.each(CURVES)('Wycheproof %s', (curve, diffieHellman) => {

  const cases = readCases(curve);

  test('has vectors', () => {
    expect(cases.filter(isAgreement).length).toBeGreaterThan(500);
    expect(cases.filter(each => !isAgreement(each)).length).toBeGreaterThan(15);
    expect(cases.filter(each => isAgreement(each) && each.shared.startsWith('00')).length).toBeGreaterThan(20);
  });

  test('agrees on the shared secret of every valid vector', () => {
    for (const each of cases.filter(isAgreement)) {
      const secret = diffieHellman.agree(scalarOf(each.private), bytes(each.public));

      expect(hex(secret), `tcId ${each.tcId}: ${each.comment}`).toBe(each.shared);
    }
  });

  test('rejects the public key of every other vector', () => {
    for (const each of cases.filter(each => !isAgreement(each))) {
      expect(() => diffieHellman.agree(scalarOf(each.private), bytes(each.public)), `tcId ${each.tcId}: ${each.comment}`).toThrow(InvalidKeyError);
    }
  });

  /**
   * A compressed point is acceptable to Wycheproof but not to this
   * protocol, so only uncompressed points count as valid.
   */
  function isAgreement(each: Case): boolean {
    return each.result === 'valid' && each.public.length === 2 * diffieHellman.getPublicKeyLength();
  }

  /**
   * Wycheproof writes a private key as a number, with or without leading
   * zeros.
   */
  function scalarOf(privateKey: string): Uint8Array {
    const length = 2 * diffieHellman.getPrivateKeyLength();

    return bytes(privateKey.replace(/^(00)+/, '').padStart(length, '0'));
  }
});

function readCases(curve: string): Case[] {
  const file = new URL(`../../vectors/wycheproof/ecdh_${curve}_ecpoint_test.json`, import.meta.url);

  return (JSON.parse(readFileSync(file, 'utf8')).testGroups as Group[]).flatMap(group => group.tests);
}
