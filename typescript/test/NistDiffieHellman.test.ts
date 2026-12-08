import { describe, expect, test } from 'vitest';
import { DiffieHellman } from '../src/crypto/DiffieHellman.js';
import { P384DiffieHellman } from '../src/crypto/P384DiffieHellman.js';
import { P521DiffieHellman } from '../src/crypto/P521DiffieHellman.js';
import { RandomSource } from '../src/crypto/RandomSource.js';
import { InvalidKeyError } from '../src/errors.js';
import { Action, HandshakeState } from '../src/HandshakeState.js';
import { NoiseProtocol } from '../src/NoiseProtocol.js';
import { Role } from '../src/pattern/Role.js';
import { bytes, hex, ScriptedRandom, utf8 } from './support.js';

const KEM_KEY = 1568;

interface Curve {
  name:         string;
  scalarLength: number;
  order:        string;
  create:       (random?: RandomSource) => DiffieHellman;
}

const CURVES: Curve[] = [
  {
    name:         'P384',
    scalarLength: 48,
    order:        'ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973',
    create:       random => new P384DiffieHellman(random),
  },
  {
    name:         'P521',
    scalarLength: 66,
    order:        '01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409',
    create:       random => new P521DiffieHellman(random),
  },
];

describe.each(CURVES.map(curve => [curve.name, curve] as const))('%s', (_name, curve) => {

  const diffieHellman   = curve.create();
  const publicKeyLength = 1 + 2 * curve.scalarLength;
  const one             = '00'.repeat(curve.scalarLength - 1) + '01';

  test('agrees on a secret the length of a coordinate', () => {
    const alice = diffieHellman.generateKeyPair();
    const bob   = diffieHellman.generateKeyPair();

    const secret = diffieHellman.agree(alice.privateKey, bob.publicKey);

    expect(secret.length).toBe(curve.scalarLength);
    expect(hex(diffieHellman.agree(bob.privateKey, alice.publicKey))).toBe(hex(secret));
  });

  test('encodes a public key as an uncompressed point', () => {
    const keyPair = diffieHellman.generateKeyPair();

    expect(keyPair.publicKey.length).toBe(publicKeyLength);
    expect(diffieHellman.getPublicKeyLength()).toBe(publicKeyLength);
    expect(keyPair.publicKey[0]).toBe(0x04);
    expect(keyPair.privateKey.length).toBe(curve.scalarLength);
  });

  test('uses a drawn scalar that is in range as the private key', () => {
    const scalar  = '00' + 'ab'.repeat(curve.scalarLength - 1);
    const random  = new ScriptedRandom(bytes(scalar));
    const keyPair = curve.create(random.source).generateKeyPair();

    expect(hex(keyPair.privateKey)).toBe(scalar);
  });

  test('draws again when a private key is zero or not below the order', () => {
    const random  = new ScriptedRandom(bytes('00'.repeat(curve.scalarLength)), bytes(curve.order), bytes('ff'.repeat(curve.scalarLength)), bytes(one));
    const keyPair = curve.create(random.source).generateKeyPair();

    expect(hex(keyPair.privateKey)).toBe(one);
    expect(random.isExhausted()).toBe(true);
  });

  test('rejects a point that is not on the curve', () => {
    const keyPair   = diffieHellman.generateKeyPair();
    const publicKey = diffieHellman.generateKeyPair().publicKey;

    publicKey[publicKeyLength - 1]! ^= 0x01;

    expect(() => diffieHellman.agree(keyPair.privateKey, publicKey)).toThrow(InvalidKeyError);
  });

  test('rejects a coordinate that is not below the field prime', () => {
    const keyPair   = diffieHellman.generateKeyPair();
    const publicKey = bytes('04' + 'ff'.repeat(publicKeyLength - 1));

    expect(() => diffieHellman.agree(keyPair.privateKey, publicKey)).toThrow(InvalidKeyError);
  });

  test('rejects a compressed point', () => {
    const keyPair    = diffieHellman.generateKeyPair();
    const publicKey  = diffieHellman.generateKeyPair().publicKey;
    const compressed = Uint8Array.of(0x02 + (publicKey[publicKeyLength - 1]! & 0x01), ...publicKey.slice(1, 1 + curve.scalarLength));
    const padded     = Uint8Array.of(...compressed, ...new Uint8Array(curve.scalarLength));

    expect(() => diffieHellman.agree(keyPair.privateKey, compressed)).toThrow(InvalidKeyError);
    expect(() => diffieHellman.agree(keyPair.privateKey, padded)).toThrow(InvalidKeyError);
  });

  test('rejects a public key of the wrong length', () => {
    const keyPair = diffieHellman.generateKeyPair();

    expect(() => diffieHellman.agree(keyPair.privateKey, keyPair.publicKey.slice(0, publicKeyLength - 1))).toThrow(InvalidKeyError);
    expect(() => diffieHellman.agree(keyPair.privateKey, Uint8Array.of(0x00))).toThrow(InvalidKeyError);
  });

  test('fails a handshake whose ephemeral key is not on the curve', async () => {
    const protocol  = NoiseProtocol.forName(`Noise_NNmlkem_MLKEM1024+${curve.name}_AESGCM_SHA512`);
    const initiator = HandshakeState.create(protocol, Role.INITIATOR);
    const responder = HandshakeState.create(protocol, Role.RESPONDER);
    const message   = await initiator.writeMessage(utf8('payload'));

    message[KEM_KEY + publicKeyLength - 1]! ^= 0x01;
    await responder.readMessage(message);

    await expect(responder.writeMessage(utf8('payload'))).rejects.toBeInstanceOf(InvalidKeyError);
    expect(responder.getAction()).toBe(Action.FAILED);
  });
});

describe('P521DiffieHellman', () => {

  test('clears the bits above the order when drawing a private key', () => {
    const random  = new ScriptedRandom(bytes('ff' + '00'.repeat(64) + '05'));
    const keyPair = new P521DiffieHellman(random.source).generateKeyPair();

    expect(hex(keyPair.privateKey)).toBe('01' + '00'.repeat(64) + '05');
  });
});
