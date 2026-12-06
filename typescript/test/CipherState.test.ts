import { describe, expect, test } from 'vitest';
import { CipherState } from '../src/CipherState.js';
import { WebCryptoAesGcmCipher } from '../src/crypto/WebCryptoAesGcmCipher.js';
import { InvalidMessageError } from '../src/errors.js';
import { hex, utf8 } from './support.js';

const KEY     = new Uint8Array(32);
const MESSAGE = utf8('message');

const createState = () => new CipherState(new WebCryptoAesGcmCipher(), KEY);

describe('CipherState', () => {

  test('encrypts each message differently', async () => {
    const sender = createState();

    const first  = await sender.encryptWithAd(null, MESSAGE);
    const second = await sender.encryptWithAd(null, MESSAGE);

    expect(first.length).toBe(MESSAGE.length + 16);
    expect(hex(first)).not.toBe(hex(second));
  });

  test('decrypts in order only', async () => {
    const sender   = createState();
    const receiver = createState();

    const first  = await sender.encryptWithAd(null, MESSAGE);
    const second = await sender.encryptWithAd(null, MESSAGE);

    await expect(receiver.decryptWithAd(null, second)).rejects.toBeInstanceOf(InvalidMessageError);
    expect(await receiver.decryptWithAd(null, first)).toEqual(MESSAGE);
    expect(await receiver.decryptWithAd(null, second)).toEqual(MESSAGE);
    await expect(receiver.decryptWithAd(null, second)).rejects.toBeInstanceOf(InvalidMessageError);
  });

  test('keeps calls made without awaiting in order', async () => {
    const sender   = createState();
    const receiver = createState();

    const encrypted = await Promise.all([1, 2, 3, 4].map(number => sender.encryptWithAd(null, Uint8Array.of(number))));
    const decrypted = await Promise.all(encrypted.map(message => receiver.decryptWithAd(null, message)));

    expect(decrypted).toEqual([1, 2, 3, 4].map(number => Uint8Array.of(number)));
  });

  test('authenticates associated data', async () => {
    const encrypted = await createState().encryptWithAd(utf8('one'), MESSAGE);

    await expect(createState().decryptWithAd(utf8('two'), encrypted)).rejects.toBeInstanceOf(InvalidMessageError);
  });

  test('limits message length', async () => {
    const state = createState();

    expect((await state.encryptWithAd(null, new Uint8Array(CipherState.MAX_MESSAGE_LENGTH - 16))).length).toBe(CipherState.MAX_MESSAGE_LENGTH);
    await expect(state.encryptWithAd(null, new Uint8Array(CipherState.MAX_MESSAGE_LENGTH - 15))).rejects.toThrow();
    await expect(state.decryptWithAd(null, new Uint8Array(CipherState.MAX_MESSAGE_LENGTH + 1))).rejects.toBeInstanceOf(InvalidMessageError);
  });
});
