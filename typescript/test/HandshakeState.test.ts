import { describe, expect, test } from 'vitest';
import { CipherSuite } from '../src/crypto/CipherSuite.js';
import { InvalidKeyError, InvalidMessageError } from '../src/errors.js';
import { Action, HandshakeState } from '../src/HandshakeState.js';
import { NoiseKeyPair } from '../src/keys/NoiseKeyPair.js';
import { NoiseProtocol } from '../src/NoiseProtocol.js';
import { HandshakePattern } from '../src/pattern/HandshakePattern.js';
import { Role } from '../src/pattern/Role.js';
import { hex, utf8 } from './support.js';

const SUITE    = 'MLKEM1024+448_AESGCM_SHA512';
const KEM_KEY  = 1568;
const DH_KEY   = 56;
const PAYLOAD  = utf8('payload');
const PATTERNS = HandshakePattern.values().map(pattern => [pattern.getName(), pattern] as const);

/**
 * Both sides of a handshake, with whatever static keys the pattern calls for.
 */
class Parties {

  private readonly pattern:    HandshakePattern;
  private readonly statics:    Map<Role, NoiseKeyPair>;
  private readonly handshakes: Map<Role, HandshakeState>;

  constructor(pattern: HandshakePattern) {
    const protocol = new NoiseProtocol(pattern, CipherSuite.forName(SUITE));

    this.pattern    = pattern;
    this.statics    = new Map(Role.values().filter(role => pattern.hasStatic(role)).map(role => [role, protocol.generateStaticKeyPair()]));
    this.handshakes = new Map(Role.values().map(role => [role, HandshakeState.create(protocol, role, {
      localStaticKeyPair: this.statics.get(role),
      remoteStaticKey:    pattern.isStaticKnownInAdvance(role.getPeer()) ? this.statics.get(role.getPeer())!.getPublicKey() : undefined,
    })]));
  }

  get(role: Role): HandshakeState {
    return this.handshakes.get(role)!;
  }

  getStatic(role: Role): NoiseKeyPair {
    return this.statics.get(role)!;
  }

  async runHandshake(): Promise<void> {
    await this.finishFrom(0, await this.writeUpTo(0));
  }

  /**
   * Exchanges the messages before the target, then writes the target
   * message without delivering it.
   */
  async writeUpTo(target: number): Promise<Uint8Array> {
    for (let i = 0; i < target; i++) {
      await this.deliver(i, await this.write(i));
    }

    return this.write(target);
  }

  /**
   * Delivers the target message, then exchanges the rest and sends a
   * transport message each way.
   */
  async finishFrom(target: number, message: Uint8Array): Promise<void> {
    await this.deliver(target, message);

    for (let i = target + 1; i < this.pattern.getMessages().length; i++) {
      await this.deliver(i, await this.write(i));
    }

    const initiator = this.get(Role.INITIATOR).split();
    const responder = this.get(Role.RESPONDER).split();

    await responder.getReceiver().decryptWithAd(null, await initiator.getSender().encryptWithAd(null, PAYLOAD));
    await initiator.getReceiver().decryptWithAd(null, await responder.getSender().encryptWithAd(null, PAYLOAD));
  }

  private write(index: number): Promise<Uint8Array> {
    return this.get(this.pattern.getMessages()[index].getSender()).writeMessage(PAYLOAD);
  }

  private async deliver(index: number, message: Uint8Array): Promise<void> {
    await this.get(this.pattern.getMessages()[index].getSender().getPeer()).readMessage(message);
  }
}

describe('HandshakeState', () => {

  test.each(PATTERNS)('%s establishes a channel', async (_name, pattern) => {
    const parties = new Parties(pattern);

    for (const message of pattern.getMessages()) {
      const written = await parties.get(message.getSender()).writeMessage(PAYLOAD);
      expect(await parties.get(message.getSender().getPeer()).readMessage(written)).toEqual(PAYLOAD);
    }

    expect(hex(parties.get(Role.INITIATOR).getHandshakeHash())).toBe(hex(parties.get(Role.RESPONDER).getHandshakeHash()));

    const initiator = parties.get(Role.INITIATOR).split();
    const responder = parties.get(Role.RESPONDER).split();

    expect(await responder.getReceiver().decryptWithAd(null, await initiator.getSender().encryptWithAd(null, PAYLOAD))).toEqual(PAYLOAD);
    expect(await initiator.getReceiver().decryptWithAd(null, await responder.getSender().encryptWithAd(null, PAYLOAD))).toEqual(PAYLOAD);

    expect(parties.get(Role.INITIATOR).getAction()).toBe(Action.COMPLETE);
    expect(parties.get(Role.RESPONDER).getAction()).toBe(Action.COMPLETE);
  });

  test.each(PATTERNS)('%s learns remote static keys', async (_name, pattern) => {
    const parties = new Parties(pattern);
    await parties.runHandshake();

    for (const role of Role.values()) {
      const learned = parties.get(role.getPeer()).getRemoteStaticKey();

      if (pattern.hasStatic(role)) {
        expect(learned!.equals(parties.getStatic(role).getPublicKey())).toBe(true);
      } else {
        expect(learned).toBeNull();
      }
    }
  });

  test.each(PATTERNS)('%s rejects a message altered anywhere', async (_name, pattern) => {
    for (let target = 0; target < pattern.getMessages().length; target++) {
      const length = (await new Parties(pattern).writeUpTo(target)).length;

      for (const position of [0, Math.floor(length / 2), length - 1]) {
        const parties = new Parties(pattern);
        const message = await parties.writeUpTo(target);

        message[position] ^= 0x01;

        const failure = await parties.finishFrom(target, message).then(() => null, error => error);

        expect(failure instanceof InvalidMessageError || failure instanceof InvalidKeyError, `message ${target} byte ${position}: ${failure}`).toBe(true);
        expect([parties.get(Role.INITIATOR).getAction(), parties.get(Role.RESPONDER).getAction()]).toContain(Action.FAILED);
      }
    }
  });

  test.each(PATTERNS)('%s rejects a truncated message', async (_name, pattern) => {
    const parties   = new Parties(pattern);
    const message   = await parties.writeUpTo(0);
    const truncated = message.slice(0, message.length - PAYLOAD.length - 1);

    await expect(parties.get(Role.RESPONDER).readMessage(truncated)).rejects.toBeInstanceOf(InvalidMessageError);
    expect(parties.get(Role.RESPONDER).getAction()).toBe(Action.FAILED);
  });

  test('rejects a public key with an all-zero X448 part', async () => {
    const parties = new Parties(HandshakePattern.NN);
    const message = await parties.writeUpTo(0);

    message.fill(0, KEM_KEY, KEM_KEY + DH_KEY);
    await parties.get(Role.RESPONDER).readMessage(message);

    await expect(parties.get(Role.RESPONDER).writeMessage(PAYLOAD)).rejects.toBeInstanceOf(InvalidKeyError);
    expect(parties.get(Role.RESPONDER).getAction()).toBe(Action.FAILED);
  });

  test('rejects a ciphertext with an all-zero X448 part', async () => {
    const parties = new Parties(HandshakePattern.NN);
    const message = await parties.writeUpTo(1);

    message.fill(0, KEM_KEY, KEM_KEY + DH_KEY);

    await expect(parties.get(Role.INITIATOR).readMessage(message)).rejects.toBeInstanceOf(InvalidKeyError);
    expect(parties.get(Role.INITIATOR).getAction()).toBe(Action.FAILED);
  });

  test('sends the ciphertext for an ephemeral key in the clear', async () => {
    const parties = new Parties(HandshakePattern.NK);
    const message = await parties.writeUpTo(1);

    expect(message.length).toBe(KEM_KEY + DH_KEY + PAYLOAD.length + 16);
  });

  test('encrypts the ciphertext for a static key once a key is set', async () => {
    const first = await new Parties(HandshakePattern.N).writeUpTo(0);
    const later = await new Parties(HandshakePattern.NX1).writeUpTo(2);

    expect(first.length).toBe(KEM_KEY + DH_KEY + PAYLOAD.length + 16);
    expect(later.length).toBe(KEM_KEY + DH_KEY + 16 + PAYLOAD.length + 16);
  });

  test('rejects an unreduced encapsulation key', async () => {
    const parties = new Parties(HandshakePattern.NN);
    const message = await parties.writeUpTo(0);

    message.fill(0xFF, 0, 1536);
    await parties.get(Role.RESPONDER).readMessage(message);

    await expect(parties.get(Role.RESPONDER).writeMessage(PAYLOAD)).rejects.toBeInstanceOf(InvalidKeyError);
    expect(parties.get(Role.RESPONDER).getAction()).toBe(Action.FAILED);
  });

  test.each([
    ['first coefficient equal to the modulus', (key: Uint8Array) => { key[0] = 0x01; key[1] = (key[1] & 0xF0) | 0x0D; }],
    ['second coefficient above the modulus',   (key: Uint8Array) => { key[1] |= 0xF0; key[2] = 0xFF; }],
    ['last coefficient above the modulus',     (key: Uint8Array) => { key[1534] |= 0xF0; key[1535] = 0xFF; }],
  ])('rejects an encapsulation key with its %s', async (_name, alter) => {
    const parties = new Parties(HandshakePattern.NN);
    const message = await parties.writeUpTo(0);

    alter(message);
    await parties.get(Role.RESPONDER).readMessage(message);

    await expect(parties.get(Role.RESPONDER).writeMessage(PAYLOAD)).rejects.toBeInstanceOf(InvalidKeyError);
  });

  test('rejects a mismatched prologue', async () => {
    const protocol  = NoiseProtocol.forName(`Noise_NNmlkem_${SUITE}`);
    const initiator = HandshakeState.create(protocol, Role.INITIATOR, { prologue: utf8('one') });
    const responder = HandshakeState.create(protocol, Role.RESPONDER, { prologue: utf8('two') });

    await responder.readMessage(await initiator.writeMessage(PAYLOAD));
    const reply = await responder.writeMessage(PAYLOAD);

    await expect(initiator.readMessage(reply)).rejects.toBeInstanceOf(InvalidMessageError);
  });

  test('rejects actions out of turn', async () => {
    const parties = new Parties(HandshakePattern.NX1);

    expect(parties.get(Role.INITIATOR).getAction()).toBe(Action.WRITE_MESSAGE);
    expect(parties.get(Role.RESPONDER).getAction()).toBe(Action.READ_MESSAGE);

    await expect(parties.get(Role.INITIATOR).readMessage(new Uint8Array(0))).rejects.toThrow();
    await expect(parties.get(Role.RESPONDER).writeMessage(PAYLOAD)).rejects.toThrow();
    expect(() => parties.get(Role.INITIATOR).split()).toThrow();
    expect(() => parties.get(Role.INITIATOR).getHandshakeHash()).toThrow();

    expect(parties.get(Role.INITIATOR).getAction()).toBe(Action.WRITE_MESSAGE);
  });

  test('requires exactly the keys the pattern uses', () => {
    const protocol = NoiseProtocol.forName(`Noise_NX1mlkem_${SUITE}`);
    const keyPair  = protocol.generateStaticKeyPair();

    expect(() => HandshakeState.create(protocol, Role.RESPONDER)).toThrow();
    expect(() => HandshakeState.create(protocol, Role.INITIATOR, { localStaticKeyPair: keyPair })).toThrow();
    expect(() => HandshakeState.create(protocol, Role.INITIATOR, { remoteStaticKey: keyPair.getPublicKey() })).toThrow();
  });
});
