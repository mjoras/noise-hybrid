import { describe, expect, test } from 'vitest';
import { CipherStatePair } from '../src/CipherStatePair.js';
import { CipherSuite } from '../src/crypto/CipherSuite.js';
import { RandomSource } from '../src/crypto/RandomSource.js';
import { WebCryptoAesGcmCipher } from '../src/crypto/WebCryptoAesGcmCipher.js';
import { Action, HandshakeState } from '../src/HandshakeState.js';
import { NoiseKeyPair } from '../src/keys/NoiseKeyPair.js';
import { NoiseProtocol } from '../src/NoiseProtocol.js';
import { HandshakePattern } from '../src/pattern/HandshakePattern.js';
import { Role } from '../src/pattern/Role.js';
import { bytes, hex, readVectors, ScriptedRandom } from './support.js';

interface Key           { kem_seed: string, dh_private: string, public: string }
interface Encapsulation { kem_random: string, dh_private: string }
interface Party         { static?: Key, ephemeral?: Key, encapsulations: Encapsulation[] }
interface Message       { sender: 'initiator' | 'responder', payload: string, message: string }

interface Vector {
  protocol_name:  string;
  prologue:       string;
  initiator:      Party;
  responder:      Party;
  handshake:      Message[];
  handshake_hash: string;
  transport:      Message[];
}

/**
 * Replays the transcripts in vectors/vectors.json, which come from a
 * reference script that shares no code with this library.
 */
describe('vectors', () => {

  test.each(readVectors<Vector>('vectors.json').map(vector => [vector.protocol_name, vector] as const))('%s', async (_name, vector) => {
    const pattern    = NoiseProtocol.forName(vector.protocol_name).getPattern();
    const statics    = createStatics(vector, pattern);
    const randoms    = createRandoms(vector);
    const handshakes = createHandshakes(vector, pattern, statics, randoms);
    const ciphers    = new Map<Role, CipherStatePair>();

    for (const message of vector.handshake) {
      const sender  = roleOf(message.sender);
      const written = await handshakes.get(sender)!.writeMessage(bytes(message.payload));

      expect(hex(written)).toBe(message.message);
      expect(hex(await handshakes.get(sender.getPeer())!.readMessage(written))).toBe(message.payload);
    }

    for (const role of Role.values()) {
      expect(handshakes.get(role)!.getAction()).toBe(Action.SPLIT);
      expect(hex(handshakes.get(role)!.getHandshakeHash())).toBe(vector.handshake_hash);
      expect(randoms.get(role)!.isExhausted()).toBe(true);

      ciphers.set(role, handshakes.get(role)!.split());
    }

    for (const message of vector.transport) {
      const sender    = roleOf(message.sender);
      const encrypted = await ciphers.get(sender)!.getSender().encryptWithAd(null, bytes(message.payload));

      expect(hex(encrypted)).toBe(message.message);
      expect(hex(await ciphers.get(sender.getPeer())!.getReceiver().decryptWithAd(null, encrypted))).toBe(message.payload);
    }
  });

  function createStatics(vector: Vector, pattern: HandshakePattern): Map<Role, NoiseKeyPair> {
    const statics = new Map<Role, NoiseKeyPair>();

    for (const role of Role.values()) {
      if (pattern.hasStatic(role)) {
        const key     = partyOf(vector, role).static!;
        const keyPair = createSuite(vector, new ScriptedRandom(bytes(key.kem_seed), bytes(key.dh_private)).source).generateKeyPair();

        expect(hex(keyPair.getPublicKey().serialize())).toBe(key.public);
        statics.set(role, keyPair);
      }
    }

    return statics;
  }

  /**
   * A party draws randomness for its ephemeral key first, then for each
   * encapsulation in turn. Each draw is for ML-KEM and then for the
   * Diffie-Hellman function.
   */
  function createRandoms(vector: Vector): Map<Role, ScriptedRandom> {
    const randoms = new Map<Role, ScriptedRandom>();

    for (const role of Role.values()) {
      const party  = partyOf(vector, role);
      const script = [party.ephemeral?.kem_seed, party.ephemeral?.dh_private, ...party.encapsulations.flatMap(each => [each.kem_random, each.dh_private])];

      randoms.set(role, new ScriptedRandom(...script.filter(part => part !== undefined).map(bytes)));
    }

    return randoms;
  }

  function createHandshakes(vector: Vector, pattern: HandshakePattern, statics: Map<Role, NoiseKeyPair>, randoms: Map<Role, ScriptedRandom>): Map<Role, HandshakeState> {
    const handshakes = new Map<Role, HandshakeState>();

    for (const role of Role.values()) {
      const protocol = new NoiseProtocol(pattern, createSuite(vector, randoms.get(role)!.source));

      handshakes.set(role, HandshakeState.create(protocol, role, {
        prologue:           bytes(vector.prologue),
        localStaticKeyPair: pattern.hasStatic(role) ? statics.get(role) : undefined,
        remoteStaticKey:    pattern.isStaticKnownInAdvance(role.getPeer()) ? statics.get(role.getPeer())!.getPublicKey() : undefined,
      }));
    }

    return handshakes;
  }

  function createSuite(vector: Vector, random: RandomSource): CipherSuite {
    const suite = vector.protocol_name.split('_').slice(2).join('_');

    return CipherSuite.forName(suite, new WebCryptoAesGcmCipher(), random);
  }

  function partyOf(vector: Vector, role: Role): Party {
    return role === Role.INITIATOR ? vector.initiator : vector.responder;
  }

  function roleOf(sender: string): Role {
    return sender === 'initiator' ? Role.INITIATOR : Role.RESPONDER;
  }
});
