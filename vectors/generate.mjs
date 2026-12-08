// Reference implementation of the specification in README.md, written for clarity and kept
// independent of the library implementations. Running it rewrites
// vectors.json.

import { createCipheriv, createDecipheriv } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { x448 } from '@noble/curves/ed448.js';
import { p384, p521 } from '@noble/curves/nist.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { shake256 } from '@noble/hashes/sha3.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';


// The patterns of the "mlkem" modifier, as its specification lists them.
const PATTERNS = {
  N:      { pre: ['<- s'],         messages: ['-> skem'] },
  NN:     { pre: [],               messages: ['-> e', '<- ekem'] },
  NK:     { pre: ['<- s'],         messages: ['-> e, skem', '<- ekem'] },
  NX1:    { pre: [],               messages: ['-> e', '<- ekem, s', '-> skem'] },
  X1N:    { pre: [],               messages: ['-> e', '<- ekem', '-> s', '<- skem'] },
  X1K:    { pre: ['<- s'],         messages: ['-> e, skem', '<- ekem', '-> s', '<- skem'] },
  X1X1:   { pre: [],               messages: ['-> e', '<- ekem, s', '-> skem, s', '<- skem'] },
  KN:     { pre: ['-> s'],         messages: ['-> e', '<- ekem, skem'] },
  KKnoss: { pre: ['-> s', '<- s'], messages: ['-> e, skem', '<- ekem, skem'] },
  KX1:    { pre: ['-> s'],         messages: ['-> e', '<- ekem, skem, s', '-> skem'] },
  IN:     { pre: [],               messages: ['-> e, s', '<- ekem, skem'] },
  IKnoss: { pre: ['<- s'],         messages: ['-> e, skem, s', '<- ekem, skem'] },
  IX1:    { pre: [],               messages: ['-> e, s', '<- ekem, skem, s', '-> skem'] },
};

const KEM_PUBLIC_LENGTH = 1568;
const KEM_CIPHERTEXT_LENGTH = 1568;

const hex    = (bytes) => Buffer.from(bytes).toString('hex');
const concat = (...parts) => new Uint8Array(Buffer.concat(parts));
const utf8   = (text) => new TextEncoder().encode(text);
const random = (label, length) => shake256(utf8(label), { dkLen: length });

// A second modifier on a pattern name is joined with a plus sign.
const protocolNameOf = (patternName, dh) => `Noise_${patternName}${/[a-z]$/.test(patternName) ? '+' : ''}mlkem_MLKEM1024+${dh.name}_AESGCM_SHA512`;

// ---- The Diffie-Hellman functions ----

const X448 = {
  name:         '448',
  publicLength: 56,
  createPrivate: (label) => random(label, 56),
  publicOf:      (privateKey) => x448.getPublicKey(privateKey),

  agree(privateKey, publicKey) {
    const output = x448.getSharedSecret(privateKey, publicKey);
    if (output.every((byte) => byte === 0)) throw new Error('all-zero DH output');
    return output;
  },
};

// A NIST curve. A private key is a big-endian scalar between 1 and the
// group order less one. A public key is an uncompressed point, and a
// shared secret is the x-coordinate of the agreed point.
const nistCurve = (name, curve, scalarLength, topByteMask) => ({
  name,
  publicLength: 1 + 2 * scalarLength,
  publicOf:     (privateKey) => curve.getPublicKey(privateKey, false),

  createPrivate(label) {
    const scalar = random(`${name} ${label}`, scalarLength);
    scalar[0] &= topByteMask;
    if (!curve.utils.isValidSecretKey(scalar)) throw new Error('scalar out of range');
    return scalar;
  },

  agree(privateKey, publicKey) {
    if (publicKey.length !== this.publicLength || publicKey[0] !== 0x04) throw new Error('not an uncompressed point');
    return curve.getSharedSecret(privateKey, publicKey, true).slice(1);
  },
});

const P384 = nistCurve('P384', p384, 48, 0xff);
const P521 = nistCurve('P521', p521, 66, 0x01);

// ---- The hybrid KEM ----
//
// Public keys, ciphertexts and shared secrets are each the ML-KEM value
// followed by the Diffie-Hellman value. The Diffie-Hellman "ciphertext" is
// the public key of a key pair made for that one encapsulation.

function createKey(dh, label) {
  const kemSeed   = random(`${dh.name === '448' ? '' : `${dh.name} `}${label} kem seed`, 64);
  const dhPrivate = dh.createPrivate(`${label} dh private`);
  const kem       = ml_kem1024.keygen(kemSeed);

  return { kemSeed, dhPrivate, kemSecret: kem.secretKey, public: concat(kem.publicKey, dh.publicOf(dhPrivate)) };
}

function describeKey(key) {
  return { kem_seed: hex(key.kemSeed), dh_private: hex(key.dhPrivate), public: hex(key.public) };
}

function encapsulate(dh, publicKey, label) {
  const kemRandom = random(`${dh.name === '448' ? '' : `${dh.name} `}${label} kem random`, 32);
  const dhPrivate = dh.createPrivate(`${label} dh private`);
  const kem       = ml_kem1024.encapsulate(publicKey.slice(0, KEM_PUBLIC_LENGTH), kemRandom);

  return {
    randomness:   { kem_random: hex(kemRandom), dh_private: hex(dhPrivate) },
    ciphertext:   concat(kem.cipherText, dh.publicOf(dhPrivate)),
    sharedSecret: concat(kem.sharedSecret, dh.agree(dhPrivate, publicKey.slice(KEM_PUBLIC_LENGTH))),
  };
}

function decapsulate(dh, key, ciphertext) {
  const kemSecret = ml_kem1024.decapsulate(ciphertext.slice(0, KEM_CIPHERTEXT_LENGTH), key.kemSecret);
  return concat(kemSecret, dh.agree(key.dhPrivate, ciphertext.slice(KEM_CIPHERTEXT_LENGTH)));
}

// ---- SymmetricState ----

class SymmetricState {
  constructor(protocolName) {
    const name = utf8(protocolName);
    this.h  = name.length <= 64 ? concat(name, new Uint8Array(64 - name.length)) : sha512(name);
    this.ck = this.h;
    this.k  = null;
    this.n  = 0n;
  }

  mixHash(data) {
    this.h = sha512(concat(this.h, data));
  }

  mixKey(inputKeyMaterial) {
    const [ck, tempK] = hkdf2(this.ck, inputKeyMaterial);
    this.ck = ck;
    this.k  = tempK.slice(0, 32);
    this.n  = 0n;
  }

  encryptAndHash(plaintext) {
    const ciphertext = this.k ? aesGcmEncrypt(this.k, this.n++, this.h, plaintext) : plaintext;
    this.mixHash(ciphertext);
    return ciphertext;
  }

  decryptAndHash(ciphertext) {
    const plaintext = this.k ? aesGcmDecrypt(this.k, this.n++, this.h, ciphertext) : ciphertext;
    this.mixHash(ciphertext);
    return plaintext;
  }

  encryptedLength(length) {
    return this.k ? length + 16 : length;
  }

  split() {
    const [k1, k2] = hkdf2(this.ck, new Uint8Array(0));
    return [k1.slice(0, 32), k2.slice(0, 32)];
  }
}

function hkdf2(chainingKey, inputKeyMaterial) {
  const tempKey = hmac(sha512, chainingKey, inputKeyMaterial);
  const output1 = hmac(sha512, tempKey, Uint8Array.of(1));
  const output2 = hmac(sha512, tempKey, concat(output1, Uint8Array.of(2)));
  return [output1, output2];
}

function nonce(n) {
  const bytes = Buffer.alloc(12);
  bytes.writeBigUInt64BE(n, 4);
  return bytes;
}

function aesGcmEncrypt(key, n, ad, plaintext) {
  const cipher = createCipheriv('aes-256-gcm', key, nonce(n));
  cipher.setAAD(ad);
  return concat(cipher.update(plaintext), cipher.final(), cipher.getAuthTag());
}

function aesGcmDecrypt(key, n, ad, ciphertext) {
  const decipher = createDecipheriv('aes-256-gcm', key, nonce(n));
  decipher.setAAD(ad);
  decipher.setAuthTag(ciphertext.slice(ciphertext.length - 16));
  return concat(decipher.update(ciphertext.slice(0, ciphertext.length - 16)), decipher.final());
}

// ---- Handshake ----

function parse(line) {
  const [arrow, ...rest] = line.split(' ');
  return { sender: arrow === '->' ? 'initiator' : 'responder', tokens: rest.join('').split(',') };
}

function writeMessage(party, tokens, payload, name) {
  const out   = [];
  const state = party.symmetric;

  const encapsulateTo = (publicKey) => {
    const result = encapsulate(party.dh, publicKey, `${name} ${party.role} encapsulation ${party.encapsulations.length}`);
    party.encapsulations.push(result.randomness);
    return result;
  };

  for (const token of tokens) {
    if (token === 'e') {
      party.e = createKey(party.dh, `${name} ${party.role} ephemeral`);
      out.push(party.e.public);
      state.mixHash(party.e.public);
    } else if (token === 's') {
      out.push(state.encryptAndHash(party.s.public));
    } else if (token === 'ekem') {
      const { ciphertext, sharedSecret } = encapsulateTo(party.re);
      out.push(ciphertext);
      state.mixHash(ciphertext);
      state.mixKey(sharedSecret);
    } else if (token === 'skem') {
      const { ciphertext, sharedSecret } = encapsulateTo(party.rs);
      out.push(state.encryptAndHash(ciphertext));
      state.mixKey(sharedSecret);
    } else {
      throw new Error(`unknown token ${token}`);
    }
  }

  out.push(state.encryptAndHash(payload));
  return concat(...out);
}

function readMessage(party, tokens, message) {
  const state = party.symmetric;
  let offset  = 0;
  const take  = (length) => message.slice(offset, offset += length);

  const publicLength     = KEM_PUBLIC_LENGTH + party.dh.publicLength;
  const ciphertextLength = KEM_CIPHERTEXT_LENGTH + party.dh.publicLength;

  for (const token of tokens) {
    if (token === 'e') {
      party.re = take(publicLength);
      state.mixHash(party.re);
    } else if (token === 's') {
      party.rs = state.decryptAndHash(take(state.encryptedLength(publicLength)));
    } else if (token === 'ekem') {
      const ciphertext = take(ciphertextLength);
      state.mixHash(ciphertext);
      state.mixKey(decapsulate(party.dh, party.e, ciphertext));
    } else if (token === 'skem') {
      const ciphertext = state.decryptAndHash(take(state.encryptedLength(ciphertextLength)));
      state.mixKey(decapsulate(party.dh, party.s, ciphertext));
    } else {
      throw new Error(`unknown token ${token}`);
    }
  }

  return state.decryptAndHash(message.slice(offset));
}

function createVector(patternName, dh, prologue) {
  const pattern      = PATTERNS[patternName];
  const protocolName = protocolNameOf(patternName, dh);
  const messages     = pattern.messages.map(parse);
  const pre          = pattern.pre.map(parse);
  const usesStatic   = (role) => [...pre, ...messages].some((m) => m.sender === role && m.tokens.includes('s'));

  const parties = {};

  for (const role of ['initiator', 'responder']) {
    parties[role] = {
      role,
      dh,
      symmetric:      new SymmetricState(protocolName),
      s:              usesStatic(role) ? createKey(dh, `${patternName} ${role} static`) : null,
      encapsulations: [],
    };
    parties[role].symmetric.mixHash(prologue);
  }

  for (const { sender } of pre) {
    const receiver = sender === 'initiator' ? 'responder' : 'initiator';
    parties[receiver].rs = parties[sender].s.public;
    parties.initiator.symmetric.mixHash(parties[sender].s.public);
    parties.responder.symmetric.mixHash(parties[sender].s.public);
  }

  const handshake = messages.map(({ sender, tokens }, index) => {
    const writer   = parties[sender];
    const reader   = parties[sender === 'initiator' ? 'responder' : 'initiator'];
    const payload  = utf8(`${patternName} handshake payload ${index}`);
    const message  = writeMessage(writer, tokens, payload, patternName);
    const received = readMessage(reader, tokens, message);

    if (hex(received) !== hex(payload)) throw new Error(`${patternName}: payload mismatch in message ${index}`);
    return { sender, payload: hex(payload), message: hex(message) };
  });

  if (hex(parties.initiator.symmetric.h) !== hex(parties.responder.symmetric.h)) {
    throw new Error(`${patternName}: handshake hash mismatch`);
  }

  const [initiatorKey, responderKey] = parties.initiator.symmetric.split();
  const counters                     = { initiator: 0n, responder: 0n };
  const senders                      = messages.length === 1
    ? ['initiator', 'initiator']
    : ['initiator', 'responder', 'responder', 'initiator'];

  const transport = senders.map((sender, index) => {
    const payload = utf8(`${patternName} transport payload ${index}`);
    const key     = sender === 'initiator' ? initiatorKey : responderKey;
    const message = aesGcmEncrypt(key, counters[sender]++, new Uint8Array(0), payload);
    return { sender, payload: hex(payload), message: hex(message) };
  });

  const describeParty = (party) => ({
    ...(party.s ? { static: describeKey(party.s) } : {}),
    ...(party.e ? { ephemeral: describeKey(party.e) } : {}),
    encapsulations: party.encapsulations,
  });

  return {
    protocol_name:  protocolName,
    prologue:       hex(prologue),
    initiator:      describeParty(parties.initiator),
    responder:      describeParty(parties.responder),
    handshake,
    handshake_hash: hex(parties.initiator.symmetric.h),
    transport,
  };
}

const vectors = [X448, P384, P521].flatMap((dh) => Object.keys(PATTERNS).map((name) => createVector(name, dh, utf8('noise-mlkem test vectors'))));

writeFileSync(new URL('./vectors.json', import.meta.url), JSON.stringify({ vectors }, null, 2) + '\n');
console.log(`wrote ${vectors.length} vectors`);
