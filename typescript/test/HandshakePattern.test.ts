import { describe, expect, test } from 'vitest';
import { HandshakePattern } from '../src/pattern/HandshakePattern.js';
import { MessagePattern } from '../src/pattern/MessagePattern.js';
import { PatternValidator } from '../src/pattern/PatternValidator.js';
import { Role } from '../src/pattern/Role.js';
import { Token } from '../src/pattern/Token.js';

const parse    = (lines: string[]) => lines.map(line => MessagePattern.parse(line));
const validate = (pre: string[], ...lines: string[]) => PatternValidator.validate(parse(pre), parse(lines));

describe('HandshakePattern', () => {

  test('defines the thirteen patterns', () => {
    expect(HandshakePattern.values().map(pattern => pattern.getName())).toEqual([
      'N', 'NN', 'NK', 'NX1', 'X1N', 'X1K', 'X1X1', 'KN', 'KKnoss', 'KX1', 'IN', 'IKnoss', 'IX1',
    ]);
  });

  test.each(HandshakePattern.values().map(pattern => [pattern.getName(), pattern] as const))('%s gives the responder no ephemeral key', (_name, pattern) => {
    const sent = pattern.getMessages().filter(message => message.getSender() === Role.RESPONDER);

    expect(sent.some(message => message.contains(Token.E))).toBe(false);
  });

  test('adds a modifier to a name', () => {
    expect(HandshakePattern.NX1.getNameWith('mlkem')).toBe('NX1mlkem');
    expect(HandshakePattern.KKNOSS.getNameWith('mlkem')).toBe('KKnoss+mlkem');
    expect(HandshakePattern.IKNOSS.getNameWith('mlkem')).toBe('IKnoss+mlkem');
  });

  test('describes static keys', () => {
    expect(HandshakePattern.NX1.hasStatic(Role.INITIATOR)).toBe(false);
    expect(HandshakePattern.NX1.hasStatic(Role.RESPONDER)).toBe(true);
    expect(HandshakePattern.NX1.isStaticKnownInAdvance(Role.RESPONDER)).toBe(false);

    expect(HandshakePattern.NK.hasStatic(Role.RESPONDER)).toBe(true);
    expect(HandshakePattern.NK.isStaticKnownInAdvance(Role.RESPONDER)).toBe(true);

    expect(HandshakePattern.KN.isStaticKnownInAdvance(Role.INITIATOR)).toBe(true);
    expect(HandshakePattern.KN.hasStatic(Role.RESPONDER)).toBe(false);

    expect(HandshakePattern.KKNOSS.isStaticKnownInAdvance(Role.INITIATOR)).toBe(true);
    expect(HandshakePattern.KKNOSS.isStaticKnownInAdvance(Role.RESPONDER)).toBe(true);
  });

  test('accepts encapsulations to keys already given', () => {
    expect(() => validate([], '-> e', '<- ekem, s', '-> skem')).not.toThrow();
    expect(() => validate(['<- s'], '-> skem')).not.toThrow();
  });

  test('rejects an encapsulation to a key not yet given', () => {
    expect(() => validate([], '-> skem')).toThrow();
    expect(() => validate([], '-> e', '<- skem')).toThrow();
    expect(() => validate([], '-> s', '<- ekem')).toThrow();
    expect(() => validate([], '-> e, ekem')).toThrow();
    expect(() => validate([], '-> e', '<- ekem, skem, s')).toThrow();
  });

  test('rejects a key sent twice', () => {
    expect(() => validate([], '-> e', '<- ekem', '-> e')).toThrow();
    expect(() => validate(['-> s'], '-> e, s', '<- ekem')).toThrow();
  });

  test('rejects malformed patterns', () => {
    expect(() => validate([], '-> e', '-> s')).toThrow();
    expect(() => validate([], '<- s')).toThrow();
    expect(() => validate(['-> e'], '-> e')).toThrow();
    expect(() => MessagePattern.parse('-> e, ee')).toThrow();
  });
});
