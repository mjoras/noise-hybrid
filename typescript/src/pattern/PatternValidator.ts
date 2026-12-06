import { MessagePattern } from './MessagePattern.js';
import { Role } from './Role.js';
import { Token } from './Token.js';

/**
 * Checks that a pattern can be carried out: that each party sends a key at
 * most once, and that every encapsulation is to a key its sender has
 * already been given.
 */
export class PatternValidator {

  static validate(preMessages: readonly MessagePattern[], messages: readonly MessagePattern[]): void {
    PatternValidator.validatePreMessages(preMessages);
    PatternValidator.validateAlternation(messages);
    PatternValidator.validateKeys(preMessages, messages);
  }

  private static validatePreMessages(preMessages: readonly MessagePattern[]): void {
    for (const preMessage of preMessages) {
      const tokens = preMessage.getTokens();

      if (tokens.length !== 1 || tokens[0] !== Token.S) {
        throw new Error('A pre-message can only contain a static key');
      }
    }
  }

  private static validateAlternation(messages: readonly MessagePattern[]): void {
    let expected = Role.INITIATOR;

    for (const message of messages) {
      if (message.getSender() !== expected) {
        throw new Error('Messages must alternate, starting with the initiator');
      }

      expected = expected.getPeer();
    }
  }

  /**
   * Walks the pattern in order, keeping the keys each party has sent.
   */
  private static validateKeys(preMessages: readonly MessagePattern[], messages: readonly MessagePattern[]): void {
    const sent = new Set<string>();

    for (const message of [...preMessages, ...messages]) {
      for (const token of message.getTokens()) {
        PatternValidator.validateToken(token, message.getSender(), sent);
      }
    }
  }

  private static validateToken(token: Token, sender: Role, sent: Set<string>): void {
    switch (token) {
      case Token.E:    return PatternValidator.recordKey(Token.E, sender, sent);
      case Token.S:    return PatternValidator.recordKey(Token.S, sender, sent);
      case Token.EKEM: return PatternValidator.requireKey(Token.E, sender, sent, token);
      case Token.SKEM: return PatternValidator.requireKey(Token.S, sender, sent, token);
    }
  }

  private static recordKey(key: Token, sender: Role, sent: Set<string>): void {
    if (sent.has(`${sender} ${key}`)) {
      throw new Error(`The ${sender} sends ${key} twice`);
    }

    sent.add(`${sender} ${key}`);
  }

  private static requireKey(key: Token, sender: Role, sent: Set<string>, token: Token): void {
    if (!sent.has(`${sender.getPeer()} ${key}`)) {
      throw new Error(`The ${sender} cannot send ${token} before it has the ${sender.getPeer()}'s ${key}`);
    }
  }
}
