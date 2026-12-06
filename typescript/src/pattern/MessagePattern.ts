import { Role } from './Role.js';
import { Token } from './Token.js';

const INITIATOR_ARROW = '->';
const RESPONDER_ARROW = '<-';

/**
 * One line of a handshake pattern: a sender and the tokens it sends.
 */
export class MessagePattern {

  private readonly sender: Role;
  private readonly tokens: readonly Token[];

  constructor(sender: Role, tokens: readonly Token[]) {
    this.sender = sender;
    this.tokens = [...tokens];
  }

  /**
   * @param line a line in the notation of the Noise specification, such as "-> e, es"
   */
  static parse(line: string): MessagePattern {
    const arrow  = line.substring(0, 2);
    const tokens = line.substring(2);

    return new MessagePattern(MessagePattern.parseSender(arrow), MessagePattern.parseTokens(tokens));
  }

  getSender(): Role {
    return this.sender;
  }

  getTokens(): readonly Token[] {
    return this.tokens;
  }

  contains(token: Token): boolean {
    return this.tokens.includes(token);
  }

  private static parseSender(arrow: string): Role {
    switch (arrow) {
      case INITIATOR_ARROW: return Role.INITIATOR;
      case RESPONDER_ARROW: return Role.RESPONDER;
      default:              throw new Error(`Unknown direction: ${arrow}`);
    }
  }

  private static parseTokens(tokens: string): Token[] {
    return tokens.split(',')
                 .map(symbol => symbol.trim())
                 .map(symbol => Token.parse(symbol));
  }
}
