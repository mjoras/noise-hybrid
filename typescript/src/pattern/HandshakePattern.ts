import { MessagePattern } from './MessagePattern.js';
import { PatternValidator } from './PatternValidator.js';
import { Role } from './Role.js';
import { Token } from './Token.js';

const PRE_MESSAGE_SEPARATOR = '...';
const MODIFIER_SEPARATOR    = '+';

/**
 * The handshake patterns of the "mlkem" modifier: each is the Noise
 * pattern of the same name with its Diffie-Hellmans replaced by
 * encapsulations.
 */
export class HandshakePattern {

  static readonly N      = new HandshakePattern('N',      '<- s', '...', '-> skem');
  static readonly NN     = new HandshakePattern('NN',     '-> e', '<- ekem');
  static readonly NK     = new HandshakePattern('NK',     '<- s', '...', '-> e, skem', '<- ekem');
  static readonly NX1    = new HandshakePattern('NX1',    '-> e', '<- ekem, s', '-> skem');
  static readonly X1N    = new HandshakePattern('X1N',    '-> e', '<- ekem', '-> s', '<- skem');
  static readonly X1K    = new HandshakePattern('X1K',    '<- s', '...', '-> e, skem', '<- ekem', '-> s', '<- skem');
  static readonly X1X1   = new HandshakePattern('X1X1',   '-> e', '<- ekem, s', '-> skem, s', '<- skem');
  static readonly KN     = new HandshakePattern('KN',     '-> s', '...', '-> e', '<- ekem, skem');
  static readonly KKNOSS = new HandshakePattern('KKnoss', '-> s', '<- s', '...', '-> e, skem', '<- ekem, skem');
  static readonly KX1    = new HandshakePattern('KX1',    '-> s', '...', '-> e', '<- ekem, skem, s', '-> skem');
  static readonly IN     = new HandshakePattern('IN',     '-> e, s', '<- ekem, skem');
  static readonly IKNOSS = new HandshakePattern('IKnoss', '<- s', '...', '-> e, skem, s', '<- ekem, skem');
  static readonly IX1    = new HandshakePattern('IX1',    '-> e, s', '<- ekem, skem, s', '-> skem');

  private readonly name:        string;
  private readonly preMessages: readonly MessagePattern[];
  private readonly messages:    readonly MessagePattern[];

  private constructor(name: string, ...lines: string[]) {
    const separator = lines.indexOf(PRE_MESSAGE_SEPARATOR);

    this.name        = name;
    this.preMessages = lines.slice(0, Math.max(separator, 0)).map(line => MessagePattern.parse(line));
    this.messages    = lines.slice(separator + 1).map(line => MessagePattern.parse(line));

    PatternValidator.validate(this.preMessages, this.messages);
  }

  static values(): HandshakePattern[] {
    return [
      HandshakePattern.N,      HandshakePattern.NN,  HandshakePattern.NK,   HandshakePattern.NX1,
      HandshakePattern.X1N,    HandshakePattern.X1K, HandshakePattern.X1X1, HandshakePattern.KN,
      HandshakePattern.KKNOSS, HandshakePattern.KX1, HandshakePattern.IN,   HandshakePattern.IKNOSS,
      HandshakePattern.IX1,
    ];
  }

  static fromName(name: string): HandshakePattern | undefined {
    return HandshakePattern.values().find(pattern => pattern.name === name);
  }

  getName(): string {
    return this.name;
  }

  getMessages(): readonly MessagePattern[] {
    return this.messages;
  }

  /**
   * @returns whether the owner has a static key in this pattern
   */
  hasStatic(owner: Role): boolean {
    return [...this.preMessages, ...this.messages].some(message => message.getSender() === owner && message.contains(Token.S));
  }

  /**
   * @returns whether the owner's static key is known to its peer before the handshake
   */
  isStaticKnownInAdvance(owner: Role): boolean {
    return this.preMessages.some(message => message.getSender() === owner);
  }

  /**
   * @returns the pattern's name with a modifier added. A name that already
   *          ends in a modifier takes the new one after a plus sign.
   */
  getNameWith(modifier: string): string {
    return this.hasModifier() ? `${this.name}${MODIFIER_SEPARATOR}${modifier}` : `${this.name}${modifier}`;
  }

  toString(): string {
    return this.name;
  }

  /**
   * Pattern names are in capitals and digits, and modifiers in lower case.
   */
  private hasModifier(): boolean {
    return /[a-z]$/.test(this.name);
  }
}
