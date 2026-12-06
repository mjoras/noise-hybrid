/**
 * The tokens of a handshake pattern.
 *
 * An encapsulation token carries a KEM ciphertext for one of the
 * receiver's keys: its ephemeral key or its static key.
 */
export class Token {

  static readonly E    = new Token('e');
  static readonly S    = new Token('s');
  static readonly EKEM = new Token('ekem');
  static readonly SKEM = new Token('skem');

  private readonly symbol: string;

  private constructor(symbol: string) {
    this.symbol = symbol;
  }

  static values(): Token[] {
    return [Token.E, Token.S, Token.EKEM, Token.SKEM];
  }

  static parse(symbol: string): Token {
    const token = Token.values().find(candidate => candidate.symbol === symbol);

    if (!token) {
      throw new Error(`Unsupported token: ${symbol}`);
    }

    return token;
  }

  toString(): string {
    return this.symbol;
  }
}
