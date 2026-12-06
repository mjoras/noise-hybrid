package org.moxie.noise.pattern;

import java.util.Arrays;

/**
 * The tokens of a handshake pattern.
 *
 * A party sends its ephemeral public key with "e" and its static public key
 * with "s". It sends a ciphertext encapsulated to its peer's ephemeral key
 * with "ekem", and one encapsulated to its peer's static key with "skem".
 */
public enum Token {

  E   ("e"),
  S   ("s"),
  EKEM("ekem"),
  SKEM("skem");

  private final String symbol;

  Token(String symbol) {
    this.symbol = symbol;
  }

  public static Token parse(String symbol) {
    return Arrays.stream(values())
                 .filter(token -> token.symbol.equals(symbol))
                 .findFirst()
                 .orElseThrow(() -> new IllegalArgumentException("Unsupported token: " + symbol));
  }

  @Override
  public String toString() {
    return symbol;
  }
}
