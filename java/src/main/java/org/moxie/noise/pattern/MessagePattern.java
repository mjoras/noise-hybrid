package org.moxie.noise.pattern;

import java.util.Arrays;
import java.util.List;

/**
 * One line of a handshake pattern: a sender and the tokens it sends.
 */
public class MessagePattern {

  private static final String INITIATOR_ARROW = "->";
  private static final String RESPONDER_ARROW = "<-";

  private final Role        sender;
  private final List<Token> tokens;

  public MessagePattern(Role sender, List<Token> tokens) {
    this.sender = sender;
    this.tokens = List.copyOf(tokens);
  }

  /**
   * @param line a line in the notation of the Noise specification, such as "-> e, skem"
   */
  public static MessagePattern parse(String line) {
    String arrow  = line.substring(0, 2);
    String tokens = line.substring(2);

    return new MessagePattern(parseSender(arrow), parseTokens(tokens));
  }

  public Role getSender() {
    return sender;
  }

  public List<Token> getTokens() {
    return tokens;
  }

  public boolean contains(Token token) {
    return tokens.contains(token);
  }

  private static Role parseSender(String arrow) {
    return switch (arrow) {
      case INITIATOR_ARROW -> Role.INITIATOR;
      case RESPONDER_ARROW -> Role.RESPONDER;
      default              -> throw new IllegalArgumentException("Unknown direction: " + arrow);
    };
  }

  private static List<Token> parseTokens(String tokens) {
    return Arrays.stream(tokens.split(","))
                 .map(String::trim)
                 .map(Token::parse)
                 .toList();
  }
}
