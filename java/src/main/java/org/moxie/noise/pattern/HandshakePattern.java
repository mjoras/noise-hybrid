package org.moxie.noise.pattern;

import java.util.Arrays;
import java.util.List;
import java.util.stream.Stream;

/**
 * The handshake patterns of the "mlkem" modifier, each written in the
 * modifier's tokens.
 *
 * Only the initiator ever has an ephemeral key. The responder's fresh
 * contribution to a handshake is the ciphertext it sends for "ekem".
 */
public enum HandshakePattern {

  N     ("<- s", "...", "-> skem"),
  NN    ("-> e", "<- ekem"),
  NK    ("<- s", "...", "-> e, skem", "<- ekem"),
  NX1   ("-> e", "<- ekem, s", "-> skem"),
  X1N   ("-> e", "<- ekem", "-> s", "<- skem"),
  X1K   ("<- s", "...", "-> e, skem", "<- ekem", "-> s", "<- skem"),
  X1X1  ("-> e", "<- ekem, s", "-> skem, s", "<- skem"),
  KN    ("-> s", "...", "-> e", "<- ekem, skem"),
  KKnoss("-> s", "<- s", "...", "-> e, skem", "<- ekem, skem"),
  KX1   ("-> s", "...", "-> e", "<- ekem, skem, s", "-> skem"),
  IN    ("-> e, s", "<- ekem, skem"),
  IKnoss("<- s", "...", "-> e, skem, s", "<- ekem, skem"),
  IX1   ("-> e, s", "<- ekem, skem, s", "-> skem");

  private static final String PRE_MESSAGE_SEPARATOR = "...";

  private final List<MessagePattern> preMessages;
  private final List<MessagePattern> messages;

  HandshakePattern(String... lines) {
    int separator = Arrays.asList(lines).indexOf(PRE_MESSAGE_SEPARATOR);

    this.preMessages = parse(lines, 0, Math.max(separator, 0));
    this.messages    = parse(lines, separator + 1, lines.length);

    PatternValidator.validate(preMessages, messages);
  }

  public List<MessagePattern> getMessages() {
    return messages;
  }

  /**
   * @return whether the owner has a static key in this pattern
   */
  public boolean hasStatic(Role owner) {
    return Stream.concat(preMessages.stream(), messages.stream())
                 .anyMatch(message -> message.getSender() == owner && message.contains(Token.S));
  }

  /**
   * @return whether the owner's static key is known to its peer before the handshake
   */
  public boolean isStaticKnownInAdvance(Role owner) {
    return preMessages.stream().anyMatch(message -> message.getSender() == owner);
  }

  private static List<MessagePattern> parse(String[] lines, int from, int to) {
    return Arrays.stream(lines, from, to)
                 .map(MessagePattern::parse)
                 .toList();
  }
}
