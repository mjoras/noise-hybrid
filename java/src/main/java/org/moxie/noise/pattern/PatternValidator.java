package org.moxie.noise.pattern;

import java.util.List;
import java.util.stream.Stream;

/**
 * Checks that a pattern can be carried out.
 *
 * A party can only encapsulate to a key it already holds, so "ekem" must
 * follow the peer's "e" and "skem" must follow the peer's "s", whether that
 * was sent in a pre-message or in an earlier message.
 */
class PatternValidator {

  static void validate(List<MessagePattern> preMessages, List<MessagePattern> messages) {
    validatePreMessages(preMessages);
    validateAlternation(messages);
    validateKeysSentOnce(preMessages, messages);
    validateEncapsulations(preMessages, messages);
  }

  private static void validatePreMessages(List<MessagePattern> preMessages) {
    for (MessagePattern preMessage : preMessages) {
      if (!preMessage.getTokens().equals(List.of(Token.S))) {
        throw new IllegalArgumentException("A pre-message can only contain a static key");
      }
    }
  }

  private static void validateAlternation(List<MessagePattern> messages) {
    Role expected = Role.INITIATOR;

    for (MessagePattern message : messages) {
      if (message.getSender() != expected) {
        throw new IllegalArgumentException("Messages must alternate, starting with the initiator");
      }

      expected = expected.getPeer();
    }
  }

  private static void validateKeysSentOnce(List<MessagePattern> preMessages, List<MessagePattern> messages) {
    List<MessagePattern> all = concatenate(preMessages, messages);

    for (Role sender : Role.values()) {
      for (Token key : List.of(Token.E, Token.S)) {
        if (countSent(all, sender, key) > 1) {
          throw new IllegalArgumentException("The " + sender + " sends " + key + " more than once");
        }
      }
    }
  }

  private static void validateEncapsulations(List<MessagePattern> preMessages, List<MessagePattern> messages) {
    for (int i = 0; i < messages.size(); i++) {
      MessagePattern       message = messages.get(i);
      List<MessagePattern> earlier = concatenate(preMessages, messages.subList(0, i));

      requireKeySentBefore(message, Token.EKEM, Token.E, earlier);
      requireKeySentBefore(message, Token.SKEM, Token.S, earlier);
    }
  }

  private static void requireKeySentBefore(MessagePattern message, Token encapsulation, Token key, List<MessagePattern> earlier) {
    Role peer = message.getSender().getPeer();

    if (message.contains(encapsulation) && countSent(earlier, peer, key) == 0) {
      throw new IllegalArgumentException(encapsulation + " cannot be sent before the " + peer + " has sent " + key);
    }
  }

  private static long countSent(List<MessagePattern> messages, Role sender, Token token) {
    return messages.stream()
                   .filter(message -> message.getSender() == sender)
                   .flatMap(message -> message.getTokens().stream())
                   .filter(token::equals)
                   .count();
  }

  private static List<MessagePattern> concatenate(List<MessagePattern> first, List<MessagePattern> second) {
    return Stream.concat(first.stream(), second.stream()).toList();
  }
}
