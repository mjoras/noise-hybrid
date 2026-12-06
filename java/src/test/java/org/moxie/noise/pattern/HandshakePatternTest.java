package org.moxie.noise.pattern;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HandshakePatternTest {

  @Test
  void definesThirteenPatterns() {
    assertEquals(13, HandshakePattern.values().length);
  }

  @ParameterizedTest
  @EnumSource(HandshakePattern.class)
  void onlyInitiatorSendsEphemeral(HandshakePattern pattern) {
    for (MessagePattern message : pattern.getMessages()) {
      assertFalse(message.getSender() == Role.RESPONDER && message.contains(Token.E));
    }
  }

  @Test
  void describesStaticKeys() {
    assertFalse(HandshakePattern.NX1.hasStatic(Role.INITIATOR));
    assertTrue(HandshakePattern.NX1.hasStatic(Role.RESPONDER));
    assertFalse(HandshakePattern.NX1.isStaticKnownInAdvance(Role.RESPONDER));

    assertTrue(HandshakePattern.NK.hasStatic(Role.RESPONDER));
    assertTrue(HandshakePattern.NK.isStaticKnownInAdvance(Role.RESPONDER));

    assertTrue(HandshakePattern.KN.isStaticKnownInAdvance(Role.INITIATOR));
    assertFalse(HandshakePattern.KN.hasStatic(Role.RESPONDER));

    assertTrue(HandshakePattern.KKnoss.isStaticKnownInAdvance(Role.INITIATOR));
    assertTrue(HandshakePattern.KKnoss.isStaticKnownInAdvance(Role.RESPONDER));
  }

  @Test
  void parsesTokens() {
    MessagePattern message = MessagePattern.parse("<- ekem, skem, s");

    assertEquals(Role.RESPONDER, message.getSender());
    assertEquals(List.of(Token.EKEM, Token.SKEM, Token.S), message.getTokens());
    assertThrows(IllegalArgumentException.class, () -> MessagePattern.parse("-> e, dh"));
  }

  @Test
  void acceptsEncapsulationsToKeysAlreadySent() {
    assertDoesNotThrow(() -> validate(List.of(), "-> e", "<- ekem, s", "-> skem"));
    assertDoesNotThrow(() -> validate(List.of("-> s", "<- s"), "-> e, skem", "<- ekem, skem"));
  }

  @Test
  void rejectsPreMessagesOtherThanOneStaticKey() {
    assertThrows(IllegalArgumentException.class, () -> validate(List.of("-> e"), "-> e", "<- ekem"));
    assertThrows(IllegalArgumentException.class, () -> validate(List.of("<- s, s"), "-> skem"));
    assertThrows(IllegalArgumentException.class, () -> validate(List.of("<- skem"), "-> e", "<- ekem"));
  }

  @Test
  void rejectsMessagesThatDoNotAlternate() {
    assertThrows(IllegalArgumentException.class, () -> validate(List.of(), "<- s", "-> skem"));
    assertThrows(IllegalArgumentException.class, () -> validate(List.of(), "-> e", "-> s", "<- ekem"));
  }

  @Test
  void rejectsEncapsulationToEphemeralNotYetSent() {
    assertThrows(IllegalArgumentException.class, () -> validate(List.of(), "-> s", "<- ekem"));
    assertThrows(IllegalArgumentException.class, () -> validate(List.of(), "-> e, ekem"));
    assertThrows(IllegalArgumentException.class, () -> validate(List.of(), "-> e", "<- ekem, s", "-> ekem"));
  }

  @Test
  void rejectsEncapsulationToStaticNotYetKnown() {
    assertThrows(IllegalArgumentException.class, () -> validate(List.of(), "-> skem"));
    assertThrows(IllegalArgumentException.class, () -> validate(List.of(), "-> e, skem", "<- ekem, s"));
    assertThrows(IllegalArgumentException.class, () -> validate(List.of("-> s"), "-> skem"));
    assertThrows(IllegalArgumentException.class, () -> validate(List.of(), "-> e, s, skem"));
  }

  @Test
  void rejectsKeysSentTwice() {
    assertThrows(IllegalArgumentException.class, () -> validate(List.of(), "-> e", "<- ekem", "-> e"));
    assertThrows(IllegalArgumentException.class, () -> validate(List.of(), "-> e, s", "<- ekem", "-> s"));
    assertThrows(IllegalArgumentException.class, () -> validate(List.of("-> s"), "-> e, s", "<- ekem, skem"));
    assertThrows(IllegalArgumentException.class, () -> validate(List.of("<- s", "<- s"), "-> skem"));
  }

  private void validate(List<String> preMessages, String... messages) {
    PatternValidator.validate(preMessages.stream().map(MessagePattern::parse).toList(),
                              Stream.of(messages).map(MessagePattern::parse).toList());
  }
}
