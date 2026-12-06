package org.moxie.noise;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.moxie.noise.HandshakeState.Action;
import org.moxie.noise.crypto.CipherSuite;
import org.moxie.noise.crypto.HybridPrivateKey;
import org.moxie.noise.keys.NoiseKeyPair;
import org.moxie.noise.keys.NoisePublicKey;
import org.moxie.noise.pattern.HandshakePattern;
import org.moxie.noise.pattern.MessagePattern;
import org.moxie.noise.pattern.Role;

import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HandshakeStateTest {

  private static final String SUITE   = "MLKEM1024+448_AESGCM_SHA512";
  private static final byte[] PAYLOAD = "payload".getBytes();

  private static final int KEM_KEY_LENGTH        = 1568;
  private static final int KEM_CIPHERTEXT_LENGTH = 1568;
  private static final int DH_KEY_LENGTH         = 56;

  @ParameterizedTest
  @EnumSource(HandshakePattern.class)
  void establishesChannel(HandshakePattern pattern) throws Exception {
    Parties parties = new Parties(pattern);

    for (MessagePattern message : pattern.getMessages()) {
      byte[] written = parties.get(message.getSender()).writeMessage(PAYLOAD);
      assertArrayEquals(PAYLOAD, parties.get(message.getSender().getPeer()).readMessage(written));
    }

    assertArrayEquals(parties.get(Role.INITIATOR).getHandshakeHash(), parties.get(Role.RESPONDER).getHandshakeHash());

    CipherStatePair initiator = parties.get(Role.INITIATOR).split();
    CipherStatePair responder = parties.get(Role.RESPONDER).split();

    assertArrayEquals(PAYLOAD, responder.getReceiver().decryptWithAd(null, initiator.getSender().encryptWithAd(null, PAYLOAD)));
    assertArrayEquals(PAYLOAD, initiator.getReceiver().decryptWithAd(null, responder.getSender().encryptWithAd(null, PAYLOAD)));

    assertEquals(Action.COMPLETE, parties.get(Role.INITIATOR).getAction());
    assertEquals(Action.COMPLETE, parties.get(Role.RESPONDER).getAction());
  }

  @ParameterizedTest
  @EnumSource(HandshakePattern.class)
  void learnsRemoteStaticKeys(HandshakePattern pattern) throws Exception {
    Parties parties = new Parties(pattern);
    parties.runHandshake();

    for (Role role : Role.values()) {
      if (pattern.hasStatic(role)) {
        assertEquals(parties.getStatic(role).getPublicKey(), parties.get(role.getPeer()).getRemoteStaticKey().orElseThrow());
      } else {
        assertTrue(parties.get(role.getPeer()).getRemoteStaticKey().isEmpty());
      }
    }
  }

  @ParameterizedTest
  @EnumSource(HandshakePattern.class)
  void rejectsMessageAlteredAnywhere(HandshakePattern pattern) throws Exception {
    int messages = pattern.getMessages().size();

    for (int target = 0; target < messages; target++) {
      int length = new Parties(pattern).writeUpTo(target).length;

      for (int position : new int[] {0, length / 2, length - 1}) {
        assertHandshakeFailsWhenAltered(pattern, target, position);
      }
    }
  }

  @ParameterizedTest
  @EnumSource(HandshakePattern.class)
  void rejectsTruncatedMessage(HandshakePattern pattern) throws Exception {
    Parties parties   = new Parties(pattern);
    byte[]  message   = parties.writeUpTo(0);
    byte[]  truncated = Arrays.copyOf(message, message.length - PAYLOAD.length - 1);

    assertThrows(InvalidMessageException.class, () -> parties.get(Role.RESPONDER).readMessage(truncated));
    assertEquals(Action.FAILED, parties.get(Role.RESPONDER).getAction());
  }

  @Test
  void completesWithStoredStaticKey() throws Exception {
    NoiseProtocol protocol = NoiseProtocol.forName("Noise_NKmlkem_" + SUITE);
    NoiseKeyPair  original = protocol.generateStaticKeyPair();
    NoiseKeyPair  restored = new NoiseKeyPair(protocol.decodeStaticPublicKey(original.getPublicKey().serialize()), restore((HybridPrivateKey) original.getPrivateKey()));

    HandshakeState initiator = HandshakeState.newBuilder(protocol, Role.INITIATOR).setRemoteStaticKey(original.getPublicKey()).build();
    HandshakeState responder = HandshakeState.newBuilder(protocol, Role.RESPONDER).setLocalStaticKeyPair(restored).build();

    assertArrayEquals(PAYLOAD, responder.readMessage(initiator.writeMessage(PAYLOAD)));
    assertArrayEquals(PAYLOAD, initiator.readMessage(responder.writeMessage(PAYLOAD)));
    assertArrayEquals(initiator.getHandshakeHash(), responder.getHandshakeHash());
  }

  /**
   * Stores each part of a private key as its PKCS #8 encoding and reads
   * them back.
   */
  private static HybridPrivateKey restore(HybridPrivateKey privateKey) throws Exception {
    return new HybridPrivateKey(restore(privateKey.getFirst()), restore(privateKey.getSecond()));
  }

  private static PrivateKey restore(PrivateKey privateKey) throws Exception {
    return KeyFactory.getInstance(privateKey.getAlgorithm()).generatePrivate(new PKCS8EncodedKeySpec(privateKey.getEncoded()));
  }

  @Test
  void rejectsWrongRemoteStaticKey() throws Exception {
    NoiseProtocol  protocol  = NoiseProtocol.forName("Noise_NKmlkem_" + SUITE);
    HandshakeState initiator = HandshakeState.newBuilder(protocol, Role.INITIATOR).setRemoteStaticKey(protocol.generateStaticKeyPair().getPublicKey()).build();
    HandshakeState responder = HandshakeState.newBuilder(protocol, Role.RESPONDER).setLocalStaticKeyPair(protocol.generateStaticKeyPair()).build();

    byte[] message = initiator.writeMessage(PAYLOAD);

    assertThrows(InvalidMessageException.class, () -> responder.readMessage(message));
    assertEquals(Action.FAILED, responder.getAction());
  }

  @Test
  void rejectsWrongLocalStaticKey() throws Exception {
    NoiseProtocol  protocol  = NoiseProtocol.forName("Noise_KNmlkem_" + SUITE);
    NoiseKeyPair   expected  = protocol.generateStaticKeyPair();
    HandshakeState initiator = HandshakeState.newBuilder(protocol, Role.INITIATOR).setLocalStaticKeyPair(protocol.generateStaticKeyPair()).build();
    HandshakeState responder = HandshakeState.newBuilder(protocol, Role.RESPONDER).setRemoteStaticKey(expected.getPublicKey()).build();

    byte[] reply = responder.writeMessage(writeAndRead(initiator, responder));

    assertThrows(InvalidMessageException.class, () -> initiator.readMessage(reply));
    assertEquals(Action.FAILED, initiator.getAction());
  }

  @Test
  void rejectsAllZeroDiffieHellmanKey() throws Exception {
    Parties parties = new Parties(HandshakePattern.NN);
    byte[]  message = parties.writeUpTo(0);

    Arrays.fill(message, KEM_KEY_LENGTH, KEM_KEY_LENGTH + DH_KEY_LENGTH, (byte) 0);
    parties.get(Role.RESPONDER).readMessage(message);

    assertThrows(InvalidKeyException.class, () -> parties.get(Role.RESPONDER).writeMessage(PAYLOAD));
    assertEquals(Action.FAILED, parties.get(Role.RESPONDER).getAction());
  }

  @Test
  void rejectsAllZeroDiffieHellmanValueInCiphertext() throws Exception {
    Parties parties = new Parties(HandshakePattern.NN);
    byte[]  message = parties.writeUpTo(1);

    Arrays.fill(message, KEM_CIPHERTEXT_LENGTH, KEM_CIPHERTEXT_LENGTH + DH_KEY_LENGTH, (byte) 0);

    assertThrows(InvalidKeyException.class, () -> parties.get(Role.INITIATOR).readMessage(message));
    assertEquals(Action.FAILED, parties.get(Role.INITIATOR).getAction());
  }

  @Test
  void rejectsUnreducedEncapsulationKey() throws Exception {
    Parties parties = new Parties(HandshakePattern.NN);
    byte[]  message = parties.writeUpTo(0);

    Arrays.fill(message, 0, 1536, (byte) 0xFF);
    parties.get(Role.RESPONDER).readMessage(message);

    assertThrows(InvalidKeyException.class, () -> parties.get(Role.RESPONDER).writeMessage(PAYLOAD));
    assertEquals(Action.FAILED, parties.get(Role.RESPONDER).getAction());
  }

  @Test
  void rejectsEncapsulationKeyWithCoefficientEqualToModulus() throws Exception {
    Parties parties = new Parties(HandshakePattern.NN);
    byte[]  message = parties.writeUpTo(0);

    message[0] = 0x01;
    message[1] = (byte) ((message[1] & 0xF0) | 0x0D);
    parties.get(Role.RESPONDER).readMessage(message);

    assertThrows(InvalidKeyException.class, () -> parties.get(Role.RESPONDER).writeMessage(PAYLOAD));
  }

  @Test
  void rejectsEncapsulationKeyWithLastCoefficientAboveModulus() throws Exception {
    Parties parties = new Parties(HandshakePattern.NN);
    byte[]  message = parties.writeUpTo(0);

    message[1534] |= (byte) 0xF0;
    message[1535]  = (byte) 0xFF;
    parties.get(Role.RESPONDER).readMessage(message);

    assertThrows(InvalidKeyException.class, () -> parties.get(Role.RESPONDER).writeMessage(PAYLOAD));
  }

  @Test
  void rejectsMismatchedPrologue() throws Exception {
    NoiseProtocol  protocol  = NoiseProtocol.forName("Noise_NNmlkem_" + SUITE);
    HandshakeState initiator = HandshakeState.newBuilder(protocol, Role.INITIATOR).setPrologue("one".getBytes()).build();
    HandshakeState responder = HandshakeState.newBuilder(protocol, Role.RESPONDER).setPrologue("two".getBytes()).build();

    byte[] reply = responder.writeMessage(writeAndRead(initiator, responder));

    assertThrows(InvalidMessageException.class, () -> initiator.readMessage(reply));
  }

  @Test
  void rejectsActionsOutOfTurn() throws Exception {
    Parties parties = new Parties(HandshakePattern.NX1);

    assertEquals(Action.WRITE_MESSAGE, parties.get(Role.INITIATOR).getAction());
    assertEquals(Action.READ_MESSAGE, parties.get(Role.RESPONDER).getAction());

    assertThrows(IllegalStateException.class, () -> parties.get(Role.INITIATOR).readMessage(new byte[0]));
    assertThrows(IllegalStateException.class, () -> parties.get(Role.RESPONDER).writeMessage(PAYLOAD));
    assertThrows(IllegalStateException.class, () -> parties.get(Role.INITIATOR).split());
    assertThrows(IllegalStateException.class, () -> parties.get(Role.INITIATOR).getHandshakeHash());
  }

  @Test
  void requiresExactlyTheKeysThePatternUses() throws Exception {
    NoiseProtocol protocol = NoiseProtocol.forName("Noise_NX1mlkem_" + SUITE);
    NoiseKeyPair  keyPair  = protocol.generateStaticKeyPair();

    assertThrows(IllegalArgumentException.class, () -> HandshakeState.newBuilder(protocol, Role.RESPONDER).build());
    assertThrows(IllegalArgumentException.class, () -> HandshakeState.newBuilder(protocol, Role.INITIATOR).setLocalStaticKeyPair(keyPair).build());
    assertThrows(IllegalArgumentException.class, () -> HandshakeState.newBuilder(protocol, Role.INITIATOR).setRemoteStaticKey(keyPair.getPublicKey()).build());
    assertThrows(IllegalArgumentException.class, () -> HandshakeState.newBuilder(protocol, Role.RESPONDER).setLocalStaticKeyPair(new NoiseKeyPair(new NoisePublicKey(new byte[56]), keyPair.getPrivateKey())).build());
  }

  private void assertHandshakeFailsWhenAltered(HandshakePattern pattern, int target, int position) throws Exception {
    Parties parties = new Parties(pattern);
    byte[]  message = parties.writeUpTo(target);

    message[position] ^= 0x01;

    Exception failure = assertThrows(Exception.class, () -> parties.finishFrom(target, message), pattern + " message " + target + " byte " + position);

    assertTrue(failure instanceof InvalidMessageException || failure instanceof InvalidKeyException, failure.toString());
    assertTrue(parties.get(Role.INITIATOR).getAction() == Action.FAILED || parties.get(Role.RESPONDER).getAction() == Action.FAILED);
  }

  private byte[] writeAndRead(HandshakeState writer, HandshakeState reader) throws Exception {
    byte[] message = writer.writeMessage(PAYLOAD);
    return reader.readMessage(message);
  }

  /**
   * Both sides of a handshake, with whatever static keys the pattern calls for.
   */
  private static class Parties {

    private final HandshakePattern          pattern;
    private final Map<Role, NoiseKeyPair>   statics    = new EnumMap<>(Role.class);
    private final Map<Role, HandshakeState> handshakes = new EnumMap<>(Role.class);

    Parties(HandshakePattern pattern) throws Exception {
      NoiseProtocol protocol = new NoiseProtocol(pattern, CipherSuite.forName(SUITE));

      this.pattern = pattern;

      for (Role role : Role.values()) {
        if (pattern.hasStatic(role)) {
          statics.put(role, protocol.generateStaticKeyPair());
        }
      }

      for (Role role : Role.values()) {
        HandshakeState.Builder builder = HandshakeState.newBuilder(protocol, role);

        if (pattern.hasStatic(role)) {
          builder.setLocalStaticKeyPair(statics.get(role));
        }

        if (pattern.isStaticKnownInAdvance(role.getPeer())) {
          builder.setRemoteStaticKey(statics.get(role.getPeer()).getPublicKey());
        }

        handshakes.put(role, builder.build());
      }
    }

    HandshakeState get(Role role) {
      return handshakes.get(role);
    }

    NoiseKeyPair getStatic(Role role) {
      return statics.get(role);
    }

    void runHandshake() throws Exception {
      finishFrom(0, writeUpTo(0));
    }

    /**
     * Exchanges the messages before the target, then writes the target
     * message without delivering it.
     */
    byte[] writeUpTo(int target) throws Exception {
      for (int i = 0; i < target; i++) {
        deliver(i, write(i));
      }

      return write(target);
    }

    /**
     * Delivers the target message, then exchanges the rest and sends a
     * transport message each way.
     */
    void finishFrom(int target, byte[] message) throws Exception {
      deliver(target, message);

      for (int i = target + 1; i < pattern.getMessages().size(); i++) {
        deliver(i, write(i));
      }

      CipherStatePair initiator = get(Role.INITIATOR).split();
      CipherStatePair responder = get(Role.RESPONDER).split();

      responder.getReceiver().decryptWithAd(null, initiator.getSender().encryptWithAd(null, PAYLOAD));
      initiator.getReceiver().decryptWithAd(null, responder.getSender().encryptWithAd(null, PAYLOAD));
    }

    private byte[] write(int index) throws Exception {
      return get(pattern.getMessages().get(index).getSender()).writeMessage(PAYLOAD);
    }

    private void deliver(int index, byte[] message) throws Exception {
      get(pattern.getMessages().get(index).getSender().getPeer()).readMessage(message);
    }
  }
}
