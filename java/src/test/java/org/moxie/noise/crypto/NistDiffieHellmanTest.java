package org.moxie.noise.crypto;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.moxie.noise.HandshakeState;
import org.moxie.noise.NoiseProtocol;
import org.moxie.noise.keys.NoiseKeyPair;
import org.moxie.noise.pattern.HandshakePattern;
import org.moxie.noise.pattern.Role;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What every NIST curve has to get right, run once for each of them.
 */
abstract class NistDiffieHellmanTest {

  private static final int    KEM_LENGTH = 1568;
  private static final byte[] PAYLOAD    = "payload".getBytes(StandardCharsets.UTF_8);

  private final DiffieHellman diffieHellman;
  private final int           coordinateLength;
  private final int           publicKeyLength;
  private final String        suite;

  NistDiffieHellmanTest(DiffieHellman diffieHellman, int coordinateLength) {
    this.diffieHellman    = diffieHellman;
    this.coordinateLength = coordinateLength;
    this.publicKeyLength  = 1 + 2 * coordinateLength;
    this.suite            = "MLKEM1024+" + diffieHellman.getName() + "_AESGCM_SHA512";
  }

  @Test
  void agreesOnSecret() throws Exception {
    KeyPair alice = diffieHellman.generateKeyPair();
    KeyPair bob   = diffieHellman.generateKeyPair();

    byte[] secret = diffieHellman.agree(alice.getPrivate(), diffieHellman.encodePublicKey(bob.getPublic()));

    assertEquals(coordinateLength, secret.length);
    assertArrayEquals(secret, diffieHellman.agree(bob.getPrivate(), diffieHellman.encodePublicKey(alice.getPublic())));
  }

  @Test
  void encodesPublicKeyAsUncompressedPoint() {
    byte[] publicKey = createPublicKey();

    assertEquals(publicKeyLength, publicKey.length);
    assertEquals(publicKeyLength, diffieHellman.getPublicKeyLength());
    assertEquals(0x04, publicKey[0]);
  }

  @Test
  void rejectsPointNotOnCurve() {
    byte[] publicKey = createPublicKey();
    publicKey[publicKeyLength - 1] ^= 0x01;

    assertRejected(publicKey);
  }

  @Test
  void rejectsCoordinateNotBelowFieldPrime() {
    byte[] publicKey = new byte[publicKeyLength];
    Arrays.fill(publicKey, (byte) 0xff);
    publicKey[0] = 0x04;

    assertRejected(publicKey);
  }

  @Test
  void rejectsCompressedPoint() {
    byte[] publicKey  = createPublicKey();
    byte[] compressed = Arrays.copyOf(publicKey, 1 + coordinateLength);
    compressed[0] = (byte) (0x02 + (publicKey[publicKeyLength - 1] & 0x01));

    assertRejected(compressed);
    assertRejected(Arrays.copyOf(compressed, publicKeyLength));
  }

  @Test
  void rejectsPublicKeyOfWrongLength() {
    byte[] publicKey = createPublicKey();

    assertRejected(Arrays.copyOf(publicKey, publicKeyLength - 1));
    assertRejected(Arrays.copyOf(publicKey, publicKeyLength + 1));
    assertRejected(new byte[] { 0x00 });
    assertRejected(new byte[0]);
  }

  @Test
  void failsHandshakeWhoseEphemeralKeyIsNotOnCurve() throws Exception {
    NoiseProtocol  protocol  = NoiseProtocol.forName("Noise_NNmlkem_" + suite);
    HandshakeState initiator = HandshakeState.newBuilder(protocol, Role.INITIATOR).build();
    HandshakeState responder = HandshakeState.newBuilder(protocol, Role.RESPONDER).build();
    byte[]         message   = initiator.writeMessage(PAYLOAD);

    message[KEM_LENGTH + publicKeyLength - 1] ^= 0x01;
    responder.readMessage(message);

    assertThrows(InvalidKeyException.class, () -> responder.writeMessage(PAYLOAD));
    assertEquals(HandshakeState.Action.FAILED, responder.getAction());
  }

  @Test
  void completesHandshakeWithStoredStaticKey() throws Exception {
    NoiseProtocol    protocol   = NoiseProtocol.forName("Noise_NX1mlkem_" + suite);
    NoiseKeyPair     generated  = protocol.generateStaticKeyPair();
    HybridPrivateKey privateKey = (HybridPrivateKey) generated.getPrivateKey();
    NoiseKeyPair     restored   = new NoiseKeyPair(protocol.decodeStaticPublicKey(generated.getPublicKey().serialize()),
                                                   new HybridPrivateKey(restore(privateKey.getFirst()), restore(privateKey.getSecond())));

    HandshakeState initiator = HandshakeState.newBuilder(protocol, Role.INITIATOR).build();
    HandshakeState responder = HandshakeState.newBuilder(protocol, Role.RESPONDER).setLocalStaticKeyPair(restored).build();

    responder.readMessage(initiator.writeMessage(PAYLOAD));
    initiator.readMessage(responder.writeMessage(PAYLOAD));
    responder.readMessage(initiator.writeMessage(PAYLOAD));

    assertEquals(HandshakeState.Action.SPLIT, responder.getAction());
    assertArrayEquals(initiator.getHandshakeHash(), responder.getHandshakeHash());
    assertEquals(KEM_LENGTH + publicKeyLength, generated.getPublicKey().serialize().length);
  }

  @ParameterizedTest
  @EnumSource(HandshakePattern.class)
  void namesEveryPattern(HandshakePattern pattern) throws Exception {
    String name = new NoiseProtocol(pattern, CipherSuite.forName(suite)).getName();

    assertTrue(name.endsWith("mlkem_" + suite));
    assertEquals(pattern, NoiseProtocol.forName(name).getPattern());
    assertEquals(name, NoiseProtocol.forName(name).getName());
  }

  private byte[] createPublicKey() {
    return diffieHellman.encodePublicKey(diffieHellman.generateKeyPair().getPublic());
  }

  private void assertRejected(byte[] publicKey) {
    PrivateKey privateKey = diffieHellman.generateKeyPair().getPrivate();

    assertThrows(InvalidKeyException.class, () -> diffieHellman.agree(privateKey, publicKey));
  }

  private PrivateKey restore(PrivateKey privateKey) throws Exception {
    return KeyFactory.getInstance(privateKey.getAlgorithm()).generatePrivate(new PKCS8EncodedKeySpec(privateKey.getEncoded()));
  }
}
