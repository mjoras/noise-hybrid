package org.moxie.noise;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.moxie.noise.keys.NoiseKeyPair;
import org.moxie.noise.pattern.HandshakePattern;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class NoiseProtocolTest {

  private static final String SUITE = "MLKEM1024+448_AESGCM_SHA512";
  private static final String NAME  = "Noise_NX1mlkem_" + SUITE;

  @Test
  void parsesItsOwnName() throws Exception {
    NoiseProtocol protocol = NoiseProtocol.forName(NAME);

    assertEquals(HandshakePattern.NX1, protocol.getPattern());
    assertEquals(NAME, protocol.getName());
  }

  @Test
  void joinsSecondModifierWithPlus() throws Exception {
    assertEquals(HandshakePattern.KKnoss, NoiseProtocol.forName("Noise_KKnoss+mlkem_" + SUITE).getPattern());
    assertEquals(HandshakePattern.IKnoss, NoiseProtocol.forName("Noise_IKnoss+mlkem_" + SUITE).getPattern());
    assertEquals("Noise_KKnoss+mlkem_" + SUITE, NoiseProtocol.forName("Noise_KKnoss+mlkem_" + SUITE).getName());
  }

  @ParameterizedTest
  @EnumSource(HandshakePattern.class)
  void namesEveryPattern(HandshakePattern pattern) throws Exception {
    NoiseProtocol protocol = new NoiseProtocol(pattern, NoiseProtocol.forName(NAME).getSuite());

    assertEquals(pattern, NoiseProtocol.forName(protocol.getName()).getPattern());
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "Noise_NX1_MLKEM1024+448_AESGCM_SHA512",
      "Noise_KKnoss_MLKEM1024+448_AESGCM_SHA512",
      "Noise_KKnossmlkem_MLKEM1024+448_AESGCM_SHA512",
      "Noise_NX1+mlkem_MLKEM1024+448_AESGCM_SHA512",
      "Noise_KKmlkem_MLKEM1024+448_AESGCM_SHA512",
      "Noise_IKmlkem_MLKEM1024+448_AESGCM_SHA512",
      "Noise_XXmlkem_MLKEM1024+448_AESGCM_SHA512",
      "Noise_mlkem_MLKEM1024+448_AESGCM_SHA512",
      "Noise_NX1mlkem_448+MLKEM1024_AESGCM_SHA512",
      "Noise_NX1mlkem_MLKEM1024_AESGCM_SHA512",
      "Noise_NX1mlkem_448_AESGCM_SHA512",
      "Noise_NX1mlkem_MLKEM512+448_AESGCM_SHA512",
      "Noise_NX1mlkem_MLKEM768_AESGCM_SHA512",
      "Noise_NX1mlkem_mlkem768+448_AESGCM_SHA512",
      "Noise_NX1mlkem_MLKEM768+MLKEM1024_AESGCM_SHA512",
      "Noise_NX1mlkem_MLKEM1024+25519_AESGCM_SHA512",
      "Noise_NX1mlkem_MLKEM1024+448_ChaChaPoly_SHA512",
      "Noise_NX1mlkem_MLKEM1024+448_AESGCM_SHA256",
      "Noise_NX1_448_AESGCM_SHA512",
      "Noise_XX_448_AESGCM_SHA512",
      "Noise_NX1mlkem",
      "NX1mlkem_MLKEM1024+448_AESGCM_SHA512",
      ""
  })
  void rejectsUnsupportedNames(String name) {
    assertThrows(NoSuchAlgorithmException.class, () -> NoiseProtocol.forName(name));
  }

  @Test
  void serializesStaticPublicKeys() throws Exception {
    NoiseProtocol protocol   = NoiseProtocol.forName(NAME);
    NoiseKeyPair  keyPair    = protocol.generateStaticKeyPair();
    byte[]        serialized = keyPair.getPublicKey().serialize();

    assertEquals(1568 + 56, serialized.length);
    assertEquals(keyPair.getPublicKey(), protocol.decodeStaticPublicKey(serialized));
    assertThrows(InvalidKeyException.class, () -> protocol.decodeStaticPublicKey(new byte[56]));
  }
}
