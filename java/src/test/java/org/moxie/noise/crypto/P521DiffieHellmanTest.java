package org.moxie.noise.crypto;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.moxie.noise.NoiseProtocol;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;

import static org.junit.jupiter.api.Assertions.assertThrows;

class P521DiffieHellmanTest extends NistDiffieHellmanTest {

  P521DiffieHellmanTest() {
    super(new P521DiffieHellman(), 66);
  }

  @Test
  void rejectsPrivateKeyFromAnotherCurve() {
    DiffieHellman p384      = new P384DiffieHellman();
    DiffieHellman p521      = new P521DiffieHellman();
    byte[]        publicKey = p521.encodePublicKey(p521.generateKeyPair().getPublic());

    assertThrows(InvalidKeyException.class, () -> p521.agree(p384.generateKeyPair().getPrivate(), publicKey));
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "Noise_NX1mlkem_MLKEM1024+p521_AESGCM_SHA512",
      "Noise_NX1mlkem_MLKEM1024+P256_AESGCM_SHA512",
      "Noise_NX1mlkem_P521_AESGCM_SHA512",
      "Noise_NX1mlkem_P521+MLKEM1024_AESGCM_SHA512",
  })
  void rejectsOtherNames(String name) {
    assertThrows(NoSuchAlgorithmException.class, () -> NoiseProtocol.forName(name));
  }
}
