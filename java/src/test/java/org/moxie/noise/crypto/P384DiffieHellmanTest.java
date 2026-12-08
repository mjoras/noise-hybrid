package org.moxie.noise.crypto;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.moxie.noise.NoiseProtocol;

import java.security.NoSuchAlgorithmException;

import static org.junit.jupiter.api.Assertions.assertThrows;

class P384DiffieHellmanTest extends NistDiffieHellmanTest {

  P384DiffieHellmanTest() {
    super(new P384DiffieHellman(), 48);
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "Noise_NX1mlkem_MLKEM1024+p384_AESGCM_SHA512",
      "Noise_NX1mlkem_MLKEM1024+P256_AESGCM_SHA512",
      "Noise_NX1mlkem_P384_AESGCM_SHA512",
      "Noise_NX1mlkem_P384+MLKEM1024_AESGCM_SHA512",
  })
  void rejectsOtherNames(String name) {
    assertThrows(NoSuchAlgorithmException.class, () -> NoiseProtocol.forName(name));
  }
}
