package org.moxie.noise.crypto;

import java.security.SecureRandom;

/**
 * ML-KEM-768, as "MLKEM768" in a Noise protocol name.
 *
 * Public keys are 1184 bytes, ciphertexts are 1088 bytes and shared
 * secrets are 32.
 */
public class MlKem768KeyEncapsulation extends MlKemKeyEncapsulation {

  public MlKem768KeyEncapsulation() {
    this(new SecureRandom());
  }

  public MlKem768KeyEncapsulation(SecureRandom random) {
    super("MLKEM768", "ML-KEM-768", "308204b2300b0609608648016503040402038204a100", 1184, 1088, random);
  }
}
