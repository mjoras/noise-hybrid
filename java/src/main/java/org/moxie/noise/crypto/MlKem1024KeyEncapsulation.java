package org.moxie.noise.crypto;

import java.security.SecureRandom;

/**
 * ML-KEM-1024, as "MLKEM1024" in a Noise protocol name.
 *
 * Public keys are 1568 bytes, ciphertexts are 1568 bytes and shared
 * secrets are 32.
 */
public class MlKem1024KeyEncapsulation extends MlKemKeyEncapsulation {

  public MlKem1024KeyEncapsulation() {
    this(new SecureRandom());
  }

  public MlKem1024KeyEncapsulation(SecureRandom random) {
    super("MLKEM1024", "ML-KEM-1024", "30820632300b06096086480165030404030382062100", 1568, 1568, random);
  }
}
