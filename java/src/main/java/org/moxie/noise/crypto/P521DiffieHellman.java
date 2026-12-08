package org.moxie.noise.crypto;

import java.security.SecureRandom;

/**
 * NIST P-521, as "P521" in a Noise protocol name.
 *
 * Public keys are 133 bytes and shared secrets are 66.
 */
public class P521DiffieHellman extends NistDiffieHellman {

  public P521DiffieHellman() {
    this(new SecureRandom());
  }

  public P521DiffieHellman(SecureRandom random) {
    super("P521", "secp521r1", "30819b301006072a8648ce3d020106052b8104002303818600", 133, random);
  }
}
