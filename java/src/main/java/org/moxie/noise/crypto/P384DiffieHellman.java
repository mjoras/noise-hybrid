package org.moxie.noise.crypto;

import java.security.SecureRandom;

/**
 * NIST P-384, as "P384" in a Noise protocol name.
 *
 * Public keys are 97 bytes and shared secrets are 48.
 */
public class P384DiffieHellman extends NistDiffieHellman {

  public P384DiffieHellman() {
    this(new SecureRandom());
  }

  public P384DiffieHellman(SecureRandom random) {
    super("P384", "secp384r1", "3076301006072a8648ce3d020106052b81040022036200", 97, random);
  }
}
