package org.moxie.noise.keys;

import java.security.PrivateKey;

/**
 * A public key and the private key that decapsulates what is sent to it.
 */
public class NoiseKeyPair {

  private final NoisePublicKey publicKey;
  private final PrivateKey     privateKey;

  public NoiseKeyPair(NoisePublicKey publicKey, PrivateKey privateKey) {
    this.publicKey  = publicKey;
    this.privateKey = privateKey;
  }

  public NoisePublicKey getPublicKey() {
    return publicKey;
  }

  public PrivateKey getPrivateKey() {
    return privateKey;
  }
}
