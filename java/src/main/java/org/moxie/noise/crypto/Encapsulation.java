package org.moxie.noise.crypto;

/**
 * The result of encapsulating to a public key: a ciphertext for its owner,
 * and the secret the ciphertext carries.
 */
public class Encapsulation {

  private final byte[] ciphertext;
  private final byte[] sharedSecret;

  public Encapsulation(byte[] ciphertext, byte[] sharedSecret) {
    this.ciphertext   = ciphertext;
    this.sharedSecret = sharedSecret;
  }

  public byte[] getCiphertext() {
    return ciphertext;
  }

  public byte[] getSharedSecret() {
    return sharedSecret;
  }
}
