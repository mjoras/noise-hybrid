package org.moxie.noise.keys;

import java.security.MessageDigest;
import java.util.Arrays;

/**
 * A public key as it appears on the wire: the public key of the protocol's
 * KEM.
 */
public class NoisePublicKey {

  private final byte[] key;

  public NoisePublicKey(byte[] key) {
    this.key = key.clone();
  }

  public byte[] serialize() {
    return key.clone();
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof NoisePublicKey that && MessageDigest.isEqual(key, that.key);
  }

  @Override
  public int hashCode() {
    return Arrays.hashCode(key);
  }
}
