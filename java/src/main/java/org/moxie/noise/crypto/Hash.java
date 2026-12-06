package org.moxie.noise.crypto;

/**
 * A hash function, and the HKDF built on it.
 */
public interface Hash {

  /**
   * @return the function's name in a Noise protocol name
   */
  String getName();

  int getLength();

  /**
   * @return the hash of the concatenation of the parts
   */
  byte[] digest(byte[]... parts);

  /**
   * The Noise HKDF with two outputs.
   *
   * @return two keys, each of {@link #getLength()} bytes
   */
  byte[][] deriveKeys(byte[] chainingKey, byte[] inputKeyMaterial);

}
