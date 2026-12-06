package org.moxie.noise.crypto;

import java.security.PrivateKey;

/**
 * The private key of a {@link HybridKeyEncapsulation}: one private key for
 * each of its mechanisms.
 *
 * It has no encoding of its own. To store one, store the encoding of each
 * part, and build it again from the two keys that a
 * {@link java.security.KeyFactory} makes of them.
 */
public class HybridPrivateKey implements PrivateKey {

  private final PrivateKey first;
  private final PrivateKey second;

  /**
   * @param first the private key of the first mechanism, which for
   *              MLKEM1024+448 is the ML-KEM-1024 key
   * @param second the private key of the second mechanism, which for
   *               MLKEM1024+448 is the X448 key
   */
  public HybridPrivateKey(PrivateKey first, PrivateKey second) {
    this.first  = first;
    this.second = second;
  }

  public PrivateKey getFirst() {
    return first;
  }

  public PrivateKey getSecond() {
    return second;
  }

  @Override
  public String getAlgorithm() {
    return first.getAlgorithm() + "+" + second.getAlgorithm();
  }

  /**
   * @return null, as this key has no encoding
   */
  @Override
  public String getFormat() {
    return null;
  }

  /**
   * @return null, as this key has no encoding
   */
  @Override
  public byte[] getEncoded() {
    return null;
  }
}
