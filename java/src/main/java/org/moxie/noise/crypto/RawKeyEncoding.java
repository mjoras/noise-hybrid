package org.moxie.noise.crypto;

import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * Converts between the raw public keys Noise puts on the wire and the JDK's
 * public keys.
 *
 * The JDK only imports and exports these keys as X.509 structures. For a
 * fixed algorithm and key length, that structure is a constant prefix
 * followed by the raw key.
 */
class RawKeyEncoding {

  private final String algorithm;
  private final byte[] prefix;
  private final int    keyLength;

  RawKeyEncoding(String algorithm, String prefix, int keyLength) {
    this.algorithm = algorithm;
    this.prefix    = HexFormat.of().parseHex(prefix);
    this.keyLength = keyLength;
  }

  byte[] encode(PublicKey publicKey) {
    byte[] x509 = publicKey.getEncoded();

    if (!hasPrefix(x509)) {
      throw new IllegalArgumentException("Not an " + algorithm + " public key");
    }

    return Arrays.copyOfRange(x509, prefix.length, x509.length);
  }

  PublicKey decode(byte[] raw) throws InvalidKeyException {
    if (raw.length != keyLength) {
      throw new InvalidKeyException("Expected " + keyLength + " bytes for " + algorithm + " public key, got " + raw.length);
    }

    try {
      return KeyFactory.getInstance(algorithm).generatePublic(new X509EncodedKeySpec(toX509(raw)));
    } catch (InvalidKeySpecException e) {
      throw new InvalidKeyException(e);
    } catch (NoSuchAlgorithmException e) {
      throw new AssertionError(e);
    }
  }

  private boolean hasPrefix(byte[] x509) {
    return x509.length == prefix.length + keyLength &&
           Arrays.equals(x509, 0, prefix.length, prefix, 0, prefix.length);
  }

  private byte[] toX509(byte[] raw) {
    byte[] x509 = Arrays.copyOf(prefix, prefix.length + raw.length);
    System.arraycopy(raw, 0, x509, prefix.length, raw.length);

    return x509;
  }
}
