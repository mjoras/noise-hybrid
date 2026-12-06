package org.moxie.noise.crypto;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * SHA-512, as "SHA512" in a Noise protocol name.
 */
public class Sha512Hash implements Hash {

  private static final String DIGEST_ALGORITHM = "SHA-512";
  private static final String HMAC_ALGORITHM   = "HmacSHA512";

  @Override
  public String getName() {
    return "SHA512";
  }

  @Override
  public int getLength() {
    return 64;
  }

  @Override
  public byte[] digest(byte[]... parts) {
    try {
      MessageDigest digest = MessageDigest.getInstance(DIGEST_ALGORITHM);

      for (byte[] part : parts) {
        digest.update(part);
      }

      return digest.digest();
    } catch (NoSuchAlgorithmException e) {
      throw new AssertionError(e);
    }
  }

  @Override
  public byte[][] deriveKeys(byte[] chainingKey, byte[] inputKeyMaterial) {
    byte[] tempKey = hmac(chainingKey, inputKeyMaterial);
    byte[] first   = hmac(tempKey, new byte[] {0x01});
    byte[] second  = hmac(tempKey, first, new byte[] {0x02});

    return new byte[][] {first, second};
  }

  private byte[] hmac(byte[] key, byte[]... parts) {
    try {
      Mac mac = Mac.getInstance(HMAC_ALGORITHM);
      mac.init(new SecretKeySpec(key, HMAC_ALGORITHM));

      for (byte[] part : parts) {
        mac.update(part);
      }

      return mac.doFinal();
    } catch (NoSuchAlgorithmException | InvalidKeyException e) {
      throw new AssertionError(e);
    }
  }
}
