package org.moxie.noise.crypto;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;

/**
 * AES-256-GCM, as "AESGCM" in a Noise protocol name.
 */
public class AesGcmCipher implements AeadCipher {

  private static final String TRANSFORMATION = "AES/GCM/NoPadding";
  private static final int    KEY_LENGTH     = 32;
  private static final int    TAG_LENGTH     = 16;
  private static final int    NONCE_LENGTH   = 12;

  @Override
  public String getName() {
    return "AESGCM";
  }

  @Override
  public int getKeyLength() {
    return KEY_LENGTH;
  }

  @Override
  public int getTagLength() {
    return TAG_LENGTH;
  }

  @Override
  public byte[] encrypt(byte[] key, long nonce, byte[] associatedData, byte[] plaintext) {
    try {
      Cipher cipher = createCipher(Cipher.ENCRYPT_MODE, key, nonce);
      cipher.updateAAD(associatedData);

      return cipher.doFinal(plaintext);
    } catch (GeneralSecurityException e) {
      throw new AssertionError(e);
    }
  }

  @Override
  public byte[] decrypt(byte[] key, long nonce, byte[] associatedData, byte[] ciphertext) throws AEADBadTagException {
    try {
      Cipher cipher = createCipher(Cipher.DECRYPT_MODE, key, nonce);
      cipher.updateAAD(associatedData);

      return cipher.doFinal(ciphertext);
    } catch (AEADBadTagException e) {
      throw e;
    } catch (GeneralSecurityException e) {
      throw new AssertionError(e);
    }
  }

  private Cipher createCipher(int mode, byte[] key, long nonce) throws GeneralSecurityException {
    Cipher cipher = Cipher.getInstance(TRANSFORMATION);
    cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_LENGTH * 8, encodeNonce(nonce)));

    return cipher;
  }

  /**
   * @return four zero bytes followed by the nonce, big-endian
   */
  private byte[] encodeNonce(long nonce) {
    return ByteBuffer.allocate(NONCE_LENGTH).putInt(0).putLong(nonce).array();
  }
}
