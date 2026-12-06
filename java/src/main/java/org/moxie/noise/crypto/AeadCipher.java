package org.moxie.noise.crypto;

import javax.crypto.AEADBadTagException;

/**
 * An AEAD cipher keyed by a Noise 64-bit nonce.
 */
public interface AeadCipher {

  /**
   * @return the cipher's name in a Noise protocol name
   */
  String getName();

  int getKeyLength();

  int getTagLength();

  byte[] encrypt(byte[] key, long nonce, byte[] associatedData, byte[] plaintext);

  /**
   * @throws AEADBadTagException if the ciphertext does not authenticate
   */
  byte[] decrypt(byte[] key, long nonce, byte[] associatedData, byte[] ciphertext) throws AEADBadTagException;

}
