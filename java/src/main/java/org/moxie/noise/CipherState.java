package org.moxie.noise;

import org.moxie.noise.crypto.AeadCipher;

import javax.crypto.AEADBadTagException;

/**
 * One direction of an encrypted channel: a key and the count of messages
 * encrypted under it.
 *
 * Messages must be decrypted in the order they were encrypted. A CipherState
 * is not safe for concurrent use.
 */
public class CipherState {

  public static final int MAX_MESSAGE_LENGTH = 65535;

  private static final long   RESERVED_NONCE     = 0xFFFFFFFFFFFFFFFFL;
  private static final byte[] NO_ASSOCIATED_DATA = new byte[0];

  private final AeadCipher cipher;
  private final byte[]     key;

  private long nonce;

  public CipherState(AeadCipher cipher, byte[] key) {
    this.cipher = cipher;
    this.key    = key.clone();
    this.nonce  = 0;
  }

  /**
   * @param associatedData data to authenticate but not encrypt, or null for none
   * @return the ciphertext, longer than the plaintext by the cipher's tag
   */
  public byte[] encryptWithAd(byte[] associatedData, byte[] plaintext) {
    if (plaintext.length + cipher.getTagLength() > MAX_MESSAGE_LENGTH) {
      throw new IllegalArgumentException("Plaintext too long: " + plaintext.length);
    }

    byte[] ciphertext = cipher.encrypt(key, nextNonce(), orEmpty(associatedData), plaintext);
    this.nonce++;

    return ciphertext;
  }

  /**
   * A message that fails to decrypt does not count: the next message is
   * decrypted with the same nonce.
   *
   * @param associatedData the data authenticated with the message, or null for none
   * @throws InvalidMessageException if the ciphertext does not authenticate
   */
  public byte[] decryptWithAd(byte[] associatedData, byte[] ciphertext) throws InvalidMessageException {
    if (ciphertext.length > MAX_MESSAGE_LENGTH) {
      throw new InvalidMessageException("Ciphertext too long: " + ciphertext.length);
    }

    try {
      byte[] plaintext = cipher.decrypt(key, nextNonce(), orEmpty(associatedData), ciphertext);
      this.nonce++;

      return plaintext;
    } catch (AEADBadTagException e) {
      throw new InvalidMessageException("Message does not authenticate", e);
    }
  }

  private long nextNonce() {
    if (nonce == RESERVED_NONCE) {
      throw new IllegalStateException("Nonces exhausted");
    }

    return nonce;
  }

  private byte[] orEmpty(byte[] associatedData) {
    return associatedData == null ? NO_ASSOCIATED_DATA : associatedData;
  }
}
