package org.moxie.noise.crypto;

import org.moxie.noise.keys.NoiseKeyPair;

import java.security.InvalidKeyException;
import java.security.PrivateKey;

/**
 * A key encapsulation mechanism, with public keys in their wire encoding.
 */
public interface KeyEncapsulation {

  /**
   * @return the mechanism's name in a Noise protocol name
   */
  String getName();

  int getPublicKeyLength();

  int getCiphertextLength();

  NoiseKeyPair generateKeyPair();

  /**
   * @throws InvalidKeyException if the public key is malformed
   */
  Encapsulation encapsulate(byte[] publicKey) throws InvalidKeyException;

  /**
   * @param ciphertext a ciphertext of exactly {@link #getCiphertextLength()} bytes
   * @throws InvalidKeyException if the private key is not a key for this
   *                             mechanism, or the ciphertext is one the mechanism rejects
   */
  byte[] decapsulate(PrivateKey privateKey, byte[] ciphertext) throws InvalidKeyException;

}
