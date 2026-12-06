package org.moxie.noise.crypto;

import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;

/**
 * A Diffie-Hellman function, with public keys in their wire encoding.
 */
public interface DiffieHellman {

  /**
   * @return the function's name in a Noise protocol name
   */
  String getName();

  int getPublicKeyLength();

  KeyPair generateKeyPair();

  byte[] encodePublicKey(PublicKey publicKey);

  /**
   * @throws InvalidKeyException if the public key is malformed or the shared secret is all zeros
   */
  byte[] agree(PrivateKey privateKey, byte[] publicKey) throws InvalidKeyException;

}
