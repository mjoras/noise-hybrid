package org.moxie.noise.crypto;

import org.moxie.noise.keys.NoiseKeyPair;
import org.moxie.noise.keys.NoisePublicKey;

import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.PrivateKey;

/**
 * A Diffie-Hellman function used as a KEM.
 *
 * A ciphertext is the public key of a key pair made for that one
 * encapsulation, and the shared secret is the Diffie-Hellman of that pair
 * with the recipient's.
 */
public class DiffieHellmanKeyEncapsulation implements KeyEncapsulation {

  private final DiffieHellman diffieHellman;

  public DiffieHellmanKeyEncapsulation(DiffieHellman diffieHellman) {
    this.diffieHellman = diffieHellman;
  }

  @Override
  public String getName() {
    return diffieHellman.getName();
  }

  @Override
  public int getPublicKeyLength() {
    return diffieHellman.getPublicKeyLength();
  }

  @Override
  public int getCiphertextLength() {
    return diffieHellman.getPublicKeyLength();
  }

  @Override
  public NoiseKeyPair generateKeyPair() {
    KeyPair keyPair = diffieHellman.generateKeyPair();

    return new NoiseKeyPair(new NoisePublicKey(diffieHellman.encodePublicKey(keyPair.getPublic())), keyPair.getPrivate());
  }

  /**
   * @throws InvalidKeyException if the public key is malformed or the shared secret is all zeros
   */
  @Override
  public Encapsulation encapsulate(byte[] publicKey) throws InvalidKeyException {
    KeyPair fresh = diffieHellman.generateKeyPair();

    return new Encapsulation(diffieHellman.encodePublicKey(fresh.getPublic()), diffieHellman.agree(fresh.getPrivate(), publicKey));
  }

  /**
   * @throws InvalidKeyException if the ciphertext is malformed or the shared secret is all zeros
   */
  @Override
  public byte[] decapsulate(PrivateKey privateKey, byte[] ciphertext) throws InvalidKeyException {
    return diffieHellman.agree(privateKey, ciphertext);
  }
}
