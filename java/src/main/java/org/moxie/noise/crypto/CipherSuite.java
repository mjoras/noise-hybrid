package org.moxie.noise.crypto;

import org.moxie.noise.keys.NoiseKeyPair;
import org.moxie.noise.keys.NoisePublicKey;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;

/**
 * The algorithms of a Noise protocol, and the keys built from them.
 */
public class CipherSuite {

  private final KeyEncapsulation keyEncapsulation;
  private final AeadCipher       cipher;
  private final Hash             hash;

  public CipherSuite(KeyEncapsulation keyEncapsulation, AeadCipher cipher, Hash hash) {
    this.keyEncapsulation = keyEncapsulation;
    this.cipher           = cipher;
    this.hash             = hash;
  }

  /**
   * @param name the algorithm sections of a Noise protocol name, such as
   *             "MLKEM1024+448_AESGCM_SHA512"
   * @throws NoSuchAlgorithmException if the suite is not supported
   */
  public static CipherSuite forName(String name) throws NoSuchAlgorithmException {
    KeyEncapsulation keyEncapsulation = new HybridKeyEncapsulation(new MlKem1024KeyEncapsulation(), new DiffieHellmanKeyEncapsulation(new X448DiffieHellman()));
    CipherSuite      suite            = new CipherSuite(keyEncapsulation, new AesGcmCipher(), new Sha512Hash());

    if (!suite.getName().equals(name)) {
      throw new NoSuchAlgorithmException("Unsupported cipher suite: " + name);
    }

    return suite;
  }

  public String getName() {
    return keyEncapsulation.getName() + "_" + cipher.getName() + "_" + hash.getName();
  }

  public KeyEncapsulation getKeyEncapsulation() {
    return keyEncapsulation;
  }

  public AeadCipher getCipher() {
    return cipher;
  }

  public Hash getHash() {
    return hash;
  }

  public NoiseKeyPair generateKeyPair() {
    return keyEncapsulation.generateKeyPair();
  }

  /**
   * @throws InvalidKeyException if the bytes are not the length of a public key
   */
  public NoisePublicKey decodePublicKey(byte[] serialized) throws InvalidKeyException {
    if (serialized.length != keyEncapsulation.getPublicKeyLength()) {
      throw new InvalidKeyException("Expected " + keyEncapsulation.getPublicKeyLength() + " byte public key, got " + serialized.length);
    }

    return new NoisePublicKey(serialized);
  }
}
