package org.moxie.noise.crypto;

import javax.crypto.KeyAgreement;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.NamedParameterSpec;

/**
 * X448, as "448" in a Noise protocol name.
 */
public class X448DiffieHellman implements DiffieHellman {

  private static final String         ALGORITHM = "X448";
  private static final RawKeyEncoding ENCODING  = new RawKeyEncoding(ALGORITHM, "3042300506032b656f033900", 56);

  private final SecureRandom random;

  public X448DiffieHellman() {
    this(new SecureRandom());
  }

  public X448DiffieHellman(SecureRandom random) {
    this.random = random;
  }

  @Override
  public String getName() {
    return "448";
  }

  @Override
  public int getPublicKeyLength() {
    return 56;
  }

  @Override
  public KeyPair generateKeyPair() {
    try {
      KeyPairGenerator generator = KeyPairGenerator.getInstance(ALGORITHM);
      generator.initialize(NamedParameterSpec.X448, random);

      return generator.generateKeyPair();
    } catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException e) {
      throw new AssertionError(e);
    }
  }

  @Override
  public byte[] encodePublicKey(PublicKey publicKey) {
    return ENCODING.encode(publicKey);
  }

  /**
   * The JDK rejects a shared secret that is all zeros, as the specification
   * requires of this protocol.
   */
  @Override
  public byte[] agree(PrivateKey privateKey, byte[] publicKey) throws InvalidKeyException {
    try {
      KeyAgreement agreement = KeyAgreement.getInstance(ALGORITHM);
      agreement.init(privateKey);
      agreement.doPhase(ENCODING.decode(publicKey), true);

      return agreement.generateSecret();
    } catch (NoSuchAlgorithmException e) {
      throw new AssertionError(e);
    }
  }
}
