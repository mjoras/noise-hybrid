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
import java.security.spec.ECGenParameterSpec;

/**
 * Diffie-Hellman on a NIST curve.
 *
 * A public key is an uncompressed point: the byte 0x04, then the x and y
 * coordinates at the same length each. A shared secret is the x-coordinate
 * of the agreed point.
 */
abstract class NistDiffieHellman implements DiffieHellman {

  private static final String ALGORITHM    = "EC";
  private static final byte   UNCOMPRESSED = 0x04;

  private final String         name;
  private final String         curve;
  private final RawKeyEncoding encoding;
  private final int            publicKeyLength;
  private final SecureRandom   random;

  /**
   * @param name the function's name in a Noise protocol name
   * @param curve the JDK's name for the curve
   * @param x509Prefix what comes before the point in the X.509 encoding of a public key
   */
  NistDiffieHellman(String name, String curve, String x509Prefix, int publicKeyLength, SecureRandom random) {
    this.name            = name;
    this.curve           = curve;
    this.encoding        = new RawKeyEncoding(ALGORITHM, x509Prefix, publicKeyLength);
    this.publicKeyLength = publicKeyLength;
    this.random          = random;
  }

  @Override
  public String getName() {
    return name;
  }

  @Override
  public int getPublicKeyLength() {
    return publicKeyLength;
  }

  @Override
  public KeyPair generateKeyPair() {
    try {
      KeyPairGenerator generator = KeyPairGenerator.getInstance(ALGORITHM);
      generator.initialize(new ECGenParameterSpec(curve), random);

      return generator.generateKeyPair();
    } catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException e) {
      throw new AssertionError(e);
    }
  }

  @Override
  public byte[] encodePublicKey(PublicKey publicKey) {
    return encoding.encode(publicKey);
  }

  /**
   * The JDK rejects a point that is not on the curve. The curve has prime
   * order, so there are no points of small order to rule out.
   */
  @Override
  public byte[] agree(PrivateKey privateKey, byte[] publicKey) throws InvalidKeyException {
    try {
      KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
      agreement.init(privateKey);
      agreement.doPhase(decodePublicKey(publicKey), true);

      return agreement.generateSecret();
    } catch (NoSuchAlgorithmException e) {
      throw new AssertionError(e);
    }
  }

  private PublicKey decodePublicKey(byte[] publicKey) throws InvalidKeyException {
    if (publicKey.length > 0 && publicKey[0] != UNCOMPRESSED) {
      throw new InvalidKeyException("Expected an uncompressed point for " + name + " public key");
    }

    return encoding.decode(publicKey);
  }
}
