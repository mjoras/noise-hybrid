package org.moxie.noise.crypto;

import org.moxie.noise.keys.NoiseKeyPair;
import org.moxie.noise.keys.NoisePublicKey;

import javax.crypto.DecapsulateException;
import javax.crypto.KEM;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.spec.NamedParameterSpec;

/**
 * ML-KEM, with one of the parameter sets of FIPS 203.
 */
abstract class MlKemKeyEncapsulation implements KeyEncapsulation {

  private static final String ALGORITHM = "ML-KEM";

  private final String         name;
  private final String         parameterSet;
  private final RawKeyEncoding encoding;
  private final int            publicKeyLength;
  private final int            ciphertextLength;
  private final SecureRandom   random;

  /**
   * @param name the mechanism's name in a Noise protocol name
   * @param parameterSet the JDK's name for the parameter set
   * @param x509Prefix what comes before the key in the X.509 encoding of a public key
   */
  MlKemKeyEncapsulation(String name, String parameterSet, String x509Prefix, int publicKeyLength, int ciphertextLength, SecureRandom random) {
    this.name             = name;
    this.parameterSet     = parameterSet;
    this.encoding         = new RawKeyEncoding(ALGORITHM, x509Prefix, publicKeyLength);
    this.publicKeyLength  = publicKeyLength;
    this.ciphertextLength = ciphertextLength;
    this.random           = random;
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
  public int getCiphertextLength() {
    return ciphertextLength;
  }

  @Override
  public NoiseKeyPair generateKeyPair() {
    try {
      KeyPairGenerator generator = KeyPairGenerator.getInstance(ALGORITHM);
      generator.initialize(new NamedParameterSpec(parameterSet), random);

      KeyPair keyPair = generator.generateKeyPair();

      return new NoiseKeyPair(new NoisePublicKey(encoding.encode(keyPair.getPublic())), keyPair.getPrivate());
    } catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException e) {
      throw new AssertionError(e);
    }
  }

  /**
   * The JDK checks that the public key's coefficients are reduced, as FIPS
   * 203 requires before encapsulating.
   */
  @Override
  public Encapsulation encapsulate(byte[] publicKey) throws InvalidKeyException {
    KEM.Encapsulated encapsulated = getKem().newEncapsulator(encoding.decode(publicKey), random).encapsulate();

    return new Encapsulation(encapsulated.encapsulation(), encapsulated.key().getEncoded());
  }

  @Override
  public byte[] decapsulate(PrivateKey privateKey, byte[] ciphertext) throws InvalidKeyException {
    try {
      return getKem().newDecapsulator(privateKey).decapsulate(ciphertext).getEncoded();
    } catch (DecapsulateException e) {
      throw new IllegalArgumentException("Ciphertext has the wrong length", e);
    }
  }

  /**
   * A KEM of this parameter set alone, which turns away the keys of any
   * other.
   */
  private KEM getKem() {
    try {
      return KEM.getInstance(parameterSet);
    } catch (NoSuchAlgorithmException e) {
      throw new AssertionError(e);
    }
  }
}
