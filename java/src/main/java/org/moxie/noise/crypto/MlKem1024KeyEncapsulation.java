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
 * ML-KEM-1024, as "MLKEM1024" in a Noise protocol name.
 */
public class MlKem1024KeyEncapsulation implements KeyEncapsulation {

  private static final String         ALGORITHM     = "ML-KEM";
  private static final String         PARAMETER_SET = "ML-KEM-1024";
  private static final RawKeyEncoding ENCODING      = new RawKeyEncoding(ALGORITHM, "30820632300b06096086480165030404030382062100", 1568);

  private final SecureRandom random;

  public MlKem1024KeyEncapsulation() {
    this(new SecureRandom());
  }

  public MlKem1024KeyEncapsulation(SecureRandom random) {
    this.random = random;
  }

  @Override
  public String getName() {
    return "MLKEM1024";
  }

  @Override
  public int getPublicKeyLength() {
    return 1568;
  }

  @Override
  public int getCiphertextLength() {
    return 1568;
  }

  @Override
  public NoiseKeyPair generateKeyPair() {
    try {
      KeyPairGenerator generator = KeyPairGenerator.getInstance(ALGORITHM);
      generator.initialize(new NamedParameterSpec(PARAMETER_SET), random);

      KeyPair keyPair = generator.generateKeyPair();

      return new NoiseKeyPair(new NoisePublicKey(ENCODING.encode(keyPair.getPublic())), keyPair.getPrivate());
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
    KEM.Encapsulated encapsulated = getKem().newEncapsulator(ENCODING.decode(publicKey), random).encapsulate();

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

  private KEM getKem() {
    try {
      return KEM.getInstance(ALGORITHM);
    } catch (NoSuchAlgorithmException e) {
      throw new AssertionError(e);
    }
  }
}
