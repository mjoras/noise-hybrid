package org.moxie.noise;

import org.moxie.noise.crypto.CipherSuite;
import org.moxie.noise.keys.NoiseKeyPair;
import org.moxie.noise.keys.NoisePublicKey;
import org.moxie.noise.pattern.HandshakePattern;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * A Noise protocol: a handshake pattern and the algorithms that carry it
 * out, as named by a string such as
 *
 *   Noise_NX1mlkem_MLKEM1024+448_AESGCM_SHA512
 *
 * Every pattern carries the "mlkem" modifier. A pattern whose name already
 * ends in a modifier takes it after a plus sign, as in
 *
 *   Noise_KKnoss+mlkem_MLKEM1024+448_AESGCM_SHA512
 */
public class NoiseProtocol {

  private static final String PREFIX             = "Noise";
  private static final String MODIFIER           = "mlkem";
  private static final String MODIFIER_SEPARATOR = "+";

  private final HandshakePattern pattern;
  private final CipherSuite      suite;

  public NoiseProtocol(HandshakePattern pattern, CipherSuite suite) {
    this.pattern = pattern;
    this.suite   = suite;
  }

  /**
   * @throws NoSuchAlgorithmException if the name is not that of a supported protocol
   */
  public static NoiseProtocol forName(String name) throws NoSuchAlgorithmException {
    String[] sections = name.split("_", 3);

    if (sections.length != 3 || !sections[0].equals(PREFIX)) {
      throw new NoSuchAlgorithmException("Not a Noise protocol name: " + name);
    }

    return new NoiseProtocol(getPattern(sections[1]), CipherSuite.forName(sections[2]));
  }

  /**
   * @return the full protocol name, as mixed into the handshake hash
   */
  public String getName() {
    return PREFIX + "_" + getModifiedName(pattern) + "_" + suite.getName();
  }

  public HandshakePattern getPattern() {
    return pattern;
  }

  public CipherSuite getSuite() {
    return suite;
  }

  /**
   * @return a new key pair suitable for use as a static key
   */
  public NoiseKeyPair generateStaticKeyPair() {
    return suite.generateKeyPair();
  }

  /**
   * @param serialized a static public key, as given by {@link NoisePublicKey#serialize()}
   * @throws InvalidKeyException if the bytes are not the length of a static public key
   */
  public NoisePublicKey decodeStaticPublicKey(byte[] serialized) throws InvalidKeyException {
    return suite.decodePublicKey(serialized);
  }

  /**
   * @param section the pattern section of a protocol name, such as "NX1mlkem"
   * @throws NoSuchAlgorithmException if no pattern takes that name with its modifier
   */
  private static HandshakePattern getPattern(String section) throws NoSuchAlgorithmException {
    return Arrays.stream(HandshakePattern.values())
                 .filter(pattern -> getModifiedName(pattern).equals(section))
                 .findFirst()
                 .orElseThrow(() -> new NoSuchAlgorithmException("Unsupported pattern: " + section));
  }

  /**
   * @return the pattern's name followed by the modifier
   */
  private static String getModifiedName(HandshakePattern pattern) {
    return pattern.name() + (endsInModifier(pattern.name()) ? MODIFIER_SEPARATOR : "") + MODIFIER;
  }

  /**
   * Pattern names are written in capitals and digits, and modifiers in
   * lower case.
   */
  private static boolean endsInModifier(String patternName) {
    return Character.isLowerCase(patternName.charAt(patternName.length() - 1));
  }
}
