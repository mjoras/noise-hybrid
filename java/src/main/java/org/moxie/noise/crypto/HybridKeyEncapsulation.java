package org.moxie.noise.crypto;

import org.moxie.noise.keys.NoiseKeyPair;
import org.moxie.noise.keys.NoisePublicKey;

import java.security.InvalidKeyException;
import java.security.PrivateKey;
import java.util.Arrays;

/**
 * Two KEMs used as one, so that a shared secret is safe while either of
 * them is.
 *
 * Every public key, ciphertext and shared secret is the first mechanism's
 * value followed by the second's.
 */
public class HybridKeyEncapsulation implements KeyEncapsulation {

  private final KeyEncapsulation first;
  private final KeyEncapsulation second;

  public HybridKeyEncapsulation(KeyEncapsulation first, KeyEncapsulation second) {
    this.first  = first;
    this.second = second;
  }

  @Override
  public String getName() {
    return first.getName() + "+" + second.getName();
  }

  @Override
  public int getPublicKeyLength() {
    return first.getPublicKeyLength() + second.getPublicKeyLength();
  }

  @Override
  public int getCiphertextLength() {
    return first.getCiphertextLength() + second.getCiphertextLength();
  }

  @Override
  public NoiseKeyPair generateKeyPair() {
    NoiseKeyPair firstKeyPair  = first.generateKeyPair();
    NoiseKeyPair secondKeyPair = second.generateKeyPair();

    byte[]     publicKey  = concatenate(firstKeyPair.getPublicKey().serialize(), secondKeyPair.getPublicKey().serialize());
    PrivateKey privateKey = new HybridPrivateKey(firstKeyPair.getPrivateKey(), secondKeyPair.getPrivateKey());

    return new NoiseKeyPair(new NoisePublicKey(publicKey), privateKey);
  }

  @Override
  public Encapsulation encapsulate(byte[] publicKey) throws InvalidKeyException {
    if (publicKey.length != getPublicKeyLength()) {
      throw new InvalidKeyException("Expected " + getPublicKeyLength() + " byte public key, got " + publicKey.length);
    }

    Encapsulation firstEncapsulation  = first.encapsulate(Arrays.copyOfRange(publicKey, 0, first.getPublicKeyLength()));
    Encapsulation secondEncapsulation = second.encapsulate(Arrays.copyOfRange(publicKey, first.getPublicKeyLength(), publicKey.length));

    return new Encapsulation(concatenate(firstEncapsulation.getCiphertext(), secondEncapsulation.getCiphertext()),
                             concatenate(firstEncapsulation.getSharedSecret(), secondEncapsulation.getSharedSecret()));
  }

  @Override
  public byte[] decapsulate(PrivateKey privateKey, byte[] ciphertext) throws InvalidKeyException {
    if (!(privateKey instanceof HybridPrivateKey hybrid)) {
      throw new InvalidKeyException("Not a " + getName() + " private key");
    }

    byte[] firstSecret  = first.decapsulate(hybrid.getFirst(), Arrays.copyOfRange(ciphertext, 0, first.getCiphertextLength()));
    byte[] secondSecret = second.decapsulate(hybrid.getSecond(), Arrays.copyOfRange(ciphertext, first.getCiphertextLength(), ciphertext.length));

    return concatenate(firstSecret, secondSecret);
  }

  private static byte[] concatenate(byte[] first, byte[] second) {
    byte[] joined = Arrays.copyOf(first, first.length + second.length);
    System.arraycopy(second, 0, joined, first.length, second.length);

    return joined;
  }
}
