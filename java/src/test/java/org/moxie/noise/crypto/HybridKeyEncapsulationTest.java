package org.moxie.noise.crypto;

import org.junit.jupiter.api.Test;
import org.moxie.noise.keys.NoiseKeyPair;

import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

class HybridKeyEncapsulationTest {

  private static final int KEM_LENGTH = 1568;
  private static final int DH_LENGTH  = 56;

  private final KeyEncapsulation mlKem  = new MlKem1024KeyEncapsulation();
  private final KeyEncapsulation x448   = new DiffieHellmanKeyEncapsulation(new X448DiffieHellman());
  private final KeyEncapsulation hybrid = new HybridKeyEncapsulation(mlKem, x448);

  @Test
  void namesBothMechanisms() {
    assertEquals("MLKEM1024+448", hybrid.getName());
  }

  @Test
  void joinsValuesOfBothMechanisms() throws Exception {
    NoiseKeyPair  keyPair       = hybrid.generateKeyPair();
    Encapsulation encapsulation = hybrid.encapsulate(keyPair.getPublicKey().serialize());

    assertEquals(KEM_LENGTH + DH_LENGTH, hybrid.getPublicKeyLength());
    assertEquals(KEM_LENGTH + DH_LENGTH, hybrid.getCiphertextLength());
    assertEquals(KEM_LENGTH + DH_LENGTH, keyPair.getPublicKey().serialize().length);
    assertEquals(KEM_LENGTH + DH_LENGTH, encapsulation.getCiphertext().length);
    assertEquals(32 + DH_LENGTH, encapsulation.getSharedSecret().length);
  }

  @Test
  void decapsulatesWhatItEncapsulates() throws Exception {
    NoiseKeyPair  keyPair       = hybrid.generateKeyPair();
    Encapsulation encapsulation = hybrid.encapsulate(keyPair.getPublicKey().serialize());

    assertArrayEquals(encapsulation.getSharedSecret(), hybrid.decapsulate(keyPair.getPrivateKey(), encapsulation.getCiphertext()));
  }

  @Test
  void decapsulatesWithStoredPrivateKey() throws Exception {
    NoiseKeyPair     keyPair    = hybrid.generateKeyPair();
    HybridPrivateKey privateKey = (HybridPrivateKey) keyPair.getPrivateKey();
    PrivateKey       restored   = new HybridPrivateKey(restore(privateKey.getFirst()), restore(privateKey.getSecond()));

    Encapsulation encapsulation = hybrid.encapsulate(keyPair.getPublicKey().serialize());

    assertArrayEquals(encapsulation.getSharedSecret(), hybrid.decapsulate(restored, encapsulation.getCiphertext()));
  }

  @Test
  void decapsulatesToAnotherSecretWithAnotherKey() throws Exception {
    NoiseKeyPair  keyPair       = hybrid.generateKeyPair();
    Encapsulation encapsulation = hybrid.encapsulate(keyPair.getPublicKey().serialize());
    byte[]        secret        = hybrid.decapsulate(hybrid.generateKeyPair().getPrivateKey(), encapsulation.getCiphertext());

    assertFalse(Arrays.equals(encapsulation.getSharedSecret(), 0, 32, secret, 0, 32));
    assertFalse(Arrays.equals(encapsulation.getSharedSecret(), 32, 32 + DH_LENGTH, secret, 32, 32 + DH_LENGTH));
  }

  @Test
  void usesDiffieHellmanPublicKeyAsCiphertext() throws Exception {
    NoiseKeyPair  recipient     = x448.generateKeyPair();
    NoiseKeyPair  sender        = x448.generateKeyPair();
    Encapsulation encapsulation = x448.encapsulate(recipient.getPublicKey().serialize());

    assertEquals(DH_LENGTH, encapsulation.getCiphertext().length);
    assertArrayEquals(encapsulation.getSharedSecret(), x448.decapsulate(recipient.getPrivateKey(), encapsulation.getCiphertext()));
    assertArrayEquals(x448.decapsulate(sender.getPrivateKey(), recipient.getPublicKey().serialize()),
                      x448.decapsulate(recipient.getPrivateKey(), sender.getPublicKey().serialize()));
  }

  @Test
  void rejectsAllZeroDiffieHellmanPublicKey() {
    byte[] publicKey = hybrid.generateKeyPair().getPublicKey().serialize();
    Arrays.fill(publicKey, KEM_LENGTH, KEM_LENGTH + DH_LENGTH, (byte) 0);

    assertThrows(InvalidKeyException.class, () -> hybrid.encapsulate(publicKey));
  }

  @Test
  void rejectsAllZeroDiffieHellmanValueInCiphertext() throws Exception {
    NoiseKeyPair keyPair    = hybrid.generateKeyPair();
    byte[]       ciphertext = hybrid.encapsulate(keyPair.getPublicKey().serialize()).getCiphertext();
    Arrays.fill(ciphertext, KEM_LENGTH, KEM_LENGTH + DH_LENGTH, (byte) 0);

    assertThrows(InvalidKeyException.class, () -> hybrid.decapsulate(keyPair.getPrivateKey(), ciphertext));
  }

  @Test
  void rejectsUnreducedEncapsulationKey() {
    byte[] publicKey = hybrid.generateKeyPair().getPublicKey().serialize();
    Arrays.fill(publicKey, 0, 1536, (byte) 0xFF);

    assertThrows(InvalidKeyException.class, () -> hybrid.encapsulate(publicKey));
  }

  @Test
  void rejectsKeysOfAnotherMechanism() throws Exception {
    NoiseKeyPair keyPair    = hybrid.generateKeyPair();
    byte[]       ciphertext = hybrid.encapsulate(keyPair.getPublicKey().serialize()).getCiphertext();

    assertThrows(InvalidKeyException.class, () -> hybrid.encapsulate(new byte[DH_LENGTH]));
    assertThrows(InvalidKeyException.class, () -> hybrid.decapsulate(mlKem.generateKeyPair().getPrivateKey(), ciphertext));
  }

  /**
   * Stores a private key as its PKCS #8 encoding and reads it back.
   */
  private static PrivateKey restore(PrivateKey privateKey) throws Exception {
    return KeyFactory.getInstance(privateKey.getAlgorithm()).generatePrivate(new PKCS8EncodedKeySpec(privateKey.getEncoded()));
  }
}
