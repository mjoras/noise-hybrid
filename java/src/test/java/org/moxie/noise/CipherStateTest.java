package org.moxie.noise;

import org.junit.jupiter.api.Test;
import org.moxie.noise.crypto.AesGcmCipher;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class CipherStateTest {

  private static final byte[] KEY     = new byte[32];
  private static final byte[] MESSAGE = "message".getBytes();

  @Test
  void encryptsEachMessageDifferently() {
    CipherState sender = new CipherState(new AesGcmCipher(), KEY);

    byte[] first  = sender.encryptWithAd(null, MESSAGE);
    byte[] second = sender.encryptWithAd(null, MESSAGE);

    assertEquals(MESSAGE.length + 16, first.length);
    assertThrows(AssertionError.class, () -> assertArrayEquals(first, second));
  }

  @Test
  void decryptsInOrderOnly() throws Exception {
    CipherState sender   = new CipherState(new AesGcmCipher(), KEY);
    CipherState receiver = new CipherState(new AesGcmCipher(), KEY);

    byte[] first  = sender.encryptWithAd(null, MESSAGE);
    byte[] second = sender.encryptWithAd(null, MESSAGE);

    assertThrows(InvalidMessageException.class, () -> receiver.decryptWithAd(null, second));
    assertArrayEquals(MESSAGE, receiver.decryptWithAd(null, first));
    assertArrayEquals(MESSAGE, receiver.decryptWithAd(null, second));
    assertThrows(InvalidMessageException.class, () -> receiver.decryptWithAd(null, second));
  }

  @Test
  void authenticatesAssociatedData() {
    CipherState sender   = new CipherState(new AesGcmCipher(), KEY);
    CipherState receiver = new CipherState(new AesGcmCipher(), KEY);

    byte[] encrypted = sender.encryptWithAd("one".getBytes(), MESSAGE);

    assertThrows(InvalidMessageException.class, () -> receiver.decryptWithAd("two".getBytes(), encrypted));
  }

  @Test
  void limitsMessageLength() {
    CipherState state = new CipherState(new AesGcmCipher(), KEY);

    assertEquals(CipherState.MAX_MESSAGE_LENGTH, state.encryptWithAd(null, new byte[CipherState.MAX_MESSAGE_LENGTH - 16]).length);
    assertThrows(IllegalArgumentException.class, () -> state.encryptWithAd(null, new byte[CipherState.MAX_MESSAGE_LENGTH - 15]));
    assertThrows(InvalidMessageException.class, () -> state.decryptWithAd(null, new byte[CipherState.MAX_MESSAGE_LENGTH + 1]));
  }
}
