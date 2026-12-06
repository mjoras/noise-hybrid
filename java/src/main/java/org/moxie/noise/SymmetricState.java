package org.moxie.noise;

import org.moxie.noise.crypto.CipherSuite;
import org.moxie.noise.pattern.Role;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * The running state of a handshake: a hash of everything sent and received,
 * and a chaining key that absorbs each shared secret.
 */
class SymmetricState {

  private static final byte[] NO_KEY_MATERIAL = new byte[0];

  private final CipherSuite suite;

  private byte[]      chainingKey;
  private byte[]      handshakeHash;
  private CipherState cipherState;

  SymmetricState(CipherSuite suite, String protocolName) {
    this.suite         = suite;
    this.handshakeHash = createInitialHash(protocolName.getBytes(StandardCharsets.US_ASCII));
    this.chainingKey   = handshakeHash;
  }

  void mixHash(byte[] data) {
    this.handshakeHash = suite.getHash().digest(handshakeHash, data);
  }

  void mixKey(byte[] inputKeyMaterial) {
    byte[][] keys = suite.getHash().deriveKeys(chainingKey, inputKeyMaterial);

    this.chainingKey = keys[0];
    this.cipherState = createCipherState(keys[1]);
  }

  /**
   * @return the ciphertext, or the plaintext itself if no key has been mixed yet
   */
  byte[] encryptAndHash(byte[] plaintext) {
    byte[] ciphertext = hasKey() ? cipherState.encryptWithAd(handshakeHash, plaintext) : plaintext;
    mixHash(ciphertext);

    return ciphertext;
  }

  byte[] decryptAndHash(byte[] ciphertext) throws InvalidMessageException {
    byte[] plaintext = hasKey() ? cipherState.decryptWithAd(handshakeHash, ciphertext) : ciphertext;
    mixHash(ciphertext);

    return plaintext;
  }

  /**
   * @return the length {@link #encryptAndHash} would currently give a plaintext of the given length
   */
  int getEncryptedLength(int plaintextLength) {
    return hasKey() ? plaintextLength + suite.getCipher().getTagLength() : plaintextLength;
  }

  /**
   * @return the transport states, arranged for the given role
   */
  CipherStatePair split(Role role) {
    byte[][]    keys                 = suite.getHash().deriveKeys(chainingKey, NO_KEY_MATERIAL);
    CipherState initiatorToResponder = createCipherState(keys[0]);
    CipherState responderToInitiator = createCipherState(keys[1]);

    return switch (role) {
      case INITIATOR -> new CipherStatePair(initiatorToResponder, responderToInitiator);
      case RESPONDER -> new CipherStatePair(responderToInitiator, initiatorToResponder);
    };
  }

  byte[] getHandshakeHash() {
    return handshakeHash.clone();
  }

  private boolean hasKey() {
    return cipherState != null;
  }

  private byte[] createInitialHash(byte[] protocolName) {
    int hashLength = suite.getHash().getLength();

    return protocolName.length <= hashLength ? Arrays.copyOf(protocolName, hashLength)
                                             : suite.getHash().digest(protocolName);
  }

  private CipherState createCipherState(byte[] derivedKey) {
    return new CipherState(suite.getCipher(), Arrays.copyOf(derivedKey, suite.getCipher().getKeyLength()));
  }
}
