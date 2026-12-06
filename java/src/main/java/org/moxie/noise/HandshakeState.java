package org.moxie.noise;

import org.moxie.noise.crypto.CipherSuite;
import org.moxie.noise.crypto.Encapsulation;
import org.moxie.noise.keys.NoiseKeyPair;
import org.moxie.noise.keys.NoisePublicKey;
import org.moxie.noise.pattern.HandshakePattern;
import org.moxie.noise.pattern.MessagePattern;
import org.moxie.noise.pattern.Role;
import org.moxie.noise.pattern.Token;

import java.security.InvalidKeyException;
import java.util.Optional;

/**
 * One party's side of a Noise handshake.
 *
 * The caller follows {@link #getAction()}: writing and reading messages in
 * turn until it calls for a split, which yields the transport ciphers.
 *
 *   HandshakeState handshake = HandshakeState.newBuilder(protocol, Role.RESPONDER)
 *                                            .setLocalStaticKeyPair(keyPair)
 *                                            .build();
 *
 *   byte[]          payload = handshake.readMessage(message);
 *   byte[]          reply   = handshake.writeMessage(payload);
 *   CipherStatePair ciphers = handshake.split();
 *
 * A HandshakeState is not safe for concurrent use.
 */
public class HandshakeState {

  public enum Action {WRITE_MESSAGE, READ_MESSAGE, SPLIT, COMPLETE, FAILED}

  public static final int MAX_MESSAGE_LENGTH = 65535;

  private final Role             role;
  private final HandshakePattern pattern;
  private final CipherSuite      suite;
  private final SymmetricState   symmetricState;
  private final NoiseKeyPair     localStatic;

  private NoiseKeyPair   localEphemeral;
  private NoisePublicKey remoteStatic;
  private NoisePublicKey remoteEphemeral;

  private int     messageIndex;
  private boolean split;
  private boolean failed;

  private HandshakeState(NoiseProtocol protocol, Role role, NoiseKeyPair localStatic, NoisePublicKey remoteStatic, byte[] prologue) {
    this.role           = role;
    this.pattern        = protocol.getPattern();
    this.suite          = protocol.getSuite();
    this.symmetricState = new SymmetricState(suite, protocol.getName());
    this.localStatic    = localStatic;
    this.remoteStatic   = remoteStatic;

    symmetricState.mixHash(prologue);
    mixPreMessages();
  }

  public static Builder newBuilder(NoiseProtocol protocol, Role role) {
    return new Builder(protocol, role);
  }

  /**
   * @return what the caller must do next
   */
  public Action getAction() {
    if (failed)                           return Action.FAILED;
    if (split)                            return Action.COMPLETE;
    if (isHandshakeFinished())            return Action.SPLIT;
    if (getMessage().getSender() == role) return Action.WRITE_MESSAGE;

    return Action.READ_MESSAGE;
  }

  /**
   * @param payload data to carry in the message, which may be empty. How well
   *                it is protected depends on the pattern and the message.
   * @return the next handshake message
   * @throws InvalidKeyException if a key received from the peer is invalid
   */
  public byte[] writeMessage(byte[] payload) throws InvalidKeyException {
    requireAction(Action.WRITE_MESSAGE);

    try {
      byte[] message = createMessage(getMessage(), payload);
      this.messageIndex++;

      return message;
    } catch (InvalidKeyException | RuntimeException e) {
      this.failed = true;
      throw e;
    }
  }

  /**
   * @param message the next handshake message from the peer
   * @return the payload the message carries
   * @throws InvalidMessageException if the message is malformed or does not authenticate
   * @throws InvalidKeyException if a ciphertext received from the peer is invalid, or
   *                             this party's static key is not a key for the protocol
   */
  public byte[] readMessage(byte[] message) throws InvalidMessageException, InvalidKeyException {
    requireAction(Action.READ_MESSAGE);

    try {
      byte[] payload = processMessage(getMessage(), message);
      this.messageIndex++;

      return payload;
    } catch (InvalidMessageException | InvalidKeyException | RuntimeException e) {
      this.failed = true;
      throw e;
    }
  }

  /**
   * @return the ciphers for the established channel
   */
  public CipherStatePair split() {
    requireAction(Action.SPLIT);
    this.split = true;

    return symmetricState.split(role);
  }

  /**
   * @return the peer's static public key, once it has been received or if it was known in advance
   */
  public Optional<NoisePublicKey> getRemoteStaticKey() {
    return Optional.ofNullable(remoteStatic);
  }

  /**
   * @return a value that is unique to this handshake and equal for both
   *         parties, for binding the channel to other protocols
   */
  public byte[] getHandshakeHash() {
    if (!isHandshakeFinished()) {
      throw new IllegalStateException("Handshake is not finished");
    }

    return symmetricState.getHandshakeHash();
  }

  // Writing

  private byte[] createMessage(MessagePattern pattern, byte[] payload) throws InvalidKeyException {
    MessageWriter writer = new MessageWriter();

    for (Token token : pattern.getTokens()) {
      writer.write(writeToken(token));
    }

    writer.write(symmetricState.encryptAndHash(payload));

    return requireSendable(writer.toByteArray());
  }

  private byte[] writeToken(Token token) throws InvalidKeyException {
    return switch (token) {
      case E    -> writeEphemeral();
      case S    -> writeStatic();
      case EKEM -> writeEphemeralEncapsulation();
      case SKEM -> writeStaticEncapsulation();
    };
  }

  private byte[] writeEphemeral() {
    this.localEphemeral = suite.generateKeyPair();

    byte[] publicKey = localEphemeral.getPublicKey().serialize();
    symmetricState.mixHash(publicKey);

    return publicKey;
  }

  private byte[] writeStatic() {
    return symmetricState.encryptAndHash(localStatic.getPublicKey().serialize());
  }

  /**
   * A ciphertext for the peer's ephemeral key is sent in the clear.
   */
  private byte[] writeEphemeralEncapsulation() throws InvalidKeyException {
    Encapsulation encapsulation = encapsulateTo(remoteEphemeral);

    symmetricState.mixHash(encapsulation.getCiphertext());
    symmetricState.mixKey(encapsulation.getSharedSecret());

    return encapsulation.getCiphertext();
  }

  /**
   * A ciphertext for the peer's static key is encrypted once there is a key
   * to encrypt it with.
   */
  private byte[] writeStaticEncapsulation() throws InvalidKeyException {
    Encapsulation encapsulation = encapsulateTo(remoteStatic);
    byte[]        ciphertext    = symmetricState.encryptAndHash(encapsulation.getCiphertext());

    symmetricState.mixKey(encapsulation.getSharedSecret());

    return ciphertext;
  }

  // Reading

  private byte[] processMessage(MessagePattern pattern, byte[] message) throws InvalidMessageException, InvalidKeyException {
    MessageReader reader = new MessageReader(requireReceivable(message));

    for (Token token : pattern.getTokens()) {
      readToken(token, reader);
    }

    return symmetricState.decryptAndHash(reader.readRemaining());
  }

  private void readToken(Token token, MessageReader reader) throws InvalidMessageException, InvalidKeyException {
    switch (token) {
      case E    -> readEphemeral(reader);
      case S    -> readStatic(reader);
      case EKEM -> readEphemeralEncapsulation(reader);
      case SKEM -> readStaticEncapsulation(reader);
    }
  }

  private void readEphemeral(MessageReader reader) throws InvalidMessageException {
    byte[] publicKey = reader.read(suite.getKeyEncapsulation().getPublicKeyLength());

    symmetricState.mixHash(publicKey);
    this.remoteEphemeral = new NoisePublicKey(publicKey);
  }

  private void readStatic(MessageReader reader) throws InvalidMessageException {
    int    length    = suite.getKeyEncapsulation().getPublicKeyLength();
    byte[] publicKey = symmetricState.decryptAndHash(reader.read(symmetricState.getEncryptedLength(length)));

    this.remoteStatic = new NoisePublicKey(publicKey);
  }

  private void readEphemeralEncapsulation(MessageReader reader) throws InvalidMessageException, InvalidKeyException {
    byte[] ciphertext = reader.read(suite.getKeyEncapsulation().getCiphertextLength());

    symmetricState.mixHash(ciphertext);
    symmetricState.mixKey(decapsulate(localEphemeral, ciphertext));
  }

  private void readStaticEncapsulation(MessageReader reader) throws InvalidMessageException, InvalidKeyException {
    int    length     = suite.getKeyEncapsulation().getCiphertextLength();
    byte[] ciphertext = symmetricState.decryptAndHash(reader.read(symmetricState.getEncryptedLength(length)));

    symmetricState.mixKey(decapsulate(localStatic, ciphertext));
  }

  // Keys

  private Encapsulation encapsulateTo(NoisePublicKey recipient) throws InvalidKeyException {
    return suite.getKeyEncapsulation().encapsulate(recipient.serialize());
  }

  private byte[] decapsulate(NoiseKeyPair recipient, byte[] ciphertext) throws InvalidKeyException {
    return suite.getKeyEncapsulation().decapsulate(recipient.getPrivateKey(), ciphertext);
  }

  private NoisePublicKey getStaticOf(Role owner) {
    return owner == role ? localStatic.getPublicKey() : remoteStatic;
  }

  /**
   * Static keys known in advance are hashed as if they had been sent: the
   * initiator's first.
   */
  private void mixPreMessages() {
    for (Role owner : Role.values()) {
      if (pattern.isStaticKnownInAdvance(owner)) {
        symmetricState.mixHash(getStaticOf(owner).serialize());
      }
    }
  }

  // State

  private MessagePattern getMessage() {
    return pattern.getMessages().get(messageIndex);
  }

  private boolean isHandshakeFinished() {
    return messageIndex == pattern.getMessages().size();
  }

  private void requireAction(Action required) {
    if (getAction() != required) {
      throw new IllegalStateException("Expected " + getAction() + ", not " + required);
    }
  }

  private byte[] requireSendable(byte[] message) {
    if (message.length > MAX_MESSAGE_LENGTH) {
      throw new IllegalArgumentException("Payload too long");
    }

    return message;
  }

  private byte[] requireReceivable(byte[] message) throws InvalidMessageException {
    if (message.length > MAX_MESSAGE_LENGTH) {
      throw new InvalidMessageException("Message too long: " + message.length);
    }

    return message;
  }

  public static class Builder {

    private static final byte[] NO_PROLOGUE = new byte[0];

    private final NoiseProtocol protocol;
    private final Role          role;

    private NoiseKeyPair   localStatic;
    private NoisePublicKey remoteStatic;
    private byte[]         prologue = NO_PROLOGUE;

    private Builder(NoiseProtocol protocol, Role role) {
      this.protocol = protocol;
      this.role     = role;
    }

    /**
     * Required exactly when the pattern gives this party a static key.
     */
    public Builder setLocalStaticKeyPair(NoiseKeyPair localStatic) {
      this.localStatic = localStatic;
      return this;
    }

    /**
     * Required exactly when the pattern has this party know the peer's static
     * key in advance. In other patterns the peer sends its key, and the
     * caller must check {@link HandshakeState#getRemoteStaticKey()} itself.
     */
    public Builder setRemoteStaticKey(NoisePublicKey remoteStatic) {
      this.remoteStatic = remoteStatic;
      return this;
    }

    /**
     * Data both parties must agree on for the handshake to succeed.
     */
    public Builder setPrologue(byte[] prologue) {
      this.prologue = prologue.clone();
      return this;
    }

    public HandshakeState build() {
      HandshakePattern pattern = protocol.getPattern();

      requireKey("local static key pair", pattern.hasStatic(role), localStatic != null);
      requireKey("remote static key", pattern.isStaticKnownInAdvance(role.getPeer()), remoteStatic != null);
      requireStaticLength(localStatic == null ? null : localStatic.getPublicKey());
      requireStaticLength(remoteStatic);

      return new HandshakeState(protocol, role, localStatic, remoteStatic, prologue);
    }

    private void requireKey(String description, boolean required, boolean present) {
      if (required && !present) {
        throw new IllegalArgumentException(protocol.getName() + " requires a " + description + " for the " + role);
      }

      if (!required && present) {
        throw new IllegalArgumentException(protocol.getName() + " does not use a " + description + " for the " + role);
      }
    }

    private void requireStaticLength(NoisePublicKey key) {
      int length = protocol.getSuite().getKeyEncapsulation().getPublicKeyLength();

      if (key != null && key.serialize().length != length) {
        throw new IllegalArgumentException(protocol.getName() + " static keys must be " + length + " bytes");
      }
    }
  }
}
