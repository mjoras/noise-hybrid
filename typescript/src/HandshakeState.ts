import { CipherStatePair } from './CipherStatePair.js';
import { CipherSuite } from './crypto/CipherSuite.js';
import { InvalidMessageError } from './errors.js';
import { NoiseKeyPair } from './keys/NoiseKeyPair.js';
import { NoisePublicKey } from './keys/NoisePublicKey.js';
import { MessageReader } from './MessageReader.js';
import { MessageWriter } from './MessageWriter.js';
import { NoiseProtocol } from './NoiseProtocol.js';
import { HandshakePattern } from './pattern/HandshakePattern.js';
import { MessagePattern } from './pattern/MessagePattern.js';
import { Role } from './pattern/Role.js';
import { Token } from './pattern/Token.js';
import { SymmetricState } from './SymmetricState.js';

const NO_PROLOGUE = new Uint8Array(0);

/**
 * What the caller of a handshake must do next.
 */
export const Action = {
  WRITE_MESSAGE: 'WRITE_MESSAGE',
  READ_MESSAGE:  'READ_MESSAGE',
  SPLIT:         'SPLIT',
  COMPLETE:      'COMPLETE',
  FAILED:        'FAILED',
} as const;

export type Action = typeof Action[keyof typeof Action];

/**
 * The keys and data a party brings to a handshake.
 */
export interface HandshakeOptions {

  /**
   * Required exactly when the pattern gives this party a static key.
   */
  localStaticKeyPair?: NoiseKeyPair;

  /**
   * Required exactly when the pattern has this party know the peer's static
   * key in advance. In other patterns the peer sends its key, and the
   * caller must check {@link HandshakeState.getRemoteStaticKey} itself.
   */
  remoteStaticKey?: NoisePublicKey;

  /**
   * Data both parties must agree on for the handshake to succeed.
   */
  prologue?: Uint8Array;

}

/**
 * One party's side of a Noise handshake.
 *
 * The caller follows {@link getAction}: writing and reading messages in
 * turn until it calls for a split, which yields the transport ciphers.
 *
 *   const handshake = HandshakeState.create(protocol, Role.INITIATOR);
 *
 *   const message = await handshake.writeMessage(payload);
 *   const payload = await handshake.readMessage(reply);
 *   const ciphers = handshake.split();
 *
 * Each call must finish before the next is made.
 */
export class HandshakeState {

  static readonly MAX_MESSAGE_LENGTH = 65535;

  private readonly role:           Role;
  private readonly pattern:        HandshakePattern;
  private readonly suite:          CipherSuite;
  private readonly symmetricState: SymmetricState;
  private readonly localStatic:    NoiseKeyPair | null;

  private localEphemeral:  NoiseKeyPair | null;
  private remoteStatic:    NoisePublicKey | null;
  private remoteEphemeral: NoisePublicKey | null;

  private messageIndex: number;
  private isSplit:      boolean;
  private isFailed:     boolean;

  private constructor(protocol: NoiseProtocol, role: Role, localStatic: NoiseKeyPair | null, remoteStatic: NoisePublicKey | null, prologue: Uint8Array) {
    this.role            = role;
    this.pattern         = protocol.getPattern();
    this.suite           = protocol.getSuite();
    this.symmetricState  = new SymmetricState(this.suite, protocol.getName());
    this.localStatic     = localStatic;
    this.localEphemeral  = null;
    this.remoteStatic    = remoteStatic;
    this.remoteEphemeral = null;
    this.messageIndex    = 0;
    this.isSplit         = false;
    this.isFailed        = false;

    this.symmetricState.mixHash(prologue);
    this.mixPreMessages();
  }

  /**
   * @throws Error if the options give a key the pattern does not use, or omit one it needs
   */
  static create(protocol: NoiseProtocol, role: Role, options: HandshakeOptions = {}): HandshakeState {
    const pattern      = protocol.getPattern();
    const localStatic  = options.localStaticKeyPair ?? null;
    const remoteStatic = options.remoteStaticKey ?? null;

    HandshakeState.requireKey(protocol, role, 'local static key pair', pattern.hasStatic(role), localStatic !== null);
    HandshakeState.requireKey(protocol, role, 'remote static key', pattern.isStaticKnownInAdvance(role.getPeer()), remoteStatic !== null);

    return new HandshakeState(protocol, role, localStatic, remoteStatic, options.prologue?.slice() ?? NO_PROLOGUE);
  }

  /**
   * @returns what the caller must do next
   */
  getAction(): Action {
    if (this.isFailed)                               return Action.FAILED;
    if (this.isSplit)                                return Action.COMPLETE;
    if (this.isHandshakeFinished())                  return Action.SPLIT;
    if (this.getMessage().getSender() === this.role) return Action.WRITE_MESSAGE;

    return Action.READ_MESSAGE;
  }

  /**
   * @param payload data to carry in the message, which may be empty. How well
   *                it is protected depends on the pattern and the message.
   * @returns the next handshake message
   * @throws InvalidKeyError if a key received from the peer is invalid
   */
  async writeMessage(payload: Uint8Array): Promise<Uint8Array> {
    this.requireAction(Action.WRITE_MESSAGE);

    try {
      const message = await this.createMessage(this.getMessage(), payload);
      this.messageIndex++;

      return message;
    } catch (error) {
      this.isFailed = true;
      throw error;
    }
  }

  /**
   * @param message the next handshake message from the peer
   * @returns the payload the message carries
   * @throws InvalidMessageError if the message is malformed or does not authenticate
   * @throws InvalidKeyError if a key received from the peer is invalid
   */
  async readMessage(message: Uint8Array): Promise<Uint8Array> {
    this.requireAction(Action.READ_MESSAGE);

    try {
      const payload = await this.processMessage(this.getMessage(), message);
      this.messageIndex++;

      return payload;
    } catch (error) {
      this.isFailed = true;
      throw error;
    }
  }

  /**
   * @returns the ciphers for the established channel
   */
  split(): CipherStatePair {
    this.requireAction(Action.SPLIT);
    this.isSplit = true;

    return this.symmetricState.split(this.role);
  }

  /**
   * @returns the peer's static public key, once it has been received or if
   *          it was known in advance, and otherwise null
   */
  getRemoteStaticKey(): NoisePublicKey | null {
    return this.remoteStatic;
  }

  /**
   * @returns a value that is unique to this handshake and equal for both
   *          parties, for binding the channel to other protocols
   */
  getHandshakeHash(): Uint8Array {
    if (!this.isHandshakeFinished()) {
      throw new Error('Handshake is not finished');
    }

    return this.symmetricState.getHandshakeHash();
  }

  // Writing

  private async createMessage(pattern: MessagePattern, payload: Uint8Array): Promise<Uint8Array> {
    const writer = new MessageWriter();

    for (const token of pattern.getTokens()) {
      writer.write(await this.writeToken(token));
    }

    writer.write(await this.symmetricState.encryptAndHash(payload));

    return this.requireSendable(writer.toBytes());
  }

  private async writeToken(token: Token): Promise<Uint8Array> {
    switch (token) {
      case Token.E:    return this.writeEphemeral();
      case Token.S:    return this.writeStatic();
      case Token.EKEM: return this.writeEphemeralEncapsulation();
      case Token.SKEM: return this.writeStaticEncapsulation();
      default:         throw new Error(`Unsupported token: ${token}`);
    }
  }

  private writeEphemeral(): Uint8Array {
    this.localEphemeral = this.suite.generateKeyPair();

    const publicKey = this.localEphemeral.getPublicKey().serialize();
    this.symmetricState.mixHash(publicKey);

    return publicKey;
  }

  private writeStatic(): Promise<Uint8Array> {
    return this.symmetricState.encryptAndHash(this.localStatic!.getPublicKey().serialize());
  }

  /**
   * A ciphertext for the peer's ephemeral key is sent as it is.
   */
  private writeEphemeralEncapsulation(): Uint8Array {
    const encapsulation = this.suite.getKeyEncapsulation().encapsulate(this.remoteEphemeral!.serialize());

    this.symmetricState.mixHash(encapsulation.getCiphertext());
    this.symmetricState.mixKey(encapsulation.getSharedSecret());

    return encapsulation.getCiphertext();
  }

  /**
   * A ciphertext for the peer's static key is encrypted, once there is a
   * key to encrypt it with.
   */
  private async writeStaticEncapsulation(): Promise<Uint8Array> {
    const encapsulation = this.suite.getKeyEncapsulation().encapsulate(this.remoteStatic!.serialize());
    const ciphertext    = await this.symmetricState.encryptAndHash(encapsulation.getCiphertext());

    this.symmetricState.mixKey(encapsulation.getSharedSecret());

    return ciphertext;
  }

  // Reading

  private async processMessage(pattern: MessagePattern, message: Uint8Array): Promise<Uint8Array> {
    const reader = new MessageReader(this.requireReceivable(message));

    for (const token of pattern.getTokens()) {
      await this.readToken(token, reader);
    }

    return this.symmetricState.decryptAndHash(reader.readRemaining());
  }

  private async readToken(token: Token, reader: MessageReader): Promise<void> {
    switch (token) {
      case Token.E:    return this.readEphemeral(reader);
      case Token.S:    return this.readStatic(reader);
      case Token.EKEM: return this.readEphemeralEncapsulation(reader);
      case Token.SKEM: return this.readStaticEncapsulation(reader);
      default:         throw new Error(`Unsupported token: ${token}`);
    }
  }

  private readEphemeral(reader: MessageReader): void {
    const publicKey = reader.read(this.suite.getPublicKeyLength());

    this.symmetricState.mixHash(publicKey);
    this.remoteEphemeral = this.suite.decodePublicKey(publicKey);
  }

  private async readStatic(reader: MessageReader): Promise<void> {
    const length    = this.suite.getPublicKeyLength();
    const publicKey = await this.symmetricState.decryptAndHash(reader.read(this.symmetricState.getEncryptedLength(length)));

    this.remoteStatic = this.suite.decodePublicKey(publicKey);
  }

  private readEphemeralEncapsulation(reader: MessageReader): void {
    const ciphertext = reader.read(this.suite.getKeyEncapsulation().getCiphertextLength());

    this.symmetricState.mixHash(ciphertext);
    this.symmetricState.mixKey(this.decapsulate(this.localEphemeral!, ciphertext));
  }

  private async readStaticEncapsulation(reader: MessageReader): Promise<void> {
    const length     = this.suite.getKeyEncapsulation().getCiphertextLength();
    const ciphertext = await this.symmetricState.decryptAndHash(reader.read(this.symmetricState.getEncryptedLength(length)));

    this.symmetricState.mixKey(this.decapsulate(this.localStatic!, ciphertext));
  }

  // Keys

  private decapsulate(keyPair: NoiseKeyPair, ciphertext: Uint8Array): Uint8Array {
    return this.suite.getKeyEncapsulation().decapsulate(keyPair.getPrivateKey(), ciphertext);
  }

  private getStaticOf(owner: Role): NoisePublicKey {
    return owner === this.role ? this.localStatic!.getPublicKey() : this.remoteStatic!;
  }

  /**
   * Static keys known in advance are hashed as if they had been sent: the
   * initiator's first.
   */
  private mixPreMessages(): void {
    for (const owner of Role.values()) {
      if (this.pattern.isStaticKnownInAdvance(owner)) {
        this.symmetricState.mixHash(this.getStaticOf(owner).serialize());
      }
    }
  }

  // State

  private getMessage(): MessagePattern {
    return this.pattern.getMessages()[this.messageIndex];
  }

  private isHandshakeFinished(): boolean {
    return this.messageIndex === this.pattern.getMessages().length;
  }

  private requireAction(required: Action): void {
    if (this.getAction() !== required) {
      throw new Error(`Expected ${this.getAction()}, not ${required}`);
    }
  }

  private requireSendable(message: Uint8Array): Uint8Array {
    if (message.length > HandshakeState.MAX_MESSAGE_LENGTH) {
      throw new Error('Payload too long');
    }

    return message;
  }

  private requireReceivable(message: Uint8Array): Uint8Array {
    if (message.length > HandshakeState.MAX_MESSAGE_LENGTH) {
      throw new InvalidMessageError(`Message too long: ${message.length}`);
    }

    return message;
  }

  private static requireKey(protocol: NoiseProtocol, role: Role, description: string, required: boolean, present: boolean): void {
    if (required && !present) {
      throw new Error(`${protocol.getName()} requires a ${description} for the ${role}`);
    }

    if (!required && present) {
      throw new Error(`${protocol.getName()} does not use a ${description} for the ${role}`);
    }
  }
}
