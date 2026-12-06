import { InvalidMessageError } from './errors.js';

/**
 * Reads the fields of a handshake message in order.
 */
export class MessageReader {

  private readonly message: Uint8Array;

  private offset: number;

  constructor(message: Uint8Array) {
    this.message = message;
    this.offset  = 0;
  }

  read(length: number): Uint8Array {
    if (length > this.message.length - this.offset) {
      throw new InvalidMessageError('Message too short');
    }

    const field = this.message.slice(this.offset, this.offset + length);
    this.offset += length;

    return field;
  }

  readRemaining(): Uint8Array {
    const field = this.message.slice(this.offset);
    this.offset = this.message.length;

    return field;
  }
}
