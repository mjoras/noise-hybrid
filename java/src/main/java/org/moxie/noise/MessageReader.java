package org.moxie.noise;

import java.util.Arrays;

/**
 * Reads the fields of a handshake message in order.
 */
class MessageReader {

  private final byte[] message;

  private int offset;

  MessageReader(byte[] message) {
    this.message = message;
    this.offset  = 0;
  }

  byte[] read(int length) throws InvalidMessageException {
    if (length > message.length - offset) {
      throw new InvalidMessageException("Message too short");
    }

    byte[] field = Arrays.copyOfRange(message, offset, offset + length);
    this.offset += length;

    return field;
  }

  byte[] readRemaining() {
    byte[] field = Arrays.copyOfRange(message, offset, message.length);
    this.offset = message.length;

    return field;
  }
}
