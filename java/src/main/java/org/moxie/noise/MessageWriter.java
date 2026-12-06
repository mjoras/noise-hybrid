package org.moxie.noise;

import java.io.ByteArrayOutputStream;

/**
 * Collects the fields of a handshake message in order.
 */
class MessageWriter {

  private final ByteArrayOutputStream message = new ByteArrayOutputStream();

  void write(byte[] field) {
    message.writeBytes(field);
  }

  byte[] toByteArray() {
    return message.toByteArray();
  }
}
