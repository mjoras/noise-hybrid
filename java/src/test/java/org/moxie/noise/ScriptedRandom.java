package org.moxie.noise;

import java.io.ByteArrayOutputStream;
import java.security.SecureRandom;

/**
 * A source of "randomness" that hands out a fixed script of bytes, so that
 * a handshake can be reproduced exactly.
 */
public class ScriptedRandom extends SecureRandom {

  private final byte[] script;

  private int offset;

  public ScriptedRandom(byte[]... parts) {
    ByteArrayOutputStream script = new ByteArrayOutputStream();

    for (byte[] part : parts) {
      script.writeBytes(part);
    }

    this.script = script.toByteArray();
  }

  @Override
  public void nextBytes(byte[] bytes) {
    if (bytes.length > script.length - offset) {
      throw new IllegalStateException("Script exhausted");
    }

    System.arraycopy(script, offset, bytes, 0, bytes.length);
    this.offset += bytes.length;
  }

  public boolean isExhausted() {
    return offset == script.length;
  }
}
