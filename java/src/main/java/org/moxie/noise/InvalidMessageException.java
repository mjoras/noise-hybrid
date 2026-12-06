package org.moxie.noise;

/**
 * A received message is truncated, too long, or does not authenticate.
 */
public class InvalidMessageException extends Exception {

  public InvalidMessageException(String message) {
    super(message);
  }

  public InvalidMessageException(String message, Throwable cause) {
    super(message, cause);
  }
}
