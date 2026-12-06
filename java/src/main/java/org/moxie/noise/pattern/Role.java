package org.moxie.noise.pattern;

/**
 * The two parties to a handshake.
 */
public enum Role {

  INITIATOR,
  RESPONDER;

  public Role getPeer() {
    return this == INITIATOR ? RESPONDER : INITIATOR;
  }
}
