/**
 * A received message is truncated, too long, or does not authenticate.
 */
export class InvalidMessageError extends Error {

  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'InvalidMessageError';
  }
}

/**
 * A key is malformed, or is one that a handshake must not proceed with.
 */
export class InvalidKeyError extends Error {

  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'InvalidKeyError';
  }
}
