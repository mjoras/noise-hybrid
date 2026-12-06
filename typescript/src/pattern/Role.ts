/**
 * The two parties to a handshake.
 */
export class Role {

  static readonly INITIATOR = new Role('INITIATOR');
  static readonly RESPONDER = new Role('RESPONDER');

  private readonly name: string;

  private constructor(name: string) {
    this.name = name;
  }

  /**
   * @returns both roles, the initiator first
   */
  static values(): Role[] {
    return [Role.INITIATOR, Role.RESPONDER];
  }

  getPeer(): Role {
    return this === Role.INITIATOR ? Role.RESPONDER : Role.INITIATOR;
  }

  toString(): string {
    return this.name;
  }
}
