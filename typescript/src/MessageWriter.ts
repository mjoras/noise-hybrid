/**
 * Collects the fields of a handshake message in order.
 */
export class MessageWriter {

  private readonly fields: Uint8Array[] = [];

  write(field: Uint8Array): void {
    this.fields.push(field);
  }

  toBytes(): Uint8Array {
    const message = new Uint8Array(this.fields.reduce((length, field) => length + field.length, 0));
    let   offset  = 0;

    for (const field of this.fields) {
      message.set(field, offset);
      offset += field.length;
    }

    return message;
  }
}
