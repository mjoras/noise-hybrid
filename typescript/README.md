# noise-hybrid

An implementation of the draft `mlkem` modifier for the
[Noise Protocol Framework](https://noiseprotocol.org/noise.html), using a
hybrid of ML-KEM-768 or ML-KEM-1024 and one of X448, P-384 or P-521.
Every Diffie-Hellman in a Noise pattern is replaced by an encapsulation to a
hybrid key, so you have to break both algorithms to learn a secret.

The wire format, the thirteen supported patterns and the test vectors are
described in the [repository](https://github.com/moxie0/noise-hybrid),
which also has the same library in Java and Rust.

This follows a draft that is still changing. There is no formal analysis
of it yet, and this code has not been audited.

## Install

    npm install noise-hybrid

AES-GCM comes from WebCrypto, so this runs in browsers and in Node 20 or
later.

## Usage

The responder in an `NX1` handshake:

```typescript
const protocol  = NoiseProtocol.forName('Noise_NX1mlkem_MLKEM1024+448_AESGCM_SHA512');
const staticKey = protocol.generateStaticKeyPair();

const handshake = HandshakeState.create(protocol, Role.RESPONDER, { localStaticKeyPair: staticKey });

await handshake.readMessage(message1);
const message2 = await handshake.writeMessage(payload);
await handshake.readMessage(message3);

const ciphers    = handshake.split();
const ciphertext = await ciphers.getSender().encryptWithAd(null, plaintext);
```

Protocols are named `Noise_<pattern>mlkem_MLKEM1024+448_AESGCM_SHA512`,
where the pattern is one of `N`, `NN`, `NK`, `NX1`, `X1N`, `X1K`, `X1X1`,
`KN`, `KX1`, `IN` or `IX1`. There are also `KKnoss` and `IKnoss`, which
take a plus sign: `Noise_KKnoss+mlkem_...`.

For P-384 or P-521 in place of X448, use `MLKEM1024+P384` or
`MLKEM1024+P521` in the name: `Noise_NX1mlkem_MLKEM1024+P384_AESGCM_SHA512`.
For ML-KEM-768 in place of ML-KEM-1024, use `MLKEM768` with any of the
three: `Noise_NX1mlkem_MLKEM768+448_AESGCM_SHA512`.

## License

Apache 2.0
