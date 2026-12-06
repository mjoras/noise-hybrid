# Noise with ML-KEM

Java, TypeScript and Rust implementations of the draft `mlkem`
modifier for the [Noise Protocol Framework](https://noiseprotocol.org/noise.html),
using a hybrid of ML-KEM-1024 and X448.

The modifier takes a Noise pattern and replaces each Diffie-Hellman with a
KEM encapsulation. Here the KEM is a hybrid, so every public key,
ciphertext, and shared secret is an ML-KEM-1024 value followed by an X448
value.

Static keys authenticate by decapsulating, so there are no signatures
anywhere. The intent is that authentication, as well as confidentiality,
survives an attacker with a quantum computer.

A KEM is less flexible than DH. Only one side can encapsulate to a given
key, so a pattern can't have a token that both parties compute from keys
they already hold. That rules out patterns like `XX`, `IK` etc, and
leaves the thirteen patterns listed below.

## Layout

    java/         Java 25, JDK primitives only, no runtime dependencies
    typescript/   TypeScript, on the noble libraries and WebCrypto
    rust/         Rust, no_std with alloc
    vectors/      Test vectors and the script that generates them

## Building

    cd java        && mvn test
    cd typescript  && npm install && npm test
    cd rust        && cargo test

To regenerate the vectors:

    cd vectors     && npm install && npm run generate

## Example

The responder in an `NX1` handshake.

Java:

```java
NoiseProtocol protocol  = NoiseProtocol.forName("Noise_NX1mlkem_MLKEM1024+448_AESGCM_SHA512");
NoiseKeyPair  staticKey = protocol.generateStaticKeyPair();

HandshakeState handshake = HandshakeState.newBuilder(protocol, Role.RESPONDER)
                                         .setLocalStaticKeyPair(staticKey)
                                         .build();

handshake.readMessage(message1);
byte[] message2 = handshake.writeMessage(payload);
handshake.readMessage(message3);

CipherStatePair ciphers    = handshake.split();
byte[]          ciphertext = ciphers.getSender().encryptWithAd(null, plaintext);
```

TypeScript:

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

Rust:

```rust
let protocol   = NoiseProtocol::for_name("Noise_NX1mlkem_MLKEM1024+448_AESGCM_SHA512")?;
let static_key = protocol.generate_static_key_pair(&mut SystemRandom);

let mut handshake = HandshakeState::builder(&protocol, Role::Responder)
    .local_static_key_pair(static_key)
    .build()?;

handshake.read_message(&message1)?;
let message2 = handshake.write_message(payload)?;
handshake.read_message(&message3)?;

let mut ciphers = handshake.split()?;
let ciphertext  = ciphers.sender().encrypt_with_ad(b"", plaintext)?;
```

# Wire format

## 1. Protocol names

    Noise_<pattern>mlkem_MLKEM1024+448_AESGCM_SHA512

If the pattern name already ends in a modifier, `mlkem` is added with a
plus sign: `KKnoss+mlkem`.

There is one suite:

| Name            | Algorithm                    | Sizes in bytes                                     |
| --------------- | ---------------------------- | -------------------------------------------------- |
| `MLKEM1024+448` | the hybrid KEM in section 3  | public key 1624, ciphertext 1624, shared secret 88 |
| `AESGCM`        | AES-256-GCM                  | key 32, tag 16                                     |
| `SHA512`        | SHA-512                      | `HASHLEN` 64                                       |

## 2. Patterns

    N:        <- s  ...  -> skem
    NN:       -> e  /  <- ekem
    NK:       <- s  ...  -> e, skem  /  <- ekem
    NX1:      -> e  /  <- ekem, s  /  -> skem
    X1N:      -> e  /  <- ekem  /  -> s  /  <- skem
    X1K:      <- s  ...  -> e, skem  /  <- ekem  /  -> s  /  <- skem
    X1X1:     -> e  /  <- ekem, s  /  -> skem, s  /  <- skem
    KN:       -> s  ...  -> e  /  <- ekem, skem
    KKnoss:   -> s  <- s  ...  -> e, skem  /  <- ekem, skem
    KX1:      -> s  ...  -> e  /  <- ekem, skem, s  /  -> skem
    IN:       -> e, s  /  <- ekem, skem
    IKnoss:   <- s  ...  -> e, skem, s  /  <- ekem, skem
    IX1:      -> e, s  /  <- ekem, skem, s  /  -> skem

Each of these is the Noise pattern of the same name after applying the
modifier's rules:

- Patterns with `ss` are out. So are patterns where the initiator sends
  `se` or the responder sends `es`.
- An `e` is dropped unless a later message has an `ee` for it.
- `ee` becomes `ekem`. `es` and `se` become `skem`.

`KKnoss` and `IKnoss` are `KK` and `IK` with the `ss` removed.

## 3. The hybrid KEM

`MLKEM1024+448` is ML-KEM-1024 (FIPS 203) alongside X448 (RFC 7748), with
X448 used as a KEM: the "ciphertext" is the public key of a key pair
generated for that one encapsulation.

| Value         | ML-KEM-1024 part        | X448 part                      | Bytes |
| ------------- | ----------------------- | ------------------------------ | ----- |
| Public key    | encapsulation key, 1568 | public key, 56                 | 1624  |
| Ciphertext    | ciphertext, 1568        | public key of a fresh pair, 56 | 1624  |
| Shared secret | shared secret, 32       | X448 output, 56                | 88    |

`Encaps(pk)`:

    kem_ct, kem_ss = ML-KEM.Encaps(pk[0:1568])
    x_priv, x_pub  = X448.GenerateKeypair()
    dh_ss          = X448(x_priv, pk[1568:1624])
    return kem_ct || x_pub, kem_ss || dh_ss

`Decaps(sk, ct)`:

    kem_ss = ML-KEM.Decaps(sk.kem, ct[0:1568])
    dh_ss  = X448(sk.x448, ct[1568:1624])
    return kem_ss || dh_ss

Static keys and the initiator's ephemeral key are both key pairs of this
KEM.

## 4. Tokens

On the sending side:

- `e`: Generate an ephemeral key pair. Write the public key and call
  `MixHash(public key)`.
- `s`: Write `EncryptAndHash(static public key)`.
- `ekem`: Call `Encaps` on the peer's ephemeral key. Write the ciphertext,
  then `MixHash(ciphertext)` and `MixKey(shared secret)`.
- `skem`: Call `Encaps` on the peer's static key. Write
  `EncryptAndHash(ciphertext)`, then `MixKey(shared secret)`.

The receiver does the same with `DecryptAndHash` and `Decaps`. A field
written with `EncryptAndHash` is 16 bytes longer once a cipher key exists.

The `ekem` ciphertext always goes out in the clear. The `skem` ciphertext
is encrypted if there's a key to encrypt it with, which there is unless
`skem` is the first key agreement in the handshake (`N`, `NK`, `X1K`,
`KKnoss`, `IKnoss`).

A pre-message `s` is `MixHash(static public key)`, initiator's first, as
in Noise.

## 6. Message sizes

`NX1mlkem` with payloads of `p1`, `p2` and `p3` bytes:

| Message | Contents                            | Bytes     |
| ------- | ----------------------------------- | --------- |
| 1       | `e` 1624, payload                   | 1624 + p1 |
| 2       | `ekem` 1624, `s` 1640, payload + 16 | 3280 + p2 |
| 3       | `skem` 1640, payload + 16           | 1656 + p3 |

## 7. Test vectors

`vectors/vectors.json` has one transcript per pattern. Every random input
is fixed, so an implementation can replay a vector exactly:

- A key pair takes the ML-KEM key generation seed (`d || z`, 64 bytes),
  then the X448 private key (56 bytes).
- An encapsulation takes the ML-KEM randomness (`m`, 32 bytes), then the
  private key for the fresh X448 pair (56 bytes).

Each party draws in the order it uses things: its ephemeral key pair if
it has one, then each encapsulation as it comes up.
