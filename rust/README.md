# noise-hybrid

An implementation of the draft `mlkem` modifier for the
[Noise Protocol Framework](https://noiseprotocol.org/noise.html), using a
hybrid of ML-KEM-768 or ML-KEM-1024 and a Diffie-Hellman function: X448,
NIST P-384 or NIST P-521. Every Diffie-Hellman in a Noise pattern is
replaced by an encapsulation to a hybrid key, so you have to break both
algorithms to learn a secret.

The wire format, the thirteen supported patterns and the test vectors are
described in the [repository](https://github.com/moxie0/noise-hybrid),
which also has the same library in Java and TypeScript.

This follows a draft that is still changing. There is no formal analysis
of it yet, and this code has not been audited.

## Install

    cargo add noise-hybrid

The crate is `no_std` with `alloc`. The default `std` feature adds
`SystemRandom`; without it you supply your own `RandomSource`.

## Usage

The responder in an `NX1` handshake:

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

Protocols are named `Noise_<pattern>mlkem_<suite>`, where the suite is one
of

    MLKEM768+448_AESGCM_SHA512      ML-KEM-768 and X448
    MLKEM768+P384_AESGCM_SHA512     ML-KEM-768 and NIST P-384
    MLKEM768+P521_AESGCM_SHA512     ML-KEM-768 and NIST P-521
    MLKEM1024+448_AESGCM_SHA512     ML-KEM-1024 and X448
    MLKEM1024+P384_AESGCM_SHA512    ML-KEM-1024 and NIST P-384
    MLKEM1024+P521_AESGCM_SHA512    ML-KEM-1024 and NIST P-521

and the pattern is one of `N`, `NN`, `NK`, `NX1`, `X1N`, `X1K`, `X1X1`,
`KN`, `KX1`, `IN` or `IX1`. There are also `KKnoss` and `IKnoss`, which
take a plus sign: `Noise_KKnoss+mlkem_...`.

## License

Apache 2.0
