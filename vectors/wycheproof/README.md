ECDH test vectors for NIST P-384 and P-521 from
[Project Wycheproof](https://github.com/C2SP/wycheproof), copied unchanged
from its `testvectors_v1` directory. They are under the Apache 2.0 license.

Each library runs them against its Diffie-Hellman function. A vector marked
valid with an uncompressed public key has to give the listed shared secret.
Every other vector has to be rejected, which includes the compressed
points that Wycheproof marks acceptable.
