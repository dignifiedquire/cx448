# cx448

[![Documentation](https://img.shields.io/badge/docs-latest-blue.svg?style=flat-square)](https://docs.rs/cx448/)
[![Crates.io](https://img.shields.io/crates/v/cx448.svg?style=flat-square)](https://crates.io/crates/cx448)
[![downloads](https://img.shields.io/crates/d/cx448.svg?style=flat-square)](https://crates.io/crates/cx448)
[![MSRV](https://img.shields.io/badge/rustc-1.88+-blue.svg?style=flat-square)](https://releases.rs/docs/1.88.0/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE-MIT)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg?style=flat-square)](LICENSE-APACHE)
[![CI](https://img.shields.io/github/actions/workflow/status/dignifiedquire/cx448/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/dignifiedquire/cx448/actions/workflows/ci.yml)

Curve448 in pure Rust:

- **X448** key agreement, [RFC 7748].
- **Ed448** signatures, [RFC 8032], in the modes Ed448 and Ed448ph.
- **Decaf448**, the group of prime order of [RFC 9496].
- **Ed448-Goldilocks** points and scalars, for protocols built on the curve itself.

The crate is `no_std` and needs no allocator.

> **This code has not been audited or reviewed. Use it at your own risk.**

## Usage

X448 key agreement:

```rust
use cx448::x448::{PublicKey, StaticSecret};

// Use bytes from a cryptographic random number generator.
let alice = StaticSecret::from([1; 56]);
let bob = StaticSecret::from([2; 56]);

let alice_secret = alice.diffie_hellman(&PublicKey::from(&bob));
let bob_secret = bob.diffie_hellman(&PublicKey::from(&alice));

assert!(alice_secret.was_contributory());
assert_eq!(alice_secret.as_bytes(), bob_secret.as_bytes());
```

Ed448 signatures:

```rust
use cx448::SigningKey;

// Use bytes from a cryptographic random number generator.
let signing_key = SigningKey::from(&[3; 57]);
let verifying_key = signing_key.verifying_key();

let signature = signing_key.sign_raw(b"a message");
assert!(verifying_key.verify_raw(&signature, b"a message").is_ok());
assert!(verifying_key.verify_raw(&signature, b"another message").is_err());
```

Keys and signatures travel as bytes:

```rust
use cx448::{Signature, SigningKey, VerifyingKey};

let signing_key = SigningKey::from(&[3; 57]);
let public_key: [u8; 57] = signing_key.verifying_key().to_bytes();
let signature: [u8; 114] = signing_key.sign_raw(b"a message").to_bytes();

// The receiver decodes both. A public key that is not a point of the curve is an error.
let verifying_key = VerifyingKey::from_bytes(&public_key)?;
let signature = Signature::from_bytes(&signature);
verifying_key.verify_raw(&signature, b"a message")?;
# Ok::<(), cx448::SigningError>(())
```

## Features

All features are off by default.

| Feature | Adds |
|---|---|
| `rand_core` | Key and scalar generation from a random number generator of [`rand_core`] |
| `zeroize` | Clearing of secrets on drop, through [`zeroize`] |
| `signature` | The `Signer`, `Verifier` and prehash traits of [`signature`] for the Ed448 keys |
| `pkcs8` | Decoding of Ed448 keys from PKCS#8 and SPKI, [RFC 8410], through [`pkcs8`] |
| `alloc` | Encoding of Ed448 keys to PKCS#8 and SPKI documents |
| `ff` | The `Field` and `PrimeField` traits of [`ff`] for the scalars |
| `group` | The `Group` traits of [`group`] for Decaf448 and for the prime-order subgroup of Ed448-Goldilocks |
| `hazmat` | The internal field, scalar and point functions, named as in libdecaf, without any stability guarantee |

The group of Ed448-Goldilocks has order `4 * l` for a prime `l`. `EdwardsPoint` computes
correctly on all of it, and `EdwardsSubgroupPoint` is a point that is known to lie in the
subgroup of order `l`. Only that subgroup and Decaf448 implement the `group` traits, because
the scalars act as a field on a group of prime order only.

## Implementation

The arithmetic is a port of [libdecaf] by Mike Hamburg, with the same algorithms, structure
and names:

- The field of integers modulo `2^448 - 2^224 - 1`, from [Ed448-Goldilocks, a new elliptic
  curve][goldilocks], in three backends: eight limbs of 56 bits with and without carrying
  additions, and sixteen limbs of 28 bits. [`cpubits`] and the target architecture select
  one.
- Scalars modulo the group order, with Montgomery multiplication.
- The twisted Edwards curve that is isogenous to Ed448-Goldilocks, in the extended
  coordinates of [Twisted Edwards curves revisited][hwcd].
- A signed comb for multiples of the generator, a signed fixed window for other points, and
  a variable-time double multiplication for verification.
- The Decaf448 encoding of [Decaf: eliminating cofactors through point compression][decaf].

The point types of Ed448-Goldilocks are this crate's own, on the complete addition formulas
of [Twisted Edwards curves revisited][hwcd].

Ed448 verification multiplies by the cofactor, as [RFC 8032], section 5.2.7, specifies.

## Research

- [`research/REFERENCES.md`](research/REFERENCES.md) is an annotated bibliography.
- [`research/IMPLEMENTATIONS.md`](research/IMPLEMENTATIONS.md) surveys other implementations.
- [`research/SOURCES.md`](research/SOURCES.md) names the published source of every constant
  and assumption in the code.

## License

Copyright 2026 dignifiedquire.

This project is licensed under either of

 * Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or
   <https://www.apache.org/licenses/LICENSE-2.0>)
 * MIT license ([LICENSE-MIT](LICENSE-MIT) or
   <https://opensource.org/licenses/MIT>)

at your option.

The arithmetic is ported from [libdecaf], Copyright (c) 2014-2017 Cryptography Research,
Inc., under the MIT license.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

[RFC 7748]: https://www.rfc-editor.org/rfc/rfc7748
[RFC 8032]: https://www.rfc-editor.org/rfc/rfc8032
[RFC 8410]: https://www.rfc-editor.org/rfc/rfc8410
[RFC 9496]: https://www.rfc-editor.org/rfc/rfc9496
[libdecaf]: https://sourceforge.net/projects/ed448goldilocks/
[goldilocks]: https://www.shiftleft.org/papers/goldilocks/goldilocks.pdf
[decaf]: https://www.shiftleft.org/papers/decaf/decaf.pdf
[hwcd]: https://eprint.iacr.org/2008/522
[`cpubits`]: https://docs.rs/cpubits
[`rand_core`]: https://docs.rs/rand_core
[`zeroize`]: https://docs.rs/zeroize
[`signature`]: https://docs.rs/signature
[`pkcs8`]: https://docs.rs/pkcs8
[`ff`]: https://docs.rs/ff
[`group`]: https://docs.rs/group
