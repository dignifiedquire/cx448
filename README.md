# cx448

[![Documentation](https://img.shields.io/badge/docs-latest-blue.svg?style=flat-square)](https://docs.rs/cx448/)
[![Crates.io](https://img.shields.io/crates/v/cx448.svg?style=flat-square)](https://crates.io/crates/cx448)
[![downloads](https://img.shields.io/crates/d/cx448.svg?style=flat-square)](https://crates.io/crates/cx448)
[![MSRV](https://img.shields.io/badge/rustc-1.89+-blue.svg?style=flat-square)](https://releases.rs/docs/1.89.0/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE-MIT)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg?style=flat-square)](LICENSE-APACHE)
[![CI](https://img.shields.io/github/actions/workflow/status/dignifiedquire/cx448/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/dignifiedquire/cx448/actions/workflows/ci.yml)

**A pure-Rust implementation of Curve448: X448, Ed448 and Decaf448.**

`cx448` provides

- **X448** key agreement, [RFC 7748],
- **Ed448** signatures, [RFC 8032], in the modes Ed448 and Ed448ph,
- **Decaf448**, the group of prime order of [RFC 9496], and
- **Ed448-Goldilocks** points and scalars, for protocols built on the curve itself.

The arithmetic is a port of [libdecaf] by Mike Hamburg, with the same algorithms, structure and names.

> **This code has not been audited or reviewed. Use it at your own risk.**

## Use

To import `cx448`, add the following to the dependencies section of your project's `Cargo.toml`:

```toml
cx448 = "0.2.0"
```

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
assert!(verifying_key.verify_raw(b"a message", &signature).is_ok());
assert!(verifying_key.verify_raw(b"another message", &signature).is_err());
```

## Feature Flags

This crate is `#![no_std]` compatible with `default-features = false`. The default feature `alloc` needs a global allocator, so a target without one disables the defaults and enables `zeroize` again:

```toml
cx448 = { version = "0.2.0", default-features = false, features = ["zeroize"] }
```

| Feature | Default? | Description |
| :--- | :--- | :--- |
| `alloc` | ✓ | Encodes Ed448 keys to PKCS#8 and SPKI documents, when `pkcs8` is enabled |
| `ff` |  | Implements the `Field` and `PrimeField` traits of [`ff`] for the scalars |
| `group` |  | Implements the `Group` traits of [`group`] for Decaf448 and for the prime-order subgroup of Ed448-Goldilocks |
| `hazmat` |  | **Unstable:** exposes the `hazmat` module with the internal field, scalar and point functions, named as in libdecaf |
| `pkcs8` |  | Decodes Ed448 keys from PKCS#8 and SPKI, [RFC 8410], through [`pkcs8`] |
| `rand_core` |  | Implements the `Generate` trait of [`crypto-common`] for the secret keys, and draws scalars and Decaf448 elements from a random number generator of [`rand_core`] |
| `signature` |  | Implements the `Signer`, `Verifier` and prehash traits of [`signature`] for the Ed448 keys |
| `zeroize` | ✓ | Clears secrets on drop, through [`zeroize`] |

With `rand_core` the scalars and `DecafPoint` have an inherent function `random`, which a plain call selects over the function of the same name in the `ff` and `group` traits. Code that is generic over those traits names the trait, as in `<DecafPoint as Group>::random(rng)`.

## Backends

The arithmetic is implemented by one of the following backends:

| Backend | Selection | Implementation | Word sizes |
| :--- | :--- | :--- | :--- |
| `arch_ref64` | Automatic, at compile time | Field elements of eight limbs of 56 bits | `64` |
| `arch_x86_64` | Automatic, at compile time on x86-64 | Field elements of eight limbs of 56 bits, with additions that do not carry | `64` |
| `arch_32` | Automatic, at compile time | Field elements of sixteen limbs of 28 bits | `16` and `32` |
| `avx2` | Automatic, at run time on x86-64 with AVX2 | The X448 ladder on four field elements at once, beside one of the backends above | `16`, `32` and `64` |

The first three are the field backends of libdecaf with the same names, and a build holds exactly one of them. The `avx2` backend serves only X448, and every other operation uses the field backend of the build.

### Word size

The [`cpubits`] crate selects the word size: `64` on 64-bit targets, on WebAssembly, and on ARMv7 where the compiler exposes the `v7` target feature, which stable compilers do not at present. Every other 32-bit target gets `32`. To override it, set the `cpubits` cfg:

```sh
RUSTFLAGS='--cfg cpubits="32"'
```

The value is `16`, `32` or `64`.

## Documentation

Documentation is available [here](https://docs.rs/cx448).

[MIGRATION.md](MIGRATION.md) lists what changes for code written against version 0.1.

## Compatibility Policies

The minimum supported Rust version is 1.89.

The `hazmat` module is exempt from semantic versioning. Its functions follow libdecaf and can change in any release.

## Safety

**Constant time**

- The functions that take secrets are written without secret-dependent branches, memory accesses or divisions.
- The one exception is `x448`, which branches on whether its result is zero.
- CI analyses the compiled code of a fixed set of probes with [BINSEC], for x86-64, AArch64, three Arm Cortex-M targets and RISC-V with 32-bit and 64-bit words.
- For WebAssembly, CI samples the same probes with the Wasmcop backend of [ctverify]. That is evidence and not a proof.
- The result holds for these probes and targets, built with one pinned nightly compiler and the features `ff`, `hazmat` and `zeroize`.
- Verification takes only public inputs and is variable-time.

**Unsafe code**

- The crate denies `unsafe` code.
- The only exception is the AVX2 module, which calls SIMD intrinsics after it has detected AVX2.

**Secrets**

- With the default feature `zeroize`, the types `SigningKey`, `StaticSecret`, `EphemeralSecret` and `SharedSecret` clear their secret on drop.
- The functions clear the named temporaries that held secrets.
- A byte array that a function returns, such as from `to_bytes`, belongs to the caller.
- Copies that the compiler leaves on the stack when it moves a value are out of reach.
- The private key types of the `hazmat` module are cleared only on request.
- Without the feature nothing is cleared.

**Comparison with libdecaf**

- CI fuzzes the ported functions against libdecaf and compares each output.

## Validation Criteria

**X448**

- `x448` returns no shared secret when the result is all zero. [RFC 7748] makes that check optional.
- `PublicKey::from_bytes` refuses the public keys of low order.
- `diffie_hellman` returns the all-zero secret in that case.
- `SharedSecret::was_contributory` returns whether the secret has a nonzero byte.

**Ed448**

- A signature is rejected when its scalar `S` is not below the group order, so signatures are not malleable.
- A verifying key is rejected when it encodes one of the four points of low order. RFC 8032 decodes them, and under such a key the all-zero signature verifies every message.
- A verifying key that is the sum of a valid key and a point of low order is accepted, as RFC 8032 allows.
- A signature with an `R` of low order is treated as in libdecaf: the identity and the point of order two are rejected, and the two points of order four decode. Only the holder of the private key can make such a signature.

The group of Ed448-Goldilocks has order `4 * l` for a prime `l`. `EdwardsPoint` computes correctly on all of it, and `EdwardsSubgroupPoint` is a point that is known to lie in the subgroup of order `l`. Only that subgroup and Decaf448 implement the `group` traits, because the scalars act as a field on a group of prime order only.

## Performance

Benchmarks are run with [`criterion`]:

```sh
cargo bench --features hazmat
```

Performance comes after correctness and constant time. Currently three algorithms differ from libdecaf for speed:

- The field inversion on 64-bit targets is a constant-time binary GCD, where libdecaf raises to a power.
- Ed448 verification checks its equation with scalars of half the length, where libdecaf multiplies by two full scalars.
- X448 runs its ladder on four field elements at once in AVX2 registers, where libdecaf runs it on one at a time.

An Ed448 verifying key also keeps its decoded point, as the keys of [ed25519-dalek] do.

## License

Copyright 2026 dignifiedquire.

This project is licensed under either of

 * Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or
   <https://www.apache.org/licenses/LICENSE-2.0>)
 * MIT license ([LICENSE-MIT](LICENSE-MIT) or
   <https://opensource.org/licenses/MIT>)

at your option.

The arithmetic is ported from [libdecaf], and two algorithms follow [crrl]. [ACKNOWLEDGEMENTS.md](ACKNOWLEDGEMENTS.md) holds their licences.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

[RFC 7748]: https://www.rfc-editor.org/rfc/rfc7748
[RFC 8032]: https://www.rfc-editor.org/rfc/rfc8032
[RFC 8410]: https://www.rfc-editor.org/rfc/rfc8410
[RFC 9496]: https://www.rfc-editor.org/rfc/rfc9496
[ed25519-dalek]: https://docs.rs/ed25519-dalek
[libdecaf]: https://sourceforge.net/projects/ed448goldilocks/
[crrl]: https://github.com/pornin/crrl
[`rand_core`]: https://docs.rs/rand_core
[`crypto-common`]: https://docs.rs/crypto-common
[`zeroize`]: https://docs.rs/zeroize
[`signature`]: https://docs.rs/signature
[`pkcs8`]: https://docs.rs/pkcs8
[`ff`]: https://docs.rs/ff
[`group`]: https://docs.rs/group
[`cpubits`]: https://docs.rs/cpubits
[`criterion`]: https://docs.rs/criterion
[BINSEC]: https://binsec.github.io
[ctverify]: https://github.com/RustCrypto/ctverify
