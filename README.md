# cx448

A pure-Rust implementation of Curve448: X448 key agreement (RFC 7748), Ed448 signatures
(RFC 8032) and the Decaf448 group (RFC 9496).

This code has not been audited or reviewed. Use it at your own risk.

## Status

The `rewrite` branch is a fresh implementation. It follows
[libdecaf](https://sourceforge.net/projects/ed448goldilocks/) by Mike Hamburg closely: the
same algorithms, the same structure and the same names. It has no public interface yet.

## Implementation

- The field of integers modulo `2^448 - 2^224 - 1`, on eight limbs of 56 bits or sixteen
  limbs of 28 bits.
- Scalars modulo the group order, with Montgomery multiplication.
- The twisted Edwards curve that is 2-isogenous to Ed448-Goldilocks, in extended coordinates.
- A signed comb for multiples of the generator, and a signed fixed window for other points.
- No `unsafe` code and no assembly.

## Tests

- The test vectors of RFC 7748, RFC 8032 and RFC 9496.
- The Ed448 and X448 vectors of [Wycheproof](https://github.com/C2SP/wycheproof), from the
  submodule `thirdparty/wycheproof`. Run `git submodule update --init` first.
- The field against the formally verified field of
  [fiat-crypto](https://github.com/mit-plv/fiat-crypto), and the scalars against big
  integers.
- The precomputed tables against those libdecaf generates.

## Research

`research/REFERENCES.md` is an annotated bibliography, and `research/IMPLEMENTATIONS.md`
surveys other implementations.

## License

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the
[MIT license](LICENSE-MIT), at your option.

The arithmetic is ported from libdecaf, Copyright (c) 2014-2017 Cryptography Research, Inc.,
under the MIT license.
