# Changelog

All notable changes to cx448 will be documented in this file.

<!-- git-cliff: end of header -->
## [0.2.0](https://github.com/dignifiedquire/cx448/compare/v0.1.1..v0.2.0) - 2026-12-22

### Features

- Add the field arithmetic modulo 2^448 - 2^224 - 1 - ([35fab7f](https://github.com/dignifiedquire/cx448/commit/35fab7f118284835b0797b99ebf09fd362bb3e35))
- Add the scalars and the points of libdecaf - ([c2f0537](https://github.com/dignifiedquire/cx448/commit/c2f05371bbeaea9fd1db4fdba57d7ea5e6f896ae))
- Add the Elligator maps and their inverses - ([e58f820](https://github.com/dignifiedquire/cx448/commit/e58f820dc8aef18927b8e69c5eb3385ce50fde4e))
- Add the X448 function and its key types - ([ff187bc](https://github.com/dignifiedquire/cx448/commit/ff187bc9d62d0fb580d8ad341c83c631b55731a1))
- Add the Decaf448, Edwards and Montgomery point types and their scalars - ([e5eb6db](https://github.com/dignifiedquire/cx448/commit/e5eb6dbd95b1dc203345306bb309515c73a53d78))
- Add the EdDSA functions of libdecaf for Ed448 and Ed448ph - ([89163d7](https://github.com/dignifiedquire/cx448/commit/89163d71ee21b53c68f415889b5269000228eb14))
- Add the Ed448 keys, the signature type and their PKCS#8 encoding - ([5101ffc](https://github.com/dignifiedquire/cx448/commit/5101ffcd0f029a68770be8b97647357257e8e6f8))
- Implement Generate for the secret keys - ([b4a110f](https://github.com/dignifiedquire/cx448/commit/b4a110fd2ee37c1c99c22b5faed7215f3795c39a))

### Bug Fixes

- Clear the random bytes of a Decaf448 element - ([0fdc3d7](https://github.com/dignifiedquire/cx448/commit/0fdc3d79ba2f450b83b4428d15ba09b7db917894))

### Documentation

- Describe the crate in the README - ([b06a078](https://github.com/dignifiedquire/cx448/commit/b06a0784edd8a62d81439e0d957706ec5800834a))
- Describe the X448 API in the style of x25519-dalek - ([28d3ac6](https://github.com/dignifiedquire/cx448/commit/28d3ac62974566b357d5abb8e8fc2d1cffd61240))
- Describe the Ed448 API in the style of ed25519-dalek - ([fedc248](https://github.com/dignifiedquire/cx448/commit/fedc24897498f707cb6292d12f9326c17c633742))
- Acknowledge the dalek crates and the ed25519 crate - ([4b26201](https://github.com/dignifiedquire/cx448/commit/4b262017263c92e4f24ffb28979b00a115a59dda))
- Describe the group and scalar types in the style of curve25519-dalek - ([6e3c451](https://github.com/dignifiedquire/cx448/commit/6e3c451da4d0161be3d7675ee2aca090f236261a))
- Acknowledge curve25519-dalek - ([fe258ee](https://github.com/dignifiedquire/cx448/commit/fe258eebe9ec876ae23291e1a827a542f17c83ea))

### Testing

- Add the constant-time analysis of the functions that take secrets - ([acc69ff](https://github.com/dignifiedquire/cx448/commit/acc69fff8eb6fff40a20301ddbe6286639498a80))
- Add fuzz targets that compare with libdecaf - ([58a4379](https://github.com/dignifiedquire/cx448/commit/58a43792272f17f0a90d0a74ec822f95d84abf48))
- Add a seed corpus of edge values for the fuzz targets - ([fdf59d2](https://github.com/dignifiedquire/cx448/commit/fdf59d201de812aed126c6037f647e0a03c68c1f))

### Miscellaneous Tasks

- Replace the crate with the skeleton of a port of libdecaf - ([bdc08e4](https://github.com/dignifiedquire/cx448/commit/bdc08e40a7f15f31b3beed4ea6b6576e02bcab2f))
- Add benchmarks of the primitives and the protocols - ([0966729](https://github.com/dignifiedquire/cx448/commit/0966729b3e5eb9ce805b233e76a9a33341e1964c))
- Add the cargo-make tasks and the workflow - ([e4ff756](https://github.com/dignifiedquire/cx448/commit/e4ff756b7d2a623c9a31530ec1c79b6c16014cff))
- Add libdecaf as a submodule - ([b64b6bf](https://github.com/dignifiedquire/cx448/commit/b64b6bf7f88a6defdc66cc96004899e141f2ab46))
- Fuzz every target for a short time in CI - ([02939b0](https://github.com/dignifiedquire/cx448/commit/02939b09cffdf7f5ae1fee2b80b7483b54e45fe7))
- Configure cargo-release and git-cliff - ([c02a81b](https://github.com/dignifiedquire/cx448/commit/c02a81b7db340b366b807f3b2d623c9773759a23))


