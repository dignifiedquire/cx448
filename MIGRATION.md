# Migrating from 0.1 to 0.2

Version 0.2 is a new implementation with a new interface. Most differences are compile errors.
These four compile and behave differently:

- **X448 secret keys keep their bytes.** `StaticSecret` stores the bytes as given and clamps
  them on use, where `Secret` clamped them when it was built.
- **Key agreement returns a `SharedSecret`, not an `Option`.** Call `was_contributory` where
  the protocol must reject an all-zero result.
- **A signature is checked when it is verified.** `Signature::from_bytes` is infallible, and
  `Signature::try_from` checks only the length.
- **`random` has two forms.** With `rand_core` the scalars and `DecafPoint` have an inherent
  function `random`, which a plain call selects over the function of the `ff` and `group`
  traits. The two take different generators and can draw different bytes. Generic code names
  the trait: `<DecafPoint as Group>::random(rng)`.

## Features

The default features are `alloc` and `zeroize`, where they were `std`, `signing` and `pkcs8`.
Signing is always available. The features `std`, `signing` and `serde` are gone, and `pkcs8`,
`signature` and `rand_core` are opt-in. The minimum Rust version is 1.89, and the licence is
Apache-2.0 OR MIT.

## Renamed and moved

| 0.1 | 0.2 |
| :--- | :--- |
| `SigningKey::generate(rng)` | `SigningKey::generate_from_rng(&mut rng)`, with `use cx448::Generate` |
| `x448::Secret` | `x448::StaticSecret` or `x448::EphemeralSecret` |
| `as_diffie_hellman`, `to_diffie_hellman` | `diffie_hellman` |
| `verify_raw(&signature, message)` | `verify_raw(message, &signature)` |
| `verify_ctx(&signature, context, message)` | `verify_ctx(context, message, &signature)` |
| `sign_prehashed(Some(context), hasher)` | `sign_prehashed(context, &shake256)` or `sign_prehashed_bytes` |
| `SigningError` | `SignatureError` |
| `Scalar` | `edwards::EdwardsScalar` (57 bytes) or `decaf::DecafScalar` (56 bytes) |
| A point for generic `Group` code | `edwards::EdwardsSubgroupPoint` or `DecafPoint` |

## Removed

`RistrettoPoint`, `ProjectiveMontgomeryPoint`, `DecafAffinePoint`, the `elliptic-curve` curve
types with hash-to-curve, `with_context`, `SigningKey::to_scalar`, `VerifyingKey::to_edwards`,
and the re-exports of `elliptic_curve`, `rand_core`, `sha3` and `subtle`.
