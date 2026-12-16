# Sources of the constants and assumptions of cx448

Written by `research/check-constants.py --write`, which checks every row against the stored
text of its source. Do not edit by hand. Keys in brackets refer to `REFERENCES.md`.

## Constants with an outside source

| Constant | File | Meaning | Source |
|---|---|---|---|
| `HEADROOM` | `src/field/arch_ref64.rs` | 9999 unreduced additions before a multiplication | libdecaf `p448/arch_ref64/f_impl.h`, `GF_HEADROOM` |
| `LIMB_BITS` | `src/field/arch_ref64.rs` | 56 bits to a limb | libdecaf `p448/arch_ref64/f_impl.h`, `LIMB_PLACE_VALUE`; Hamburg 2015 [Ham15], section 3.2 |
| `HEADROOM` | `src/field/arch_32.rs` | 2 unreduced additions before a multiplication | libdecaf `p448/arch_32/f_impl.h`, `GF_HEADROOM` |
| `LIMB_BITS` | `src/field/arch_32.rs` | 28 bits to a limb | libdecaf `p448/arch_32/f_impl.h`, `LIMB_PLACE_VALUE`; Hamburg 2015 [Ham15], section 3.2 |
| `HEADROOM` | `src/field/arch_x86_64.rs` | 60 unreduced additions before a multiplication | libdecaf `p448/arch_x86_64/f_impl.h`, `GF_HEADROOM` |
| `LIMB_BITS` | `src/field/arch_x86_64.rs` | 56 bits to a limb | libdecaf `p448/arch_x86_64/f_impl.h`, `LIMB_PLACE_VALUE`; Hamburg 2015 [Ham15], section 3.2 |
| `MODULUS` | `src/field/arch_*.rs` | p = 2^448 - 2^224 - 1, as limbs | RFC 7748, section 4.2; checked by the field tests against fiat-crypto |
| `INNER` | `src/field/gcd.rs` | k - 1 = 31 inner steps to an outer iteration, for k = 32 | Mahboubi, Melquiond, Strub, Vallejos Parada 2026 [MMSV26], Listing 2, line 14; crrl `backend/w64/gf448.rs` uses the same k |
| `OUTER` | `src/field/gcd.rs` | ceil((2 * 448 - 1) / 31) = 29 outer iterations | Mahboubi, Melquiond, Strub, Vallejos Parada 2026 [MMSV26], Listing 2, line 9, and page 4, which corrects the count of Pornin 2020 [Por20] |
| `MODULUS` | `src/field/gcd.rs` | p in words of 64 bits | RFC 7748, section 4.2 |
| `INVERSE_OF_STEPS` | `src/field/gcd.rs` | 2^-(31 * 29) modulo p | Mahboubi, Melquiond, Strub, Vallejos Parada 2026 [MMSV26], Listing 2, line 30; a test doubles it 899 times |
| `SER_BYTES` | `src/field.rs` | 56 bytes to a field element | RFC 7748, section 5 (56 bytes for X448) |
| `SCALAR_BITS` | `src/scalar.rs` | 446 bits in the group order | libdecaf `generator/curve_data.py`, `scalar_bits` |
| `SC_P` | `src/scalar.rs` | the group order l | RFC 8032, section 5.2, table 2, row L; OpenSSL `scalar.c`, `sc_p` |
| `SC_R2` | `src/scalar.rs` | 2^896 mod l, the Montgomery constant R^2 | OpenSSL `scalar.c`, `sc_r2`; libdecaf `per_curve/scalar.tmpl.c`, line 17 |
| `MONTGOMERY_FACTOR` | `src/scalar.rs` | -1 / l mod 2^64 | OpenSSL `scalar.c`, `MONTGOMERY_FACTOR`; libdecaf `per_curve/scalar.tmpl.c`, line 14 |
| `SCALAR_WINDOW_BITS` | `src/scalar.rs` | window of 3 bits in the inversion | libdecaf `per_curve/scalar.tmpl.c`, `scalar_invert` |
| `EDWARDS_D` | `src/point.rs` | d = -39081 | RFC 8032, section 5.2, table 2, row d; RFC 7748, section 4.2 |
| `EDWARDS_D` | `src/elligator.rs` | d = -39081 | RFC 8032, section 5.2, table 2, row d; RFC 7748, section 4.2 |
| `EDWARDS_D` | `src/edwards.rs` | d = -39081 | RFC 8032, section 5.2, table 2, row d; RFC 7748, section 4.2 |
| `TWISTED_D, EFF_D` | `src/point.rs` | d - 1 = -39082 of the isogenous twisted curve with a = -1, and its absolute value | libdecaf `per_curve/decaf.tmpl.c`, lines 65 and 69; Hamburg 2015 [Ham15], section 5 |
| `COFACTOR` | `src/point.rs` | cofactor 4 | RFC 7748, section 4.2; RFC 8032, section 5.2, table 2, row c |
| `COFACTOR` | `src/eddsa.rs` | cofactor 4 | RFC 7748, section 4.2; RFC 8032, section 5.2, table 2, row c |
| `COMBS_N, COMBS_T, COMBS_S` | `src/point.rs` | 5 combs of 5 teeth, 18 apart | libdecaf `generator/curve_data.py`, `combs`; OpenSSL `point_448.h`; Hamburg 2015 [Ham15], section 5 |
| `DECAF_WINDOW_BITS` | `src/point.rs` | window of 5 bits in the variable-base multiplication | libdecaf `generator/curve_data.py`, `window_bits` |
| `DECAF_WNAF_FIXED_TABLE_BITS, DECAF_WNAF_VAR_TABLE_BITS` | `src/point.rs` | wNAF tables of 5 and 3 bits | libdecaf `generator/curve_data.py`, `wnaf`; OpenSSL `curve448.c` |
| `POINT_SCALARMUL_ADJUSTMENT, PRECOMPUTED_SCALARMUL_ADJUSTMENT` | `src/point.rs` | 2^450 - 1 mod l for both, since 446 - 1 + 5 - (445 mod 5) = 5 * 5 * 18 = 450 | libdecaf `per_curve/decaf.tmpl.c`, lines 49 to 53; OpenSSL `curve448.c`, `precomputed_scalarmul_adjustment` |
| `RISTRETTO_FACTOR` | `src/point.rs` | the square root of -d below p / 2 | libdecaf `per_curve/decaf.tmpl.c`, line 59, with `msqrt` of `generator/curve_data.py` |
| `Point::BASE` | `src/point.rs` | the generator on the twisted curve, in extended coordinates | libdecaf `ed448goldilocks/decaf_tables.c`, `point_base`; its Decaf448 encoding is the generator of RFC 9496, section 5.1 (tests/decaf448.rs) |
| `PRECOMPUTED_BASE, PRECOMPUTED_WNAF` | `src/point/tables.rs` | 80 comb entries and 32 odd multiples of the generator | libdecaf `ed448goldilocks/decaf_tables.c`, through `research/gen-tables.py`; the tests recompute both |
| `DECAF_X448_BASE_POINT` | `src/point.rs` | u = 5 | RFC 7748, section 4.2, U(P); libdecaf `generator/curve_data.py`, `mont_base` |
| `X_PUBLIC_BYTES, X_PRIVATE_BYTES, X_PRIVATE_BITS` | `src/point.rs` | 56 bytes and 448 bits | RFC 7748, section 5 |
| `DECAF_X448_ENCODE_RATIO` | `src/point.rs` | the X448 encoding of a point is that of twice its image | libdecaf `generator/curve_data.py`, `x_encode_ratio`; OpenSSL `point_448.h` |
| `the ladder constant -EDWARDS_D` | `src/point.rs` | a24 = (156326 - 2) / 4 = 39081 | RFC 7748, section 5 |
| `DOM_S` | `src/eddsa.rs` | the prefix "SigEd448" of dom4 | RFC 8032, section 2 |
| `EDDSA_PREHASH_BYTES` | `src/eddsa.rs` | 64 bytes of SHAKE256 as the prehash | RFC 8032, section 5.2 |
| `DECAF_EDDSA_448_PUBLIC_BYTES, DECAF_EDDSA_448_PRIVATE_BYTES, DECAF_EDDSA_448_SIGNATURE_BYTES` | `src/point.rs, eddsa.rs` | 57 bytes for keys, 114 for signatures | RFC 8032, sections 5.2.5 and 5.2.6 |
| `EDDSA_ENCODE_RATIO, EDDSA_DECODE_RATIO` | `src/eddsa.rs` | an encoded point is multiplied by 4, a decoded one by 1 | libdecaf `generator/curve_data.py`, `eddsa_encode_ratio`; OpenSSL `ed448.h` |
| `AffinePoint::GENERATOR` | `src/edwards.rs` | the base point B, as x and y | RFC 8032, section 5.2, table 2, row B |
| `EdwardsPoint::GENERATOR, t` | `src/edwards.rs` | x * y of the base point | defined by the extended coordinates of [HWCD08], section 3 |
| `CompressedEdwardsY::GENERATOR` | `src/edwards.rs` | the 57 bytes of the base point | RFC 8032, section 5.2.2, applied to row B |
| `WINDOW_BITS` | `src/edwards.rs` | digits of 4 bits: 126 additions, against the minimum of 120 at 5 bits, so that two digits fill a byte | Handbook of Applied Cryptography [HAC], Algorithm 14.82 and Table 14.16 |
| `TWO_INV` | `src/scalars/ff.rs` | (l + 1) / 2 | definition of `ff::PrimeField::TWO_INV`, from l of RFC 8032 |
| `MINUS_ONE, ROOT_OF_UNITY, ROOT_OF_UNITY_INV, S` | `src/scalars/ff.rs` | l - 1, the element of order 2, with S = 1 because l - 1 = 2 * odd | definition of `ff::PrimeField`, from l of RFC 8032 |
| `SQRT_EXPONENT` | `src/scalars/ff.rs` | (l + 1) / 4, the exponent of a square root for l = 3 mod 4 | the method RFC 8032, section 5.2.3, uses for p; l from RFC 8032 |
| `MULTIPLICATIVE_GENERATOR, DELTA` | `src/scalars/ff.rs` | 7 generates the multiplicative group, and DELTA = 7^2 | SafeCurves [SafeCurves], the primality proofs of l and of the factors of l - 1 |
| `MODULUS, NUM_BITS, CAPACITY` | `src/scalars/ff.rs` | l in hexadecimal, 446 and 445 | RFC 8032, section 5.2, table 2, row L |
| `ED448_ALGORITHM_OID` | `src/sign/pkcs8.rs` | 1.3.101.113 | RFC 8410, section 3 |
| `CURVE_PRIVATE_KEY_HEADER` | `src/sign/pkcs8.rs` | the DER header of an octet string of 57 bytes | RFC 8410, section 7, `CurvePrivateKey ::= OCTET STRING` |

## Assumptions

| Assumption | Where | Source |
|---|---|---|
| 29 outer iterations of 31 steps end the binary GCD for every input below p. | `src/field/gcd.rs, `invert`` | Mahboubi, Melquiond, Strub, Vallejos Parada 2026 [MMSV26], section 2.2, Corollary 10, and Remark 11: 2 * l(m) - 1 inner steps suffice, proved in Rocq and Why3. l(p) = 448. |
| The inversion needs no check of the GCD, which Listing 2 of the proof has. | `src/field/gcd.rs, `invert`` | RFC 7748, section 4.2, gives p as a prime, so every value from 1 to p - 1 has GCD 1 with it. A test covers the one other input, zero. |
| The unified addition of `EdwardsPoint` has no exceptional inputs. | `src/edwards.rs, `add_point`` | Hisil, Wong, Carter, Dawson 2008 [HWCD08], section 3.1: the formulas are complete when d is not a square and a is a square. Hamburg 2015 [Ham15], section 4: d = -39081 is not a square modulo p. Here a = 1. |
| The denominator d * y^2 - 1 of the decoding is never zero. | `src/edwards.rs, `decompress_unchecked`` | It would need d = 1 / y^2, a square. Hamburg 2015 [Ham15], section 4, states that d is not one. |
| A square root modulo p or l is a power with the exponent (n + 1) / 4. | `src/field.rs, `isr`; scalars/ff.rs, `sqrt`` | RFC 8032, section 5.2.3, for p = 3 mod 4. The same holds for l = 3 mod 4. |
| The field multiplication splits an element at phi = 2^224, with phi^2 = phi + 1. | `src/field/arch_*.rs, `mul`` | Hamburg 2015 [Ham15], section 3.2. |
| The map to Curve448 is u = y^2 / x^2. | `src/edwards.rs, `to_montgomery`; point.rs` | RFC 7748, section 4.2, the 4-isogeny from edwards448. |
| The scalars act as a field only on the subgroup of order l. | `src/edwards/subgroup.rs, edwards/group.rs` | RFC 7748, section 4.2: the curve has cofactor 4. Cremers and Jackson 2019 [CJ19] and Hamburg 2015 [Ham15d] treat the consequences. The unit tests show a failing case. |
| Ed448 verification multiplies by the cofactor. | `src/eddsa.rs, `decaf_ed448_verify`` | RFC 8032, section 5.2.7; Cinal and Sobolewski 2025 [CS25], section III, on verification through the isogeny. |

## Test vectors

Every hexadecimal value and every long decimal number in the tests appears verbatim in the
source named here. Values such as `[0x42; 56]` are arbitrary inputs with no expected output
attached. Property tests compare with fiat-crypto and num-bigint, not with fixed values.

| Test file | Source | Values |
|---|---|---:|
| `src/eddsa/tests/vectors.rs` | RFC 7748, section 5.2 and 6.2 | 2 |
| `src/eddsa/tests/vectors.rs` | RFC 8032, sections 7.4 and 7.5 | 42 |
| `src/eddsa/tests/vectors.rs` | Wycheproof `ed448_test.json` and `x448_test.json` | 1 |
| `src/edwards/tests.rs` | Wycheproof `ed448_test.json` and `x448_test.json` | 2 |
| `src/edwards/tests.rs` | noble-curves `src/ed448.ts`, `ED448_TORSION_SUBGROUP` | 2 |
| `src/elligator/tests/vectors.rs` | RFC 9496, appendix B | 14 |
| `src/point/tests.rs` | RFC 7748, section 5.2 and 6.2 | 13 |
| `src/point/tests.rs` | RustCrypto `ed448-goldilocks/src/edwards/affine.rs`, `CompressedEdwardsY::GENERATOR` | 1 |
| `src/point/tests/vectors.rs` | RFC 7748, section 5.2 and 6.2 | 2 |
| `src/point/tests/vectors.rs` | RFC 9496, appendix B | 39 |
| `src/scalar/tests.rs` | RFC 8032, sections 7.4 and 7.5 | 1 |
| `tests/decaf448.rs` | RFC 8032, sections 7.4 and 7.5 | 1 |
| `tests/ed448_pkcs8.rs` | RFC 8032, sections 7.4 and 7.5 | 2 |
| `tests/ff.rs` | RFC 8032, sections 7.4 and 7.5 | 1 |
| `tests/ff.rs` | SafeCurves, the proofs of l and of two factors of l - 1 | 2 |
| `tests/group.rs` | noble-curves `src/ed448.ts`, `ED448_TORSION_SUBGROUP` | 1 |
| `tests/x448.rs` | RFC 7748, section 5.2 and 6.2 | 5 |
| `tests/*.rs`, `src/*/tests/wycheproof.rs` | Wycheproof, submodule `thirdparty/wycheproof`, read at run time | all |

| Data file | Source |
|---|---|
| `tests/data/ed448-pkcs8-v1.der` | OpenSSL `test/recipes/30-test_evp_data/evppkey_ecx.txt`, `PrivateKey=ED448-1` |
| `tests/data/ed448-spki.der` | OpenSSL `test/recipes/30-test_evp_data/evppkey_ecx.txt`, `PublicKey=ED448-1-PUBLIC` |
| `tests/data/ed448-pkcs8-v2.der` | generated by `research/gen-pkcs8-vectors.py` from the two files above, as a `OneAsymmetricKey` of RFC 5958 with the public key, and accepted by OpenSSL |

## Generated files

The checker runs each generator and compares its output with the file in the tree.

| File | Generator | Input |
|---|---|---|
| `src/point/tables.rs` | `research/gen-tables.py` | libdecaf `ed448goldilocks/decaf_tables.c` |
| `src/eddsa/tests/vectors.rs` | `research/gen-rfc8032-vectors.py` | RFC 8032, sections 7.4 and 7.5 |
| `tests/data/ed448-pkcs8-v1.der`, `tests/data/ed448-spki.der`, `tests/data/ed448-pkcs8-v2.der` | `research/gen-pkcs8-vectors.py` | OpenSSL `test/recipes/30-test_evp_data/evppkey_ecx.txt`; the third file adds the public key of the second to the first, as RFC 5958 allows, and OpenSSL must accept it |

## Constants derived in place

| Constant | What it is |
|---|---|
| `ALL` | the eight values of `Hint` |
| `BASE` | see `Point::BASE`; `Precomputed::BASE` wraps `PRECOMPUTED_BASE` |
| `BYTE_SIZE` | `DECAF_EDDSA_448_SIGNATURE_BYTES` |
| `B_OVER_16` | half the bytes of a word, as in libdecaf `prepare_wnaf_table` |
| `ED448_ALGORITHM_ID` | `ED448_ALGORITHM_OID` without parameters, RFC 8410, section 3 |
| `GENERATOR` | see the rows of the generators |
| `IDENTITY` | the neutral element, (0, 1) |
| `LAST` | the top limb index |
| `LIMB_MASK` | `2^LIMB_BITS - 1` |
| `LOOSE` | test bound, from `HEADROOM` |
| `MASK` | `2^LIMB_BITS - 1` |
| `N` | local copy of a constant above |
| `NPRE` | table size from the table bits |
| `NTABLE` | table size from the window |
| `NVAR` | table size from the table bits |
| `ONE` | the number 1 |
| `S` | local copy of `COMBS_S`, or `ff::PrimeField::S` |
| `SCALAR_LIMBS` | `SCALAR_BITS` over the word size |
| `SCALAR_SER_BYTES` | `SCALAR_BITS` over 8 |
| `T` | local copy of `COMBS_T` |
| `TABLE_BITS_PRE` | local copy of `DECAF_WNAF_FIXED_TABLE_BITS` |
| `TABLE_BITS_VAR` | local copy of `DECAF_WNAF_VAR_TABLE_BITS` |
| `WBITS` | the bits of a word |
| `WINDOW` | local copy of `DECAF_WINDOW_BITS` |
| `WINDOW_MASK` | mask of the window |
| `WINDOW_T_MASK` | mask of the window's top bit |
| `X448_BASEPOINT_BYTES` | `DECAF_X448_BASE_POINT` |
| `ZERO` | the number 0 |
