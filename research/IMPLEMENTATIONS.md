# Curve448 implementations: source-level technique inventory

Date: 2026-12-15. Input for the `cx448` rewrite. This note is the layer below `crypto-research/47-curve448-survey-2026-12-12.md` (called "note 47" here). Note 47 holds the measurements. This note holds algorithms, representations, bounds and edge cases, with a source reference for every claim.

## 0. Conventions, sources and provenance

### 0.1 Path prefixes

All references are `PREFIX/path:line`.

| Prefix | Expands to | Commit read |
|---|---|---|
| `LD` | `research/refs/libdecaf/src` (and `LD/..` for the checkout root) | `41f5d28` |
| `OS` | `research/refs/openssl/crypto/ec/curve448` | `13f3af8` |
| `CR` | `research/refs/crrl/src` | `4cc7cbb` |
| `FI` | `research/refs/fiat-crypto` | `321c4f0` |
| `HP` | `research/refs/hp-ecc-vec` | `cd52be3` |
| `RP` | `research/refs/rfc7748_precomputed` | `4383195` |
| `CI` | `research/refs/circl` | `31be93d` |
| `BO` | `research/refs/botan/src/lib/pubkey/curve448` | `90e93b4` |
| `NO` | `research/refs/noble-curves/src` | `17d2df9` |
| `LE` | `research/refs/curve448-lean` | `0572fbc` |
| `OLD` | `cx448` at git commit `58785c9`, directory `src/` (the code being replaced) | `58785c9` |
| `RC` | `research/refs/rustcrypto-elliptic-curves/ed448-goldilocks/src` | `42d76c29` |
| `RX` | `elliptic-curves-448/x448/src` | `42d76c29` |

`OLD` needs a remark. During this study the `cx448` working tree moved to branch `rewrite` at `402df5e`, and the old `src/` tree is no longer in the working directory. Every `OLD` reference is therefore to `git show 58785c9:src/<path>`.

### 0.2 Notation

- p = 2^448 - 2^224 - 1. l is the prime subgroup order. d = -39081 on the untwisted curve x^2 + y^2 = 1 + d x^2 y^2 ("Ed448"). The twisted curve is -x^2 + y^2 = 1 + d' x^2 y^2 with d' = d - 1 = -39082 ("twist").
- M = field multiplication, S = field squaring, c = multiplication by a small constant. Limb products are counted as single-word multiplications.
- "Loose" means limbs may exceed the limb width. "Canonical" means the unique value in [0, p).
- "inferred" marks a statement that was derived and not read as such in the source.

### 0.3 Who read what

| Source | Read by | Depth |
|---|---|---|
| libdecaf, OpenSSL | The author of this note, directly | Every file listed in the task. The ARM and NEON multipliers were skimmed (structure and counts only). |
| crrl | Delegated reader | Full for w64 field, `ed448.rs`, `x448.rs`, `decaf448.rs`. Outline for w32 and for parts of `gfgen.rs`. |
| fiat-crypto, hp-ecc-vec, rfc7748_precomputed | Delegated reader | See 0.4. |
| circl, Botan, noble-curves | Delegated reader | See 0.4. |
| curve448-lean, old cx448, RustCrypto | Delegated reader | Lean proof statements only, not proof bodies. |

Line references in the delegated rows were reported by the readers. Six of them were re-checked against the source for this note: the hp-ecc-vec licence headers, `RC/edwards/scalar.rs:34`, `RC/montgomery.rs:98-108`, `OLD/sign/verifying_key.rs:316`, `OLD/curve/edwards/extended.rs:559-568` and `:585-590`. The rest were not re-checked.

### 0.4 Not present or not read

- The OpenSSL checkout is sparse. Only `crypto/ec/curve448/` and the top-level files exist. `include/internal/constant_time.h` (the table lookup) and all tests are absent.
- The Botan checkout is sparse. `src/tests` is absent, and so are `comba_mul`, `comba_sqr`, `bigint_mul` and `booth_recode`.
- noble-curves: `test/vectors/acvp-vectors/` is empty in the checkout.
- No source was built or executed. Every operation count is a hand count from the code.
- No RFC text was consulted. Statements about RFC 8032, 7748, 9496 and 9380 conformance come from comments in the sources or are marked inferred.
- Lean proof bodies, crypto-bigint internals, SHA-3 code in every implementation, and compiler output were not read.

## 1. Field element representation

### 1.1 Overview

| Implementation | Word | Limbs | Form | Mul | Limb products, mul | Sqr | Limb products, sqr | Ref |
|---|---|---|---|---|---:|---|---:|---|
| libdecaf `arch_ref64` | 64 | 8 x 56 | Reduced after every add and sub | Karatsuba, one level at 2^224 | 48 | Dedicated | 30 | `LD/p448/arch_ref64/f_impl.c:7-166`, `:192-301` |
| libdecaf `arch_x86_64` | 64 | 8 x 56 | Lazy, `GF_HEADROOM 60` | Same Karatsuba, inline asm `mulq` or `mulx` with `adc` | 48 | Dedicated | 30 | `LD/p448/arch_x86_64/f_impl.c:7-140`, `:182-291`, `LD/include/arch_x86_64/arch_intrinsics.h:13-31` |
| libdecaf `arch_32` | 32 | 16 x 28 | Lazy, `GF_HEADROOM 2` | Karatsuba, one level at 2^224, loops | 192 | Calls mul | 192 | `LD/p448/arch_32/f_impl.c:15-69`, `:98-100` |
| libdecaf `arch_arm_32` | 32 | 16 x 28 | Lazy, `GF_HEADROOM 2` | Signed `smull` and `smlal`, operands `a_lo + a_hi` and `b_lo - b_hi` | Not counted | Dedicated | Not counted | `LD/p448/arch_arm_32/f_impl.c:84-98`, `:430-442` |
| libdecaf `arch_neon` | 32 | 16 x 28, limbs interleaved as (i, i+8) pairs | Lazy, `GF_HEADROOM 2` | NEON inline asm for 32-bit ARM | Not counted | Dedicated | Not counted | `LD/p448/arch_neon/f_impl.h:5-14`, `LD/p448/arch_neon/f_impl.c:61`, `:355` |
| OpenSSL `arch_64` | 64 | 8 x 56 | Reduced after every add and sub | libdecaf `ref64` in loop form | 48 | Dedicated | 30 | `OS/arch_64/f_impl64.c:24-74`, `:102-209` |
| OpenSSL `arch_32` | 32 | 16 x 28 | Lazy, `GF_HEADROOM 2` | Same as libdecaf `arch_32` | 192 | Calls mul | 192 | `OS/arch_32/f_impl32.c:24-71`, `:101-103` |
| crrl w64 | 64 | 7 x 64 saturated | Any value in [0, 2^448) | Schoolbook | 49 | Dedicated | 28 | `CR/backend/w64/gf448.rs:582-616`, `:926-1100` |
| crrl w32 | 32 | Generic Montgomery on an array of `u32` | Always canonical | Generic | Not counted | Generic mul | Not counted | `CR/backend/w32/gf448.rs:1-21` |
| fiat 64 | 64 | 8 x 56 | Tight and loose types | Schoolbook with duplicated folded terms | 98 `u128` product expressions over 64 limb pairs | Dedicated | 56 | `FI/fiat-rust/src/p448_solinas_64.rs:217-325`, `:380-457` |
| fiat 32 | 32 | 16 x 28 | Tight and loose | Same scheme | 404 | Dedicated | 216 | `FI/fiat-rust/src/p448_solinas_32.rs:2`, `:11-14` |
| fiat-amd64 | 64 | 8 x 56 | Same contract as fiat 64 | CryptOpt asm, `mulx`, `adcx`, `adox` | 64 `mulx` per file | CryptOpt asm | 36 `mulx` per file | `FI/fiat-amd64/fiat_p448_solinas_carry_mul/`, `FI/fiat-amd64/Readme.md` |
| hp-ecc-vec 1w full radix | 64 | 7 x 64 saturated | Any value below 2^448 | Schoolbook asm, `mulx` and `adcx`/`adox` | 49 | Dedicated | 28 | `HP/src/eltfp448_1w_fullradix.c:201-233`, `:353`, `:717` |
| hp-ecc-vec 4w | AVX2 | 16 x 28 in 64-bit lanes, four elements | Loose, explicit `compress` | Three 8x8 Karatsuba blocks | 144 `vpmuludq` for four products | Dedicated | 90 `vpmuludq` | `HP/src/eltfp448_4w_redradix.c:388-426`, `:500-535` |
| hp-ecc-vec 2w | AVX2 | Same limbs, two elements | Loose | Karatsuba | 80 `vpmuludq` | Dedicated | 50 | `HP/src/eltfp448_2w_redradix.c:382-455`, `:462-520` |
| rfc7748_precomputed | 64 | 7 x 64 saturated | Any value below 2^448 | Schoolbook asm, `mulx` with `adcx`/`adox` | 49 | Dedicated, BMI2 only | 28 | `RP/src/fp448_x64.c:39-84`, `:209-275` |
| circl generic | 64 | `[56]byte`, reloaded as 7 x 64 | Any value below 2^448 | Schoolbook | 49 | Calls mul | 49 | `CI/math/fp448/fp_generic.go:227-270`, `:274` |
| circl amd64 | 64 | Same | Same | asm from rfc7748_precomputed | 49 | Dedicated | 28 | `CI/math/fp448/fp_amd64.h:146-183`, `:299-393` |
| Botan | 64 | 7 x 64 saturated | Any value below 2^448 | `comba_mul<7>` | Not in checkout | `comba_sqr<7>` | Not in checkout | `BO/curve448_gf.cpp:66-119`, `:139-151` |
| curve448-lean | 64 | 8 x 56 | Every limb below 2^56, value may be in [p, 2^448) | Karatsuba, one level | 48 | Dedicated | 30 | `LE/src/field.rs:144-158`, `:249-258` |
| RustCrypto | 64 | `ConstMontyForm<U448>` 7 x 64 | Canonical, Montgomery | Generic Montgomery | See note 47, section 47.7 | Same as mul | Same | `RC/field/element.rs:278-435` |
| old cx448 | 64 | crypto-bigint 0.5.5 `Residue` | Canonical, Montgomery | Generic | Not counted | Generic | Not counted | `OLD/field.rs:10-17` |
| noble-curves | bigint | One bigint | Canonical | bigint | n/a | bigint | n/a | `NO/ed448.ts:155-164` |

### 1.2 libdecaf and OpenSSL, 8 x 56 Karatsuba (read directly)

**Multiplication** (`LD/p448/arch_ref64/f_impl.c:7-166`, `OS/arch_64/f_impl64.c:24-74`). Write a = a_lo + a_hi t with t = 2^224, so t^2 = t + 1.

1. Precompute three 4-limb vectors: `aa = a_lo + a_hi`, `bb = b_lo + b_hi`, `bbb = bb + b_hi` (`f_impl.c:17-21`).
2. For each output column i in 0..3, form three sums of four products: `accum2` from a_lo and b_lo, `accum1` from `aa` and `bb`, `accum0` from a_hi and b_hi. The wrapped terms (index j > i) use `b[i-j+8]`, `bbb` and `bb` in the same three sums (`f_impl.c:29-42`). This is 12 products per column and 48 in total.
3. Combine: `accum1 -= accum2`, `accum0 += accum2`. Write limb i from `accum0` and limb i+4 from `accum1`, each masked to 56 bits, then shift both accumulators right by 56 (`f_impl.c:44-51`).
4. Final carries: `accum0 += accum1`, then add `c[4]` to `accum0` and `c[0]` to `accum1`, write limbs 4 and 0, and add the remaining carries to limbs 5 and 1 without masking (`f_impl.c:155-165`).

Output bound (inferred from step 4): limbs 0, 2, 3, 4, 6, 7 are below 2^56, limbs 1 and 5 are below 2^56 plus a small carry.

**Squaring** uses the same split with 30 products: three 4-limb squarings of 10 products each. Doubling is done by doubling one operand (`2*a[1]`) or by a one-bit shift of the column sum (`f_impl.c:218-222`). The column order is 3, 0, 1, 2, and the final carry out of limbs 3 and 7 goes to limbs 4 and 0 (`f_impl.c:290-300`). The comment at `:295` says the earlier stopping point "wouldn't be stable".

**Small constant** `gf_mulw_unsigned(c, a, b)` with a 32-bit b: 8 products in two independent chains (limbs 0..3 and 4..7), then the two top carries are folded with the golden-ratio rule into limbs 4 and 0 (`f_impl.c:168-190`). `gf_mulw` handles a negative constant by negating the result and is documented as not constant time in the sign of the constant (`LD/include/field.h:55-63`). The 32-bit version asserts b < 2^28 (`LD/p448/arch_32/f_impl.c:72`).

**Addition and subtraction.**

| Routine | `arch_ref64` and OpenSSL 64 | `arch_x86_64` | 32-bit backends |
|---|---|---|---|
| `gf_add_RAW` | Limb add, then `gf_weak_reduce` (`f_impl.c:10-15`) | Limb add only, as vector adds (`LD/p448/arch_x86_64/f_impl.h:9-19`) | Limb add only (`LD/p448/arch_32/f_impl.h:12-16`) |
| `gf_sub_RAW` | `a - b + 2p` per limb, then weak reduce. The 2p constant is `2*(2^56-1)` per limb and two less in limb 4 (`f_impl.c:17-23`) | Limb subtract only, no bias (`f_impl.h:21-31`) | Limb subtract only (`f_impl.h:18-22`) |
| `gf_bias(a, amt)` | Empty (`f_impl.c:25-28`) | Adds `amt * p` per limb (`f_impl.h:33-53`) | Adds `amt * p` (`f_impl.h:24-29`) |
| `gf_weak_reduce` | One parallel carry pass. The carry out of limb 7 goes to limbs 0 and 4 (`f_impl.c:30-38`) | Same (`f_impl.h:55-64`) | Same with limbs 15, 8 and 0 (`f_impl.h:31-39`) |
| `GF_HEADROOM` | 9999 ("Everything is reduced anyway", `f_impl.h:5`) | 60 (`f_impl.h:5`) | 2 (`f_impl.h:5`) |

The lazy wrappers are in `LD/include/field.h:39-53`: `gf_add_nr` is `gf_add_RAW`, `gf_sub_nr` biases by 2 and reduces only if `GF_HEADROOM < 3`, and `gf_subx_nr(c, a, b, amt)` biases by `amt` and reduces only if `GF_HEADROOM < amt + 1`. The curve code annotates every lazy result with its bound in units of the reduction limit, for example "2+e", "3+e", "6+e" (`LD/per_curve/decaf.tmpl.c:298-321`, `:363-377`).

The value 60 for `arch_x86_64` was not checked against the accumulator width in this study. A reimplementation must derive its own bound (see 16.2).

**Canonical reduction** `gf_strong_reduce` (`LD/per_field/f_generic.tmpl.c:65-96`, `OS/f_generic.c:97-134`): weak reduce, subtract p with a signed carry chain, then add p back under the mask of the final borrow. It is branch-free.

**Serialization** (`f_generic.tmpl.c:16-33`): strong reduce, then pack 56 bytes little-endian.

**Deserialization** `gf_deserialize(x, bytes, hi_nmask)` (`f_generic.tmpl.c:44-62`): loads limbs without reducing, and returns a mask that is true only if the value is below p and no bits are left over. The limbs are written even on failure. `hi_nmask` clears bits of the last byte first.

**Equality, zero, parity.** `gf_eq` subtracts, strong reduces and ORs the limbs (`f_generic.tmpl.c:112-122`). `gf_lobit` strong reduces and returns bit 0 as a mask (`:36-41`). OpenSSL keeps an extra `gf_hibit`, the low bit of 2x (`OS/f_generic.c:46-53`).

**Select, swap, negate.** libdecaf uses generic memory routines over wide registers: `constant_time_select`, `constant_time_cond_swap` (`LD/include/field.h:66-81`, `LD/include/constant_time.h:62`, `:309`). OpenSSL replaced them with per-limb `constant_time_select_64` and `constant_time_cond_swap_64` (`OS/field.h:225-263`). `gf_cond_neg` computes `0 - x` and selects (`LD/include/field.h:71-75`).

### 1.3 fiat-crypto 8 x 56 (delegated reader)

| Item | Value | Ref |
|---|---|---|
| Tight bound per limb | [0, 2^56] inclusive | `FI/fiat-rust/src/p448_solinas_64.rs:91` |
| Loose bound per limb | [0, 3 * 2^56] | `:52` |
| Balance (2p) | `0x1fffffffffffffe` per limb, `0x1fffffffffffffc` in limb 4 | `:14` |
| `carry_mul`, `carry_square` | loose in, tight out | `:217`, `:380` |
| `add`, `sub`, `opp` | tight in, loose out. `sub` is `balance + a - b` | `:563`, `:590-598`, `:617-625` |
| `carry` | loose in, tight out. Chain 3, 7, 4, 0, 5, 1, 6, 2, 7, 3, 4, 0 | `:11`, `:522-552` |
| `selectznz` | A zero flag selects the second argument | `:654`, `:202-207` |
| `to_bytes` | tight in. Subtract p, add back under the borrow mask | `:693-743` |
| `from_bytes` | No reduction and no range check | `:910` |

Consequence: exactly one `add`, `sub` or `opp` may sit between two carrying operations. A second one needs an explicit `carry`.

The fold appears in `carry_mul` as duplicated products: a pair with i + j >= 8 occurs twice and a pair with i + j >= 12 three times, which gives 64 + 28 + 6 = 98 product expressions (`:218-315`).

### 1.4 Saturated 7 x 64 (crrl, rfc7748_precomputed, circl, Botan, hp-ecc-vec 1w)

All five keep any value in [0, 2^448) and fold with 2^448 = 2^224 + 1.

| Step | crrl | Ref |
|---|---|---|
| Add | 7-limb add with carry, then fold the carry as +1 at limb 0 and +2^32 at limb 3. A second fold touches limbs 0..3 only | `CR/backend/w64/gf448.rs:149-188` |
| Sub | Mirror image with borrows | `:191-231` |
| Mul reduction | Split the high half into e (bits 448..671) and f (bits 672..895). g = e + f, h = g + f. Add `g_lo + (h + g_hi) * 2^224` to the low half. The remaining carry goes to `reduce_small` | `:618-660` |
| `reduce_small(hi)` | Adds `hi * (1 + 2^224)` for a 64-bit `hi`, plus one more fold | `:344-373` |
| `mul_small(u32)` | 7 products, top word to `reduce_small` | `:542-572` |
| mul2, mul4, mul8, mul16, mul32 | Left shift, top bits to `reduce_small` | `:377-538` |
| half | Shift right. If the low bit was set, add (p+1)/2 | `:304-331` |
| Canonical | Add 1 + 2^224 and keep the sum if it carries out | `:1128-1152` |
| `decode_ct` | Rejects length other than 56 and values >= p | `:1761-1784` |
| `decode_reduce` | Any length, 28-byte chunks from the top, never fails | `:1817-1868` |
| `iszero` | Tests both 0 and p | `:1702-1719` |
| Select, swap | XOR masks from a `u32` control of 0 or 0xFFFFFFFF | `:268-301` |

crrl keeps a Karatsuba multiplier (two 224-bit and one 256-bit products) as commented-out code. Its comment reports lower latency for the single multiplication and worse whole-operation speed (`CR/backend/w64/gf448.rs:662-921`).

Other saturated implementations:

- rfc7748_precomputed: integer multiplication and reduction are separate routines. The reduction adds the doubled high words, then a 32-bit-shifted word mix, then folds the carry word twice (`RP/src/fp448_x64.c:420-496`). The squaring without BMI2 is an empty TODO (`:413-417`). Canonical form is one `sub(c, c, p)` (`:833-839`).
- circl: same algorithm in Go (`CI/math/fp448/fp_generic.go:276-339`). The last carry of the reduction is dropped (`:330`). `IsZero` uses array `==` after `Modp`, which is not constant time (`CI/math/fp448/fp.go:43`). `Modp`, `IsZero` and `ToBytes` mutate their argument (`:33-58`).
- Botan: follows Nath and Sarkar, eprint 2019/1304 (`BO/curve448_gf.h:31-35`). The second fold after an addition stops at limb 3 and copies limbs 4..6 without a carry (`BO/curve448_gf.cpp:53-58`, `:212-214`). Canonical form is one conditional subtraction with `CT::Mask` (`:335-352`). The byte constructor does not reduce (`:356-358`).

### 1.5 hp-ecc-vec AVX2 reduced radix (delegated reader)

| Form | Layout | Ref |
|---|---|---|
| 1w, `uint64_t[16]` | `[a0, a8, a1, a9, ..., a7, a15]` | `HP/src/eltfp448_1w_redradix.c:388-409` |
| 2w, `__m256i[8]` | Vector i holds `[a_i, a_(i+8), b_i, b_(i+8)]` | `HP/src/eltfp448_2w_redradix.c:46-66` |
| 4w, `__m256i[16]` | Vector 2i holds limb i of four elements, vector 2i+1 holds limb i+8 | `HP/src/eltfp448_4w_redradix.c:35-56` |

- 4w multiplication: three `mul_karat_8x8` blocks for x = LL, y = HH, z = (L+H)(L+H), recombined as `low[k] = x_k + y_k + z_(k+8) - x_(k+8)` and `high[k] = y_(k+8) + z_k + z_(k+8) - x_k` (`eltfp448_4w_redradix.c:411-426`).
- `compress` is a sequential carry chain on both halves, with the top carries going to limbs 0 and 8 (`:551-582`). `compressfast` is one parallel pass (`:621-656`). Outputs are not canonical.
- Subtraction bias 2p is `0x1ffffffe` per limb, with `0x3ffffffc` in limb 8 and `0x1ffffffc` in limb 9 (`:207-216`). Larger biases 2^34 p and 2^35 p are used after uncompressed products (`:244-253`, `HP/src/edwards448.c:339-348`).
- The reader found no bound comments. `HP/src/edwards448.c:323` carries a `[TODO] <- review` on a compress.

### 1.6 curve448-lean 8 x 56 (delegated reader)

- Single invariant: every limb below 2^56 (`LE/src/field.rs:24`).
- `mul`: three 4 x 4 schoolbook products, then `karatsuba_reduce` with stated bounds low and high below 4 B^2, sum below 16 B^2, each slot below 40 B^2, where B = 2^56 (`:161-185`).
- `carry_reduce`: three full carry passes with the limb-7 carry added to limbs 0 and 4. Precondition: coefficients below 64 B^2 (`:217-246`).
- `add` and `sub` carry-reduce every time. `sub` adds 2p first (`:116-136`).
- `from_bytes_mod_p` accepts every 56-byte input unreduced. `from_bytes_canonical` rejects values >= p (`:49-74`).
- Its multiplication is slower than OpenSSL's on all three machines (note 47, Table 47-3), which fits the three carry passes and the reduced additions.

## 2. Inversion, square root, inverse square root

### 2.1 Addition chains

Every Fermat-style implementation uses the same core: x^((p-3)/4), with (p-3)/4 = 2^446 - 2^222 - 1.

| Implementation | Routine | Result | Cost | Ref |
|---|---|---|---|---|
| libdecaf, OpenSSL | `gf_isr(a, x)` | a = x^((p-3)/4), returns a^2 x == 1 | 445 S + 12 M, plus 1 S + 1 M for the check | `LD/p448/f_arithmetic.c:13-46`, `OS/f_generic.c:167-199` |
| libdecaf, OpenSSL | `gf_invert(y, x)` | isr(x^2), squared, times x | 447 S + 14 M including the unused check | `LD/per_curve/decaf.tmpl.c:119-129`, `OS/curve448.c:38-51` |
| crrl | `set_sqrt_ext` | x^((p+1)/4), even root | 445 S + 9 M, plus 1 S check | `CR/backend/w64/gf448.rs:1620-1647` |
| crrl | `sqrt_ratio_m1` in decaf and in point decoding | u (u v)^((p-3)/4) | 445 S + 13 M, plus 1 S + 1 M check | `CR/decaf448.rs:144-189`, `CR/ed448.rs:251-262` |
| circl | `powPminus3div4` | x^((p-3)/4) | 445 S + 12 M | `CI/math/fp448/fp.go:94-143` |
| circl | `Inv` | x^(p-2) | 447 S + 13 M | `:84-91` |
| circl | `InvSqrt(z, x, y)` | x y (x y^3)^((p-3)/4), checks y z^2 == x | 447 S + 16 M | `:63-81` |
| Botan | `root` | x^((p-3)/4). The header comment says (p+1)/4 | 445 S + 12 M | `BO/curve448_gf.cpp:451-463`, `BO/curve448_gf.h:153` |
| Botan | `gf_inv` | x^(p-2) | 447 S + 13 M | `BO/curve448_gf.cpp:316-327` |
| hp-ecc-vec, rfc7748_precomputed | `invsqrt`, `inv` | x^((p-3)/4), x^(p-2) | 445 S + 12 M, 447 S + 13 M | `HP/src/eltfp448_1w_redradix.c:698-764`, `RP/src/fp448_x64.c:765-831` |
| curve448-lean | `pow_p_minus_3_div_4`, `invert`, `sqrt_ratio_m1` | Same exponents. Zero maps to zero | 445 S + 12 M, 447 S + 13 M | `LE/src/field.rs:297-318`, `:356-360` |
| RustCrypto | `inverse_square_root`, `unchecked_sqrt` | x^((p-3)/4), x^((p+1)/4) | 445 S + 12 M plus check, 445 S + 9 M | `RC/field/element.rs:391-423`, `:342-356` |
| old cx448 | `invert`, `is_square`, `sqrt` | Generic `pow` with exponents p-2, (p-1)/2, (p+1)/4 | Square-and-multiply | `OLD/field/element.rs:211-242` |
| noble-curves | `ed448_pow_Pminus3div4` | x^((p-3)/4) | 445 S + 13 M | `NO/ed448.ts:98-113` |

The libdecaf chain, as squaring run lengths with one multiplication after each run: 1, 1, 3, 3, 9, 1, 18, 37, 37, 111, 1, 223 (`LD/p448/f_arithmetic.c:18-41`). The hp-ecc-vec chain uses runs 1, 1, 3, 6, 12, 3, 27, 54, 3, 111, 1, 223 (`HP/src/eltfp448_1w_redradix.c:698-757`). Both give 445 S + 12 M. The libdecaf exponent was confirmed here by replaying the chain in integer arithmetic outside the checkout.

The check `a^2 x == 1` is the Legendre symbol of x. It fails for x = 0, which matters in 9.3.

### 2.2 GCD variants

| Implementation | Algorithm | Iterations | Ref |
|---|---|---|---|
| crrl field | Constant-time extended binary GCD, eprint 2020/972. 27 outer rounds of 31 inner steps on 64-bit approximations, then 57 final steps. Total 894, result times 1/2^894. `x / 0 = 0` | 894 | `CR/backend/w64/gf448.rs:1263-1422`, `:42-50`, `:1385-1387` |
| crrl field Legendre | Same skeleton without u, v tracking | 29 + 2 inner per round, 57 final | `:1466-1612` |
| crrl scalar | Same GCD in Montgomery form | 27 outer rounds, 53 final (derived by the reader) | `CR/backend/w64/gfgen.rs:738-906` |
| RustCrypto | crypto-bigint bounded safegcd, `jacobi_symbol` | Not read | `RC/field/element.rs:319-321`, `:338-340` |

Note 47, Table 47-3 measured crrl's GCD at 2.7 microseconds on the M4 against 7.0 for safegcd.

### 2.3 Batch inversion

| Implementation | Method | Ref |
|---|---|---|
| libdecaf | Montgomery's trick, n > 1 asserted, used to normalize the tables | `LD/per_curve/decaf.tmpl.c:855-878`, `:880-905` |
| crrl | Montgomery's trick in batches of 100, zeros map to zero | `CR/backend/w64/gf448.rs:1427-1460` |
| curve448-lean | Chunks of 64, zeros preserved | `LE/src/field.rs:324-349` |
| Botan | Used when building the run-time table | `BO/ed448_point.cpp:251-281` |

## 3. Scalar field

| Implementation | Representation | Multiplication | Wide reduction (114 bytes) | Inversion | Halving | Ref |
|---|---|---|---|---|---|---|
| libdecaf | 7 x 64 or 14 x 32, plain (not Montgomery) form, canonical | Two Montgomery multiplications: `sc_montmul(a, b)` then by R^2. R = 2^448 | Horner over 56-byte chunks from the top: multiply by 2^448 with one `sc_montmul` by R^2, add the next chunk reduced by `scalar_decode`. Chunks of 2, 56, 56 bytes | Fermat, sliding window of 3 bits over the public exponent l - 2 | Add l if odd, shift right | `LD/per_curve/scalar.tmpl.c:53-98`, `:256-292`, `:105-165`, `:315-331` |
| OpenSSL | Same | Same | Same | Removed | Same | `OS/scalar.c:61-103`, `:162-197`, `:210-225` |
| crrl | 7 x 64 Montgomery form, canonical | Word-by-word Montgomery, dedicated squaring | 56-byte chunks from the top, each multiplied by R^2. Three Montgomery multiplications | Binary GCD | Present | `CR/ed448.rs:140-153`, `CR/backend/w64/gfgen.rs:263-370`, `:1526-1585` |
| circl | `[56]byte`, worked as 7 x 64 | Horner over words of y. Each step folds the overflow word with `residue448` = 2^448 mod l, then 8 conditional subtractions | Same word-wise Horner | None | `divBy4` multiplies by the constant 1/4 mod l | `CI/ecc/goldilocks/scalar.go:106-124`, `:127-150`, `CI/ecc/goldilocks/constants.go:48-60` |
| Botan | Canonical words | `bigint_mul`, then three rounds of "split at bit 446 and multiply the top by c", then four conditional subtractions. c = 2^446 - l | Same reduction | None | None | `BO/curve448_scalar.cpp:113-143`, `:194-209` |
| hp-ecc-vec | Byte strings in `uint64_t` arrays | 7 x 7 words, then reduce | Fold `high * 4c` three times at byte 56, then once at bit 446. No final subtraction | None | `div4` multiplies by 1/4 mod l | `HP/src/edwards448.c:37-79`, `:88-110`, `HP/src/sign448.c:78-102` |
| curve448-lean | 7 x 64 saturated, canonical | 7 x 7 schoolbook into 15 limbs, then `reduce_wide`: two folds above 2^448 by 4c, one fold at bit 446 by c, one conditional subtraction | Same routine | Binary Fermat, 446 squarings | None | `LE/src/scalar.rs:128-134`, `:264-311`, `:142-154` |
| RustCrypto | `U448` plain | Widening multiply, `rem_wide_vartime` | `rem_wide_vartime` on 896 bits plus `mul_mod` for the top 16 bits | `exp_vartime` with l - 2 | Modular `div_by_2` | `RC/field/scalar.rs:657-667`, `:737-751`, `:794-800`, `RC/edwards/scalar.rs:16-30` |
| old cx448 | `U448` plain, 57-byte repr | `const_rem_wide` | Same idea | Not listed by the reader | `div_by_four` and `halve` are plain shifts, not modular | `OLD/field/scalar.rs:668-689`, `:811-813` |

Details read directly in libdecaf:

- `sc_montmul` is the textbook interleaved loop with `MONTGOMERY_FACTOR = -l^-1 mod 2^64` and one conditional subtraction through `sc_subx` (`LD/per_curve/scalar.tmpl.c:29-89`). OpenSSL hardcodes the factor `0x3bd440fae918bc5` (`OS/scalar.c:17`). That value was confirmed here by integer arithmetic.
- `scalar_decode` reads 56 bytes, computes the borrow of `s - l` for the return value, and then reduces with a multiplication by one ("ham-handed reduce", `scalar.tmpl.c:233-248`). It always produces a reduced scalar and reports through the return value whether the input was canonical.
- `scalar_decode_long` on exactly 56 bytes takes the short path and reduces mod l (`scalar.tmpl.c:274-280`). X448 key generation relies on this (see 8).
- `sc_montsqr` is a call to `sc_montmul` with a "PERF: could implement this" comment (`scalar.tmpl.c:100-103`).

Recodings:

| Implementation | Recoding | Use | Ref |
|---|---|---|---|
| libdecaf, OpenSSL | Add 2^450 - 1 mod l and halve. Each bit of the result is then a signed digit +1 or -1 | Comb and fixed windows (see 5.1) | `LD/per_curve/decaf.tmpl.c:49-53`, `:540-542`, `:991-993` |
| libdecaf, OpenSSL | `recode_wnaf`, a list of (power, addend) pairs, built 16 bits at a time, variable time | Verification | `decaf.tmpl.c:1428-1482`, `OS/curve448.c:545-607` |
| crrl | `recode_scalar`: 90 signed 5-bit digits in -15..+16, branch-free | Fixed and variable base | `CR/ed448.rs:669-691` |
| crrl | `recode_scalar_NAF` (447 digits) and `recode_halfwidth_NAF` (225 digits), width 5 | Verification | `CR/ed448.rs:831-861`, `:957-984` |
| circl | `recodeScalar`: 113 odd signed radix-16 digits. mLSB-set encoding for the comb | Variable and fixed base | `CI/ecc/goldilocks/twist.go:42-50`, `CI/ecc/goldilocks/twist_basemult.go:10-36` |
| hp-ecc-vec | 112 signed radix-16 digits in [-8, 7] as sign masks and magnitudes | Fixed base | `HP/src/edwards448.c:157-185` |
| RustCrypto | `to_radix_16`: 113 signed digits in [-8, 8) | Variable base | `RC/field/scalar.rs:679-707` |
| curve448-lean | Unsigned 4-bit windows. Variable-time wNAF with 447 slots | Constant-time and verification paths | `LE/src/edwards.rs:220-256`, `:430-449` |

## 4. Point representations and formulas

### 4.1 Which curve

| Implementation | Curve for group arithmetic | Coordinates | Ref |
|---|---|---|---|
| libdecaf, OpenSSL | Twist, a = -1, d' = -39082 (`TWISTED_D = EDWARDS_D - 1`, `IMAGINE_TWIST = 0` for p = 3 mod 4) | Extended (X, Y, Z, T). Tables in affine Niels ((y-x)/2, (y+x)/2, d' x y), see 16.2 item 11. Temporary projective Niels (Y-X, Y+X, 2 d' T, 2 Z) | `LD/per_curve/decaf.tmpl.c:62-74`, `:104-106`, `LD/generator/curve_data.py:149-150`, `OS/curve448.c:26-33`, `OS/point_448.h:25-31` |
| crrl | Ed448 untwisted | Projective (X : Y : Z). Tables affine (x, y) | `CR/ed448.rs:90-133`, `:1741-1744` |
| circl | Ed448 for the API type, twist for all multiplications | (X, Y, Z, Ta, Tb) with T = Ta Tb. Precomputed (y+x, y-x, 2 d' t) affine and projective | `CI/ecc/goldilocks/point.go:11`, `CI/ecc/goldilocks/twist.go:12`, `CI/ecc/goldilocks/twistPoint.go:11-16` |
| hp-ecc-vec | Twist | Extended, packed as 2-way or 4-way vectors | `HP/src/edwards448.c:350-363`, `HP/include/edwards448.h:36-56` |
| Botan | Ed448 untwisted | Projective, plus an internal extended type | `BO/ed448_point.cpp:107-137`, `:220-242` |
| curve448-lean | Ed448 untwisted | Projective | `LE/src/edwards.rs:94-98` |
| RustCrypto, old cx448 | Ed448 extended for the API type, twist for multiplication | Twist: extended, extensible, projective Niels | `RC/edwards/extended.rs:359-407`, `RC/curve/twedwards/` |
| noble-curves | Ed448 untwisted | Extended | `NO/abstract/edwards.ts:511-551` |

### 4.2 libdecaf and OpenSSL formulas (read directly)

All on the twist. Counts from the code.

| Routine | Formula summary | Cost | Ref |
|---|---|---|---|
| `point_double_internal(p, q, before_double)` | c = X^2, a = Y^2, d = c + a, b = (X+Y)^2 - d, t = a - c, e = 2 Z^2 - t. X3 = e b, Z3 = t e, Y3 = t d, T3 = b d | 4 S + 3 M, plus 1 M for T unless `before_double` is set | `LD/per_curve/decaf.tmpl.c:356-378`, `OS/curve448.c:58-80` |
| `point_add` | a = (Y2-X2)(Y1-X1), y = (Y2+X2)(Y1+X1), x = 2 d' T1 T2 by `gf_mulw`, b = a + y, c = y - a, z = 2 Z1 Z2, then four products | 8 M + 1 c | `LD/per_curve/decaf.tmpl.c:324-354` |
| `point_sub` | Same with the roles of (Y2-X2) and (Y2+X2) exchanged and the sign of the d term flipped | 8 M + 1 c | `:292-322` |
| `add_niels_to_pt(d, e, before_double)` | a = e.a (Y-X), y = e.b (X+Y), x = e.c T, then four products | 6 M, plus 1 M for T unless `before_double` | `:438-458`, `OS/curve448.c:122-141` |
| `sub_niels_from_pt` | Same with e.a and e.b exchanged | 6 M or 7 M | `:460-480`, `OS/curve448.c:143-162` |
| `add_pniels_to_pt` | One extra M for Z1 Z2 (the stored z is 2 Z), then the Niels addition | 7 M or 8 M | `:482-492` |
| `pt_to_pniels` | (Y-X, X+Y, 2 d' T, 2 Z) | 1 c | `:404-412`, `OS/curve448.c:94-100` |
| `pniels_to_pt` | Rebuilds an extended point | 3 M + 1 S | `:414-425` |
| `niels_to_pt` | y = b + a, x = b - a, t = x y, z = 1. Correct because the stored a and b are halved (16.2 item 11) | 1 M | `:427-436`, `OS/curve448.c:114-120` |
| `cond_neg_niels` | Swap a and b, negate c | Swap and one conditional negation | `:395-402` |
| `point_eq` | X1 Y2 == X2 Y1. Comment: "equality mod 2-torsion compares x/y" | 2 M | `:772-796`, `OS/curve448.c:184-197` |
| `point_valid` | X Y == Z T, Y^2 - X^2 == Z^2 + d' T^2, Z != 0 | 2 M + 4 S + 1 c | `:798-815`, `OS/curve448.c:199-218` |

The `before_double` flag skips the T coordinate when the next operation is a doubling, which does not read T. The comment at `decaf.tmpl.c:570-573` credits Hisil et al's lookahead method.

Lazy reduction inside the formulas: with `GF_HEADROOM` 2 the code weak-reduces after every biased subtraction. With headroom 60 nothing is reduced. `if (GF_HEADROOM <= 3) gf_weak_reduce(a)` in `point_add` and `if (GF_HEADROOM == 5)` in the doubling are the only explicit reductions (`decaf.tmpl.c:310`, `:342`, `:373`).

### 4.3 The isogenies in libdecaf and OpenSSL

| Direction | Routine | Map | Cost | Ref |
|---|---|---|---|---|
| Ed448 to twist (decode) | `point_decode_like_eddsa_and_mul_by_ratio` | From affine (x, y) with Z = 1: X' = (2 Z^2 - (x^2+y^2)) * 2xy, Z' = (y^2 - x^2)(2 Z^2 - (x^2+y^2)), Y' = (y^2 - x^2)(x^2 + y^2), T' = 2xy (x^2 + y^2). Comment: "4-isogeny 2xy/(y^2-ax^2), (y^2+ax^2)/(2-y^2-ax^2)" | 4 S + 4 M after the square root | `LD/per_curve/decaf.tmpl.c:1222-1245`, `OS/curve448.c:349-371` |
| Twist to Ed448 (encode) | `point_mul_by_ratio_and_encode_like_eddsa` | x_ed = 2XY (2Z^2 - Y^2 + X^2), y_ed = (Y^2 - X^2)(X^2 + Y^2), z = (X^2 + Y^2)(2Z^2 - Y^2 + X^2). Comment: "4-isogeny: 2xy/(y^+x^2), (y^2-x^2)/(2z^2-y^2+x^2)" | 4 S + 3 M, then one inversion and 2 M | `decaf.tmpl.c:1111-1139`, `OS/curve448.c:283-311` |
| Twist to Montgomery u | `point_mul_by_ratio_and_encode_like_x448` | u = (Y/X)^2 | 1 inversion + 1 M + 1 S | `decaf.tmpl.c:1375-1393`, `OS/curve448.c:459-471` |

Ratios:

- `EDDSA_ENCODE_RATIO = 4`, `X_ENCODE_RATIO = 2` (`LD/generator/curve_data.py:49-50`, `OS/point_448.h:47`).
- `EDDSA_DECODE_RATIO = cofactor / encode_ratio = 1` (`LD/per_curve/eddsa.tmpl.h:45`).
- The header states that decoding multiplies by the decode ratio, encoding by the encode ratio, and that their product is the cofactor (`eddsa.tmpl.h:287-288`).

So decode then encode multiplies by 4. The decode map sends all four rational 4-torsion points of Ed448 to the twist identity. This was checked here by substituting (0, 1), (0, -1) and (1, 0), (-1, 0) into the formula (inferred, not stated in the source).

Compensation in each caller:

| Operation | Scalar adjustment | Ref |
|---|---|---|
| Ed448 public key | Halve the secret scalar twice mod l, multiply the twist base, encode with ratio 4 | `LD/per_curve/eddsa.tmpl.c:119-126`, `OS/eddsa.c:131-137` |
| Ed448 nonce point R | Halve the nonce twice mod l, same path | `eddsa.tmpl.c:180-188`, `OS/eddsa.c:227-233` |
| Ed448 verification | Decode A and R with ratio 1, no scalar adjustment (the loop at `:375-377` runs zero times), compare on the twist | `eddsa.tmpl.c:336-387`, `OS/eddsa.c:341-382` |
| X448 public key | Reduce the clamped scalar mod l, halve once, multiply the twist base, map with ratio 2 | `decaf.tmpl.c:1395-1418`, `OS/curve448.c:473-498` |

The halvings are modular (`scalar_halve` adds l when the scalar is odd). They are correct because the twist base point has prime order.

### 4.4 Other implementations

| Implementation | Add | Mixed add | Double | Ref |
|---|---|---|---|---|
| crrl (Ed448 projective) | 10 M + 1 S + 1 c | 9 M + 1 S + 1 c | 3 M + 4 S | `CR/ed448.rs:322-384` |
| Botan projective | 10 M + 1 S + 1 c | n/a | 3 M + 4 S | `BO/ed448_point.cpp:107-137` |
| Botan extended | n/a | 8 M against (x, y, d x y) | 4 M + 4 S | `:220-242` |
| curve448-lean | 10 M + 1 S + 1 c | 9 M + 1 S + 1 c | 3 M + 4 S | `LE/src/edwards.rs:139-197` |
| circl twist | 8 M (`mixAdd`) | 7 M (`mixAddZ1`) | 4 S + 3 M | `CI/ecc/goldilocks/twistPoint.go:38-104` |
| circl Ed448 `Point` | 11 M including a full multiplication by d | n/a | Calls `Add` | `CI/ecc/goldilocks/point.go:153-182` |
| RustCrypto twist | 9 M (`add_extended`), 7 M (`add_projective_niels`) | n/a | 4 S + 3 M (`ExtensiblePoint::double`) | `RC/curve/twedwards/extended.rs:82-163`, `RC/curve/twedwards/extensible.rs:57-83` |
| RustCrypto Ed448 `EdwardsPoint` | 13 M, with `X1 Y2 + Y1 X2` computed twice | n/a | Calls `add` | `RC/edwards/extended.rs:373-407` |
| hp-ecc-vec 2w | 5 two-way M (10 M) | 4 two-way M (8 M) | 1 two-way S + 3 two-way M | `HP/src/edwards448.c:370-486` |
| hp-ecc-vec 4w | n/a | 2 four-way M | 2 four-way M | `:495-598` |
| hp-ecc-vec, four independent points | n/a | 7 four-way M for four additions | n/a | `:304-337` |

Isogeny handling elsewhere:

| Implementation | Factor compensation | Ref |
|---|---|---|
| circl | `divBy4` (multiplication by 1/4 mod l) in `ScalarMult`, `ScalarBaseMult` and `CombinedMult`. The test asserts pull(push(P)) = 4P. The source states that any torsion component of P is dropped | `CI/ecc/goldilocks/curve.go:65-88`, `CI/ecc/goldilocks/isogeny.go:5-52`, `CI/ecc/goldilocks/isogeny_test.go:23-25` |
| hp-ecc-vec | Every scalar is multiplied by 1/4 mod l. Decoding returns the negated image | `HP/src/edwards448.c:763`, `:854-874`, `:1058-1059` |
| RustCrypto | `scalar.div_by_2().div_by_2()` modular, then the twist multiplication, then the map back. The comment says "floor(s/4)" but the code is s/4 mod l. Wrong for points with a torsion component | `RC/edwards/extended.rs:359-367`, `:438-448`, `RC/curve/twedwards.rs:27-69` |
| old cx448 | floor(s/4) on the twist, then adds (s mod 4) P on Ed448. Exact for all points. The fix-up selects with `(s_mod_four == k) as u8` | `OLD/curve/edwards/extended.rs:559-593` |
| crrl, Botan, curve448-lean, noble | No isogeny in the group law | 4.1 |

crrl uses 2-isogenies only inside `is_in_subgroup` (two halvings, eprint 2022/1164: one `sqrt`, one `sqrt_ext`, one `legendre`) (`CR/ed448.rs:495-620`). RustCrypto's `is_torsion_free` uses the same method (`RC/edwards/extended.rs:483-533`). Old cx448 tests `[l]P == O` with a full multiplication (`OLD/curve/edwards/extended.rs:737-739`).

## 5. Fixed-base multiplication

### 5.1 libdecaf and OpenSSL signed comb (read directly)

| Item | Value | Ref |
|---|---|---|
| Parameters | n = 5 combs, t = 5 teeth, s = 18 spacing. n t s = 450 >= 446 | `LD/generator/curve_data.py:61`, `OS/point_448.h:20-22` |
| Table | 5 x 2^4 = 80 affine Niels points, canonical limbs | `LD/per_curve/decaf.tmpl.c:109`, `OS/point_448.h:34-36` |
| Table size | 80 x 3 x 64 bytes = 15,360 bytes on 64-bit (computed) | `OS/curve448_tables.c:16-1139` |
| Scalar adjustment | `scalar1x = (scalar + (2^450 - 1 mod l)) / 2 mod l` | `decaf.tmpl.c:51-53`, `:991-993`, `OS/curve448.c:28-31`, `:236-237` |
| Digit | For row i and comb j, tooth k reads bit i + s (k + j t). Bits at or above 446 read as zero | `decaf.tmpl.c:1003-1008` |
| Sign | `invert = (tab >> (t-1)) - 1`, then `tab ^= invert` and mask to t - 1 bits. A clear top tooth means negate | `:1010-1012` |
| Lookup | `constant_time_lookup` over the 16 entries of comb j, then `cond_neg_niels` | `:1014-1016`, `LD/include/constant_time.h:135-170` |
| Loop | Rows i = 17 down to 0. One doubling before each row except the first, then 5 additions. The first lookup becomes `niels_to_pt` | `:997-1023` |
| Cost | 17 doublings + 89 Niels additions + 90 lookups. With the T-skipping: 17 x (4 S + 4 M) + 72 x 7 M + 17 x 6 M + 1 M = 675 M + 68 S (computed) | |
| Generation | `precompute`: doubling phase builds the tooth points, a Gray-code walk fills each comb with one add or sub per entry, then one batch inversion of the stored 2 Z values normalizes all 80 | `decaf.tmpl.c:907-970` |
| Storage | libdecaf prints the table from a generator program at build time. OpenSSL ships it as a literal | `LD/per_curve/decaf_gen_tables.tmpl.c:50-116`, `OS/curve448_tables.c` |

Why the adjustment works: reading every bit b of `scalar1x` as the signed digit 2b - 1 gives the value 2 `scalar1x` - (2^450 - 1), which equals the scalar mod l. Every digit is odd, so no digit is zero and no identity entry is needed. The constant in OpenSSL (`curve448.c:28-31`) was confirmed here to equal (2^450 - 1) mod l by integer arithmetic.

OpenSSL's table lookup function lives in `include/internal/constant_time.h`, which is not in the checkout. Note 47, section 47.4 measured it as 54.7% of a signature on x86 and attributes this to byte-wise selection.

### 5.2 Comparison

| Implementation | Method | Table | Doublings | Additions | Approximate cost | Ref |
|---|---|---|---:|---:|---|---|
| libdecaf, OpenSSL | Signed comb 5 x 5 x 18, twist, affine Niels | 15,360 bytes | 17 | 89 | 675 M + 68 S | 5.1 |
| crrl | 6 tables of 16 affine points i * 2^(75k) * B, 5-bit signed digits, Ed448 | 10,752 bytes | 70 | 89 mixed | 1011 M + 369 S + 89 c (computed) | `CR/ed448.rs:784-812`, `:753-777`, `:1757-2497` |
| circl | mLSB-set comb, w = 3, v = 2, twist, affine Niels | 1,344 bytes | 75 | 150 | 1275 M + 300 S (computed) | `CI/ecc/goldilocks/twist_basemult.go:10-61`, `CI/ecc/goldilocks/twistTables.go:5-50` |
| hp-ecc-vec | Signed radix 16, 28 subtables of 8 points, four additions per AVX2 pass | 37,632 bytes | 12 | 28 four-way mixed additions + 3 full additions | 28 x 7 four-way M plus the join | `HP/src/edwards448.c:706-745`, `:605-639`, `HP/include/table_sign_w4_3675k_ed448.h:24-29` |
| Botan | Booth 5-bit digits, 30 rows of 16 affine entries, built lazily at run time | 80,640 bytes | 10 | 90 | 760 M + 40 S (computed) | `BO/ed448_point.cpp:285-370` |
| curve448-lean | Unsigned comb 4 x 4 x 28, Ed448, affine | 8,192 bytes | 27 | 112 | 1089 M + 220 S (computed) | `LE/src/edwards.rs:259-288` |
| RustCrypto, old cx448 | None. Variable-base routine | 0 | 452 | 113 | See 6 | `RC/edwards/extended.rs:359-367` |
| noble | Windowed precomputation with W = 6, bigint | n/a | n/a | n/a | n/a | `NO/abstract/edwards.ts:655` |

Notes:

- crrl's digit range is -15..+16, so its tables hold 16 entries and digit 0 selects the neutral (0, 1) (`CR/ed448.rs:753-777`). The source does not say how its tables were generated.
- circl forces the scalar odd: k = 0 is replaced by the order with a branch on `k.IsZero()`, and an even k is replaced by -k with a final conditional negation (`CI/ecc/goldilocks/twist_basemult.go:27-44`).
- curve448-lean zeroizes the selected table entry (`LE/src/edwards.rs:283`).

## 6. Variable-base multiplication

| Implementation | Window | Table | Loop | Cost (computed) | Ref |
|---|---|---|---|---|---|
| libdecaf | Signed 5-bit fixed windows over `scalar1x` (same adjustment constant as the comb), 90 windows | 16 projective Niels odd multiples, built with one doubling and 15 additions | Per window: 5 doublings (T only on the last), one lookup, one conditional negation, one `add_pniels_to_pt` | 89 x (20 S + 16 M + 7 or 8 M) | `LD/per_curve/decaf.tmpl.c:506-588` |
| OpenSSL | Not present. Only the comb, the ladder and the variable-time double multiplication exist | | | | `OS/point_448.h:263-282` |
| crrl | 90 signed 5-bit digits | 16 projective points 1P..16P | 89 x (5 doublings + 1 full addition) | 89 x (25 M + 21 S + 1 c) | `CR/ed448.rs:729-749` |
| circl | 113 odd signed radix-16 digits | 8 odd multiples, projective Niels | 113 x (4 doublings + `mixAdd`) | 113 x (16 S + 12 M + 8 M) | `CI/ecc/goldilocks/twist.go:53-89` |
| RustCrypto | 113 signed radix-16 digits | 8 projective Niels 1P..8P | 113 x (4 doublings + `to_extended` + addition) | 113 x (20 M + 16 S) | `RC/curve/scalar_mul/variable_base.rs:8-32`, `RC/curve/scalar_mul/window/wnaf.rs:9-20` |
| curve448-lean | 112 unsigned 4-bit windows | 16 projective points 0..15P | 112 x (4 doublings + 1 full addition) | 112 x (22 M + 17 S + 1 c) | `LE/src/edwards.rs:220-256` |
| Botan | 112 unsigned 4-bit windows, used only for key validation | 16 projective | | | `BO/ed448_point.cpp:139-190` |
| hp-ecc-vec | None for Edwards points | | | | Section 6 of the reader's report |
| RustCrypto Decaf | 448-step double-and-add | None | | | `RC/decaf/ops.rs:14-17` |

libdecaf also has `point_double_scalarmul` (two constant-time windows interleaved, `decaf.tmpl.c:590-666`) and `point_dual_scalarmul` (one base, two scalars, bucket method with `constant_time_insert`, `:668-770`).

## 7. Double-scalar multiplication for verification

| Implementation | Method | Generator table | Variable table | Doublings | Equation | Ref |
|---|---|---|---|---:|---|---|
| libdecaf, OpenSSL | Interleaved wNAF from control lists. Each doubling skips T unless an addition follows | 32 affine Niels odd multiples (table bits 5), 6,144 bytes (computed) | 8 projective Niels odd multiples (table bits 3) | About 446 | Decode A and R through the isogeny, compute [S]B' + [-k]A', compare with R' by X1 Y2 == X2 Y1 | `LD/per_curve/decaf.tmpl.c:1541-1610`, `LD/generator/curve_data.py:62`, `OS/curve448.c:637-723`, `OS/curve448_tables.c:1141-1591` |
| crrl | Lagrange split of k into c0 / c1 with both about 2^223, then a four-term Straus loop over 225 digits | `PRECOMP_B` and `PRECOMP_B225` (odd entries) | 8 odd multiples each for A and R | About 225 | U = (S c1) B - c0 A - c1 R has low order | `CR/ed448.rs:995-1136`, `CR/backend/w64/lagrange.rs:285-501` |
| circl | Width-7 NAF for G, width-5 for A, over `big.Int`, on the twist with scalars divided by 4 | 32 affine odd multiples | 8 | About 446 | Encode [S]B - [k]A and compare bytes with R | `CI/ecc/goldilocks/twist.go:97-132`, `CI/sign/ed448/ed448.go:294-339` |
| hp-ecc-vec | Width-7 for the base, width-5 for A, AVX2 point operations | 32 odd multiples | 8 | About 446 | Encode and `memcmp` with R | `HP/src/edwards448.c:939-967`, `:1216-1279`, `HP/src/sign448.c:316` |
| Botan | 2-bit joint Shamir with a 15-entry table | None | 15 | 446 | [S]B + [k](-A) == R, projective equality | `BO/ed448_point.cpp:372-421` |
| curve448-lean | Width 5 for A, width 6 for B | 16 affine odd multiples | 8 projective | About 446 | [k](-A) + [S]B - R, then two doublings in `verify`, none in `verify_strict` | `LE/src/edwards.rs:293-317`, `LE/src/ed448.rs:273-293` |
| RustCrypto, old cx448 | Two constant-time multiplications and one addition | None | | 904 | [S]B == R + [k]A | `RC/sign/verifying_key.rs:326-328` |
| noble | Two `multiplyUnsafe` calls | | | | (R + kA - SB) times cofactor is the identity | `NO/abstract/edwards.ts:995-1012` |

crrl's Lagrange step in detail (`CR/ed448.rs:995-1046`):

- `k.split_vartime()` returns signed c0 and c1 with k = c0 / c1 mod l and |c0|, |c1| at most about 1.075 x 2^223.
- Signs are moved into the points: P0 = -A or A, P1 = -R or R, and the generator scalar becomes plus or minus S times |c1|.
- The generator scalar is full width. Its wNAF is split at digit 225, the low part uses `PRECOMP_B` and the high part `PRECOMP_B225`.
- Trailing doublings are skipped because the final test is "low order" (`:1132-1133`).

Note 47, Table 47-4 measured this double multiplication at 98.5 microseconds on the M4 against 85.8 for crrl's own single variable-base multiplication.

Whether the check is cofactored:

| Implementation | Cofactored | Basis |
|---|---|---|
| libdecaf, OpenSSL | Yes, in effect. The decode isogeny kills the 4-torsion and the comparison is modulo the twist 2-torsion. Inferred from 4.3 and `decaf.tmpl.c:773`. OpenSSL's comment calls it "the standard (i.e. less-strict) verification formula" (`OS/eddsa.c:287`) | Inferred |
| crrl | Yes (`CR/ed448.rs:63-64`, `:1003-1015`) | Stated |
| noble | Yes (`NO/abstract/edwards.ts:1009-1012`) | Stated |
| curve448-lean | `verify` yes, `verify_strict` no | Stated |
| Botan | No | Stated |
| RustCrypto, old cx448 | No, and torsion is rejected at decode | Stated |
| circl, hp-ecc-vec | Neither. They compare the encoding of [S]B - [k]A0 with the bytes of R, where A0 is A without its torsion component | Stated for the code path, inferred for the torsion claim |

## 8. X448

### 8.1 Ladder

Every implementation except RustCrypto and old cx448 uses 5 M + 4 S + 1 c per step and 448 steps.

libdecaf and OpenSSL step (`LD/per_curve/decaf.tmpl.c:1276-1310`, `OS/curve448.c:395-438`):

1. A = x2 + z2, B = x2 - z2, D = x3 - z3, C = x3 + z3, all unreduced.
2. DA = A D, CB = B C.
3. z3 = x1 (DA - CB)^2, x3 = (DA + CB)^2.
4. AA = A^2, BB = B^2, x2 = AA BB, E = AA - BB.
5. z2 = E (AA + 39081 E), with the constant applied by `gf_mulw(t1, t2, -EDWARDS_D)`.

| Implementation | Step cost | Constant | Swap | Final inversion | Ref |
|---|---|---|---|---|---|
| libdecaf, OpenSSL | 5 M + 4 S + 1 c | 39081 with AA | Mask swap of (x2, x3) and (z2, z3), accumulated as `swap ^= k_t`, final swap after the loop | Fermat | above, `:1313-1316` |
| crrl | 5 M + 4 S + 1 c | 39081 | XOR-accumulated `cswap` | Binary GCD division | `CR/x448.rs:63-87` |
| rfc7748_precomputed | 5 M + 4 S + 1 c | 39082 with BB | XOR mask, applied after DA and CB | Fermat | `RP/src/x448_x64.c:93-133` |
| circl | 5 M + 4 S + 1 c | 39082 with BB | cmov | Fermat | `CI/dh/x448/curve_generic.go:35-56`, `CI/dh/x448/curve.go:52-68` |
| Botan | 5 M + 4 S + 1 c | 39081 | Mask swap | Fermat | `BO/x448/x448_internal.cpp:58-95` |
| hp-ecc-vec | 3 two-way M + 2 two-way S + 8 `vpmuludq` for the constant | 39081 with AA | `vpermd` permutation by default | Fermat in 1w | `HP/src/ladder448.c:124-248`, `HP/include/faz_ecdh_avx2.h:60` |
| curve448-lean | 5 M + 4 S + 1 c | 39081 | XOR accumulated, final swap present | Fermat | `LE/src/montgomery.rs:64-119` |
| RustCrypto, old cx448 | 6 M + 4 S | Full multiplication by 39082 | `conditional_swap` from an array of 448 `bool`. No final swap after the loop | safegcd, or generic `pow` in old cx448 | `RC/montgomery.rs:98-108`, `:172-208` |

### 8.2 Clamping, inputs, outputs

| Implementation | Clamp | Non-canonical u | Low-order input | All-zero output | Ref |
|---|---|---|---|---|---|
| libdecaf | Inside the loop: byte 0 masked with `-COFACTOR`, bit 447 forced to 1 | `gf_deserialize` result ignored. The limbs are used unreduced | No check | Returns failure, output still written | `LD/per_curve/decaf.tmpl.c:1267`, `:1277-1281`, `:1317-1328` |
| OpenSSL | Same | Same (`(void)gf_deserialize(x1, base, 1, 0)`) | No check | `ossl_x448` returns 0 | `OS/curve448.c:389`, `:399-403`, `:446-456`, `:730-735` |
| crrl | Byte 0 and 252, byte 55 or 128 | Reduced and accepted | No check | No check | `CR/x448.rs:49-54`, `:17-19` |
| rfc7748_precomputed | In place in the caller's key buffer, restored afterwards | Raw words, accepted | No check | No check, no return value | `RP/src/x448_x64.c:78-83`, `:134-135` |
| circl | Standard | Reduced by `Modp` and accepted | Constant-time compare against 0, 1, p - 1 after reduction. `Shared` returns false but still writes the output | Not tested | `CI/dh/x448/key.go:15-30`, `CI/dh/x448/curve.go:76-104` |
| Botan | Standard | Loaded unreduced, accepted | `check_key` multiplies by 2^447 | Throws `Invalid_Argument` | `BO/x448/x448_internal.cpp:36-59`, `BO/x448/x448.cpp:85-94`, `:199-201` |
| hp-ecc-vec | On a copy, copy wiped | Raw bits, accepted | No check | No check, always returns 0 | `HP/src/ladder448.c:258-297` |
| curve448-lean | Standard | Reduced and accepted | No check | `diffie_hellman` rejects in constant time. Raw `x448` does not | `LE/src/montgomery.rs:93-96`, `:176-179` |
| RustCrypto | Standard | Reduced and accepted | Byte-exact compare against the canonical encodings of 0, 1, p - 1, in `PublicKey::from_bytes` only | No check | `RC/montgomery.rs:139-141`, `RX/lib.rs:43-49`, `:116-121` |
| noble | Standard | Reduced and accepted | Throws for 0, 1, p - 1 | Throws | `NO/abstract/montgomery.ts:287-339` |

For p448 no bit of the u-coordinate is masked, since 448 is a multiple of 8 (`LD/per_curve/decaf.tmpl.c:1261-1266`).

### 8.3 Key generation

| Implementation | Path | Ref |
|---|---|---|
| libdecaf, OpenSSL | Clamp, reduce mod l, halve once mod l, comb multiplication on the twist, u = (Y/X)^2 | `LD/per_curve/decaf.tmpl.c:1375-1418`, `OS/curve448.c:459-498` |
| crrl | Clamp, reduce mod l, `mulgen` on Ed448, u = (Y/X)^2 with no scalar adjustment. Division by zero gives u = 0 for the neutral | `CR/x448.rs:95-109`, `CR/ed448.rs:661-664` |
| Botan | Ed448 base multiplication, u = (Y/X)^2 | `BO/x448/x448_internal.cpp:43-54` |
| hp-ecc-vec | Ed448 fixed-base routine (with its 1/4 factor), u = (y/x)^2 | `HP/src/ladder448.c:299-345` |
| noble | Ed448 BASE, u = Y^2 / X^2 | `NO/ed448.ts:292-302` |
| rfc7748_precomputed | Right-to-left ladder with a table of 446 field elements (24,976 bytes) holding (u+1)/(u-1) for 2^k G. 446 steps of 3 M + 2 S, then 2 doublings of 2 M + 2 S + 1 c | `RP/src/x448_x64.c:138-240`, `RP/include/table_ladder_x448.h:38` |
| circl | Same right-to-left ladder, table of 448 entries (25,088 bytes) | `CI/dh/x448/curve.go:10-48`, `CI/dh/x448/table.go:5-10` |
| curve448-lean, RustCrypto, old cx448 | The ordinary ladder with u = 5 | `LE/src/montgomery.rs:123` |

The two different scalar adjustments are consistent: (Y/X)^2 from Ed448 needs none (crrl, Botan, noble), and from the twist it needs one halving (libdecaf). Why the Ed448 map needs none is not explained in crrl's source. The reader inferred it from crrl's test `x448_basepoint` (`CR/x448.rs:140-151`).

## 9. Ed448 (RFC 8032)

### 9.1 Hashing, dom4, clamping

| Implementation | dom4 | Clamp | Secret scalar | Ref |
|---|---|---|---|---|
| libdecaf | "SigEd448", then a flag byte computed as `2 + word_is_zero(prehashed) + word_is_zero(for_prehash)` with masks of -1 (0 for pure, 1 for prehashed), then the context length byte, then the context | Byte 0 masked with -4, byte 56 zero, bit 7 of byte 55 set | `scalar_decode_long` of 57 bytes (reduced mod l) | `LD/per_curve/eddsa.tmpl.c:32-72`, `:102-111` |
| OpenSSL | Same bytes, flag as `2 - (prehashed == 0) - (for_prehash == 0)`. Context length is `size_t` and is rejected above 255 | Same | Same | `OS/eddsa.c:50-90`, `:118-121` |
| crrl | Same | Same | Reduced mod l and stored | `CR/ed448.rs:1458-1504` |
| circl | Same | Same | | `CI/sign/ed448/ed448.go:390-417` |
| hp-ecc-vec | Same | Same | | `HP/src/sign448.c:119-121`, `:153-169` |
| curve448-lean | Same | Same | Reduced mod l | `LE/src/ed448.rs:203-213`, `:302-308` |
| RustCrypto | Same | Same | `rem_vartime` | `RC/sign/expanded.rs:60` |

All hash with SHAKE256 and take 114 bytes.

### 9.2 Signing

| Implementation | R | Public key used in the challenge | Ref |
|---|---|---|---|
| libdecaf | nonce / 4 mod l on the comb, then encode with ratio 4 | `decaf_ed448_sign` re-derives the key and aborts on mismatch. The keypair API uses the stored key. The separate-key API is deprecated in `HISTORY.txt` | `LD/per_curve/eddsa.tmpl.c:177-191`, `:229-235`, `LD/../HISTORY.txt:30-31` |
| OpenSSL | Same | Caller-supplied, not checked | `OS/eddsa.c:227-233`, `:244-246` |
| crrl | `mulgen(r)` on Ed448 | Stored encoded key | `CR/ed448.rs:1558-1597` |
| circl | `ScalarBaseMult(r)` (1/4, comb, isogeny) | Stored public half of the 114-byte private key | `CI/sign/ed448/ed448.go:247-257` |
| hp-ecc-vec | Fixed base with 1/4 | Caller-supplied | `HP/src/sign448.c:194` |
| noble | Throws if r is 0 mod l | | `NO/abstract/edwards.ts:938` |

All compute S = r + k s mod l.

### 9.3 Point decoding in libdecaf and OpenSSL (read directly)

`point_decode_like_eddsa_and_mul_by_ratio` (`LD/per_curve/decaf.tmpl.c:1149-1251`, `OS/curve448.c:320-377`):

1. Copy the 57 bytes. `low` = bit 7 of byte 56. Clear that bit.
2. `gf_deserialize` on the first 56 bytes: success requires y < p.
3. Success also requires byte 56 to be zero after clearing bit 7 (`decaf.tmpl.c:1160-1162`, `curve448.c:335`).
4. num = 1 - y^2, denom = 1 - d y^2. `gf_isr(num * denom)` must succeed.
5. x = isr * num. Negate x if its low bit differs from `low`.
6. Apply the isogeny of 4.3.

Consequence of step 4 (derived here, not stated in the source): for y = 1 and y = p - 1 the product is zero, `gf_isr` returns false, and decoding fails. So libdecaf and OpenSSL reject the identity (0, 1) and the order-2 point (0, -1) with either sign bit. The points (1, 0) and (-1, 0) of order 4 decode successfully (y = 0 gives num = denom = 1) and map to the twist identity.

There is no separate test for "x = 0 with the sign bit set". It is covered only because x = 0 never decodes.

### 9.4 Decoding S

| Implementation | Rule | Ref |
|---|---|---|
| libdecaf | `scalar_decode` on bytes 57..112 must report canonical. Byte 113 must be zero. This check was added in v1.0.1 after eprint 2020/1244 | `LD/per_curve/eddsa.tmpl.c:359-373`, `LD/../HISTORY.txt:35-47` |
| OpenSSL | Byte-wise comparison of all 57 bytes against l, variable time, before any decoding. Then `scalar_decode_long` of 57 bytes | `OS/eddsa.c:316-339`, `:374-376` |
| crrl | Byte 113 zero, `decode_ct` on 56 bytes below l | `CR/ed448.rs:1686`, `:1694-1697` |
| circl | S < l and byte 56 zero | `CI/sign/ed448/ed448.go:398-405` |
| Botan | S reduced | `BO/ed448/ed448_internal.cpp:144-163` |
| curve448-lean | Rejects S >= l, byte 113 must be zero | `LE/src/ed448.rs:265-269` |
| RustCrypto | Rejects S >= l and also S = 0. `from_canonical_bytes` itself uses OR where AND is needed (`bytes[56] == 0 | (bytes[55] >> 6) == 0`). Verification masks the defect with its own check | `RC/edwards/scalar.rs:34`, `RC/sign/verifying_key.rs:295`, `:307` |
| hp-ecc-vec | No range check. S is reduced mod l. Byte 113 is never read | `HP/src/edwards448.c:101` |
| noble | Rejects S >= l in both modes | `NO/abstract/edwards.ts:995-997` |

### 9.5 Acceptance table

"Accept" means the input passes that check. The equation must still hold. Entries marked (d) were derived from the code path and not from a test.

| Case | libdecaf | OpenSSL | crrl | circl | hp-ecc-vec | Botan | curve448-lean `verify` | curve448-lean `verify_strict` | RustCrypto | old cx448 | noble default | noble `zip215` |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| y >= p in A | Reject | Reject | Reject | Reject | Accept | Reject | Reject | Reject | Accept | Accept | Reject | Accept |
| y >= p in R | Reject | Reject | Reject | Reject (byte compare) | Reject (byte compare) | Reject | Reject | Reject | Accept | Accept | Reject | Accept |
| Bits 0..6 of byte 56 set | Reject | Reject | Reject | Reject | Ignored in A | Not reported | Reject | Reject | Ignored | Ignored | Not reported | Not reported |
| x = 0 with sign bit 1 | Reject (d), since y = 1 or -1 never decodes | Reject (d) | Reject | Reject | Accept | Reject | Reject | Reject | Reject by other checks | Same as RustCrypto | Reject | Accept |
| S >= l | Reject | Reject | Reject | Reject | Accept | Reject | Reject | Reject | Reject | Reject | Reject | Reject |
| S = 0 | Accept | Accept | Accept | Not reported | Not reported | Not reported | Not reported | Not reported | Reject | Not reported | Not reported | Not reported |
| A = identity | Reject (d) | Reject (d) | Accept | Accept | No check | Reject at key load | Accept | Reject | Reject | Reject | Reject | Accept |
| A of order 2, (0, -1) | Reject (d) | Reject (d) | Accept | Accept | No check | Reject at key load | Accept | Reject | Reject | Reject | Reject | Accept |
| A of order 4, (1, 0) or (-1, 0) | Accept (d) | Accept (d) | Accept | Accept | No check | Reject at key load | Accept | Reject | Reject | Reject | Reject | Accept |
| A with a torsion component | Accept (d), cofactored | Accept (d) | Accept | Accept, torsion ignored | Accept, torsion ignored (d) | Reject at key load | Accept | Reject | Reject | Reject | Accept | Accept |
| R of small order | Order 4 accept (d), identity and order 2 reject (d) | Same | Accept | Only the identity can match (d) | By byte compare | Accept if the exact equation holds | Accept | Exact equation | Reject | Reject | Accept | Accept |
| Context longer than 255 | Not expressible, `uint8_t` length | Fail | Panic (`assert!`) | Verify false, sign panics | Error code | No context support | Error | No context variant | Error | Verify truncates the length to 8 bits with no check | Throws | Throws |
| Ed448ph | Yes | Yes, caller supplies the hash | Yes | Yes | Yes | Yes, also a custom hash | Yes | No | Yes | Yes | Yes | Yes |

References for the columns: libdecaf `LD/per_curve/eddsa.tmpl.c:326-388` and 9.3. OpenSSL `OS/eddsa.c:303-383`. crrl `CR/ed448.rs:218-285`, `:1613-1717`. circl `CI/ecc/goldilocks/point.go:45-82`, `CI/sign/ed448/ed448.go:294-339`. hp-ecc-vec `HP/src/edwards448.c:780-874`, `HP/src/sign448.c:268-317`. Botan `BO/ed448_point.cpp:25-56`, `BO/ed448/ed448_internal.cpp:144-186`. curve448-lean `LE/src/edwards.rs:579-588`, `LE/src/ed448.rs:176-300`. RustCrypto `RC/edwards/affine.rs:497-523`, `RC/sign/verifying_key.rs:201-333`. old cx448 `OLD/sign/verifying_key.rs:316`, `OLD/curve/edwards/extended.rs:228-261`. noble `NO/abstract/edwards.ts:325`, `:424-436`, `:948-1012`.

Note 47, section 47.9 ran Wycheproof against RustCrypto: tcId 63, 64, 65 fail, which is the "bits 0..6 of byte 56" row.

## 10. Decaf448 and ristretto448 (RFC 9496)

| Implementation | Internal point | Generator | Encode | Decode checks | Equality | Ref |
|---|---|---|---|---|---|---|
| libdecaf | Twist extended | Decoded from `rist_base` at table generation | `deisogenize` then serialize. One `gf_isr`. Sign choices by `gf_lobit` (low bit) | s canonical, s nonzero unless `allow_identity`, low bit of s clear, `gf_isr` succeeds | X1 Y2 == X2 Y1 | `LD/per_curve/decaf.tmpl.c:145-180`, `:233-290`, `:772-796`, `LD/generator/curve_data.py:58` |
| OpenSSL | Removed | | | | | `OS/point_448.h` |
| crrl | Ed448 projective, wrapped | 2B + N with N = (0, -1). Generator multiplications double the scalar | Rebuilds x0 = X Z, z0 = Z^2, t0 = X Y, one `sqrt_ratio_m1` | Canonical s, even low bit, square test | X1 Y2 == Y1 X2 | `CR/decaf448.rs:45-72`, `:198-303`, `:440-451` |
| curve448-lean | Ed448 projective | 2B. `mul_base` is `mul_base(s).double()` | RFC 9496 formulas | Canonical, non-negative, square | x1 y2 == y1 x2 | `LE/src/decaf.rs:50-95`, `:168`, `:214-234`, `:281-285` |
| noble | Ed448 extended | Literal for 2B | | 56 bytes, canonical, non-negative, validity check last | X1 Y2 == Y1 X2 | `NO/ed448.ts:505-626` |
| RustCrypto | Twist extended | Twist base point | | Canonical by re-encoding, non-negative, square, on curve | X1 Y2 == X2 Y1 | `RC/decaf/points.rs:29-145`, `:556-594` |
| old cx448 | Twist extended. Also a `ristretto` module whose `encode` and `decode` are `todo!()` and whose `equals` is not constant time | | | | | `OLD/ristretto/points.rs:55-76` |
| circl, Botan, hp-ecc-vec | Absent | | | | | |

Elligator and one-way maps:

| Implementation | Map | Ref |
|---|---|---|
| libdecaf | `point_from_hash_nonuniform` (56 bytes), `point_from_hash_uniform` (112 bytes, sum of two maps), and the inverse maps with a hint | `LD/per_curve/elligator.tmpl.c:28-95`, `:105-189` |
| crrl | `one_way_map` on 112 bytes, sum of two maps | `CR/decaf448.rs:357-401` |
| curve448-lean | `from_uniform_bytes`, 2 x 56 bytes reduced mod p | `LE/src/decaf.rs:98-139` |
| noble | `calcElligatorDecafMap`, `deriveToCurve` on 112 bytes | `NO/ed448.ts:467-503`, `:684-695` |
| RustCrypto | `from_uniform_bytes`, libdecaf formula | `RC/decaf/points.rs:84-92`, `RC/field/element.rs:466-507` |
| old cx448 | RFC 9496 style formulas through `sqrt_ratio_i`, then `to_twisted` | `OLD/field/element.rs:355-387` |

Differences from RFC 9496 that the sources themselves state or that follow from the code:

- libdecaf changed its sign convention in 2017 from the high bit to the low bit to match Ristretto (`LD/../HISTORY.txt:52-76`). Encodings from older libdecaf versions differ.
- libdecaf's `point_decode` takes an `allow_identity` flag and can reject s = 0 (`decaf.tmpl.c:248`). Whether RFC 9496 permits the identity was not checked against the RFC text.
- crrl cites draft-irtf-cfrg-ristretto255-decaf448-07, not the RFC (`CR/decaf448.rs:4`, `:22`).
- noble documents that its `hashToScalar` uses a 64-byte XOF output with a bias warning (`NO/ed448.ts:664-674`).
- In RustCrypto the conversions between `DecafPoint` and `EdwardsPoint` go through the isogeny and are not mutual inverses (`RC/decaf/points.rs:351-372`).
- The internal representative differs by implementation (twist point, 2B on Ed448, or 2B + N). Internal points are not interchangeable between designs even when the encodings agree.

## 11. Hash-to-curve (RFC 9380)

| Implementation | Suites | Map | Ref |
|---|---|---|---|
| RustCrypto | `edwards448_XOF:SHAKE256_ELL2_RO_` and `_NU_`, `decaf448_XOF:SHAKE256_D448MAP_RO_` and `_NU_`, with `ExpandMsgXof<Shake256>` | Elligator 2 on Curve448 with Z = -1 (one inversion, one Jacobi symbol, one square root), then the affine 4-isogeny with two inversions. L = 84 for Ed448, L = 56 for Decaf | `RC/lib.rs:123-164`, `RC/field/element.rs:76-91`, `:195-213`, `:441-462`, `RC/edwards/affine.rs:80-109` |
| old cx448 | Inherent `EdwardsPoint::hash` and `encode` | Elligator 2, isogeny, then two doublings. The trait impl `MapToCurve for FieldElement` omits the isogeny and disagrees with the inherent method. Decaf uses 84-byte field elements | `OLD/curve/edwards/extended.rs:752-796`, `OLD/field/element.rs:182-188` |
| noble | `edwards448_XOF:SHAKE256_ELL2_RO_` and `_NU_`, decaf `D448MAP_RO_` | Elligator 2 on Curve448, then the rational map. m = 1, k = 224 | `NO/ed448.ts:313-410`, `:657-663`, `NO/abstract/hash-to-curve.ts:522-528` |
| libdecaf, OpenSSL, crrl, circl, Botan, hp-ecc-vec, curve448-lean | Absent | | |

## 12. Constant-time discipline

### 12.1 How variable-time code is marked

| Implementation | Convention | Ref |
|---|---|---|
| libdecaf | Suffix `_non_secret`, with a warning in the header. `gf_mulw` is documented as variable time in the sign of its public constant | `LD/per_curve/point.tmpl.h:557-567`, `LD/include/field.h:55` |
| OpenSSL | Same names. Comment on the variable-time S comparison | `OS/curve448.c:637`, `OS/eddsa.c:326-331` |
| crrl | Suffix `_vartime`. The README states everything else is constant time. `set_mul_small(n)` on points branches on n without the suffix and is documented as public only | `CR/ed448.rs:421-448`, `CR/../README.md:234-238` |
| curve448-lean | Prefix `vartime_` | `LE/src/edwards.rs:293` |
| Botan | Suffix `_vartime`, plus `CT::poison` and `CT::unpoison` around secret paths | `BO/ed448/ed448.cpp:120-143`, `BO/x448/x448.cpp:71-73` |
| noble | `multiplyUnsafe` | `NO/abstract/edwards.ts:577-583` |
| circl | Doc comments only | `CI/ecc/goldilocks/curve.go:80` |
| RustCrypto | None. `mul_vartime` forwards to the constant-time routine | `RC/edwards/extended.rs:743-748` |

### 12.2 Lookups, conditional moves, zeroization

| Implementation | Table lookup | Conditional move | Zeroization | Ref |
|---|---|---|---|---|
| libdecaf | Full scan with a wide-register mask from `br_is_zero(idx - j)` | Wide-register XOR swap and select | `decaf_bzero` on every scalar, table and temporary, also in the non-secret routine | `LD/include/constant_time.h:135-170`, `LD/per_curve/decaf.tmpl.c:584-587`, `:1604-1606` |
| OpenSSL | `constant_time_lookup` (not in checkout) | Per-limb `constant_time_select_64` | `OPENSSL_cleanse` | `OS/field.h:225-263`, `OS/curve448.c:269-270` |
| crrl | Full scan with `set_cond` | XOR masks | None, by stated policy. `PrivateKey` derives `Debug` | `CR/ed448.rs:694-718`, `:1438-1444`, `CR/../README.md:240-245` |
| curve448-lean | Full scan with `ct_eq` and `conditional_assign` | `subtle` | `Zeroizing` on scalar bytes, hashes, the nonce, tables | `LE/src/edwards.rs:72-82`, `:254` |
| circl | cmov scan | Masks in Go, `CMOVQNE` in asm | None | `CI/ecc/goldilocks/twist_basemult.go:55-61` |
| hp-ecc-vec | Vector equality masks, full scan | Masks or `vpermd` | None in signing. `spc_memset` in X448 only | `HP/src/edwards448.c:194-293`, `HP/src/ladder448.c:285` |
| Botan | Constant-time scan | `CT::Mask` | `secure_vector` for keys | `BO/ed448_point.cpp:346-356` |
| RustCrypto | `ct_eq` scan | `subtle`, `cmov` | `ExpandedSecretKey` on drop | `RC/sign/expanded.rs:23-35` |

### 12.3 Secret-dependent branches or indices found

Reported conservatively. "Found" means visible in the source text. Compiler output was not examined for any implementation.

| Implementation | Place | What | Ref |
|---|---|---|---|
| circl | `if k.IsZero()` in fixed-base and variable-base multiplication | Branch on the secret scalar being zero | `CI/ecc/goldilocks/twist.go:59`, `CI/ecc/goldilocks/twist_basemult.go:28` |
| circl | `Scalar.IsZero`, `fp.IsZero` | Go array `==`, not constant time | `CI/ecc/goldilocks/scalar.go:203`, `CI/math/fp448/fp.go:43` |
| old cx448 | `scalar_mod_four` | `(s_mod_four == k) as u8` on secret-derived data. A comparison to a `bool`, which a compiler may or may not turn into a branch | `OLD/curve/edwards/extended.rs:587-590` |
| old cx448 | `ristretto::equals` | Not constant time | `OLD/ristretto/points.rs:55-59` |
| RustCrypto, old cx448 | `Scalar::bits` | Secret bits expanded to an array of 448 `bool` | `RC/field/scalar.rs:712-727` |
| RustCrypto | `rem_vartime`, `rem_wide_vartime` on the secret scalar, the nonce and r + k s | Named variable time. See note 47, section 47.10 | `RC/field/scalar.rs:657-667`, `:814-817` |
| Botan | Assert on a secret-derived value without unpoisoning | Debug assertion | `BO/curve448_scalar.cpp:133` |
| rfc7748_precomputed | The private key buffer is written (clamped in place) during the call and restored | Not a timing leak. A data race hazard for shared keys | `RP/src/x448_x64.c:78-80`, `:134-135` |
| libdecaf | `decaf_ed448_sign` | `abort()` if the supplied public key does not match the private key | `LD/per_curve/eddsa.tmpl.c:231-233` |
| libdecaf, OpenSSL | Secret paths read here: comb, fixed window, ladder, `scalar_halve`, `sc_montmul`, `gf_isr` | No secret-dependent branch or index seen. Loop bounds and the `before_double` flags depend only on public counters | 5.1, 6, 8.1 |
| crrl, curve448-lean, hp-ecc-vec | Secret paths read by the delegated readers | None reported | |

libdecaf ships a Valgrind-based check: `test/test_ct.cxx` marks inputs undefined and runs arithmetic, Elligator, scalar multiplication, X448 and the protocol code (`LD/../test/test_ct.cxx:37-114`). curve448-lean ships `scripts/audit-ct.sh` (disassembly scan for `div` and conditional jumps) and `scripts/audit-ctgrind.sh`. Neither was run.

Not checked anywhere in this study: SHA-3 code, the early-terminating-multiplier question for saturated limbs, and whether `u128` multiplication is constant time on each target.

## 13. Tests and vectors that could be reused

| Source | Files | Content | Format | Licence |
|---|---|---|---|---|
| libdecaf | `LD/../test/vectors.inc.cxx` | RFC 7748 X448 explicit vectors and the 1, 1,000, 1,000,000 iteration results (`:59-132`). RFC 8032 Ed448 vectors (from `:172`) | C++ arrays | MIT |
| libdecaf | `LD/../test/ristretto_vectors.inc.cxx` | 16 base multiples for each group. The Ristretto set is "copy-pasted from Dalek" | C++ arrays | MIT |
| libdecaf | `LD/../test/test_decaf.cxx`, `test_ct.cxx`, `test_decaf.sage` | Randomized arithmetic, Elligator round trips, EdDSA, the Valgrind test, a Sage model | Code | MIT |
| OpenSSL | None in the checkout | | | |
| crrl | In-file tests | Field operations against `num_bigint` (`CR/backend/w64/gf448.rs:2155-2349`). 6 RFC 8032 vectors (`CR/ed448.rs:2968-3022`). The four low-order encodings (`:2884-2917`). Decaf draft-07 vectors: 16 multiples, 21 invalid encodings, 7 map vectors (`CR/decaf448.rs:830-947`). RFC 7748 iteration 1 and 1,000 (`CR/x448.rs:120-137`) | Rust hex strings | MIT |
| fiat-crypto | None | | | |
| hp-ecc-vec | `HP/tests/vectors.c:431` onward, `HP/tests/test_ecdh.c`, `HP/tests/test_fp.c` | 11 Ed448 vectors including Ed448ph, X448 iterations | C structs | See 14 |
| rfc7748_precomputed | `RP/tests/test_x448.cpp`, `RP/fuzz/` | RFC 7748 vectors, libFuzzer targets for add, sub, mul, sqr, red, inv, a24 against GMP | C++ | BSD-3-Clause |
| circl | `CI/dh/x448/testdata/`, `CI/sign/ed448/testdata/` | `rfc7748_kat_test.json.gz`, `rfc7748_times_test.json.gz`, `wycheproof_v1_x448_test.json.gz`, `wycheproof_Ed448.json.gz` | Gzipped JSON | BSD-3-Clause for circl. Wycheproof is Apache-2.0 upstream (not checked in the checkout) |
| circl | `CI/math/fp448/edgecases_test.go`, `fuzzer.go` | Reduction edge cases, go-fuzz target | Go | BSD-3-Clause |
| Botan | Not in the checkout | | | |
| noble | `NO/../test/ed448.test.ts`, `rfc9496-ristretto-decaf.test.ts`, `rfc9380-hash-to-curve.test.ts`, `test/vectors/ed448/ed448_test_OLD.json` | RFC 8032, RFC 9496, RFC 9380 cases. The ACVP and Wycheproof v1 files are missing from the checkout | TypeScript, JSON | MIT |
| curve448-lean | `LE/tests/x448_tests.rs`, `ed448_tests.rs`, `decaf_tests.rs`, `openssl_differential.rs` | RFC 7748, RFC 8032 including Ed448ph, RFC 9496 B.1 to B.3, strict against cofactored cases, a differential test that needs the `openssl` CLI | Rust inline hex | Unlicense |
| RustCrypto | Inline unit tests | RFC 7748, RFC 9380, libdecaf Decaf vectors without a pinned origin | Rust | Apache-2.0 or MIT |

Note 47, section 47.9 already vendored the two Wycheproof files with a commit and checksums. Those remain the best external vectors.

## 14. Licences

| Source | Licence | Evidence | What a port requires |
|---|---|---|---|
| libdecaf | MIT, Copyright 2014-2017 Cryptography Research, Inc. Python bindings BSD. "Certain sections" public domain or CC0 | `LD/../LICENSE.txt` | Keep the copyright and permission notice |
| OpenSSL curve448 | Apache-2.0, Copyright OpenSSL Project and Cryptography Research. "Originally written by Mike Hamburg" | `OS/curve448.c:1-11`, `research/refs/openssl/LICENSE.txt` | Apache-2.0 terms: notice, statement of changes, NOTICE handling |
| crrl | MIT, Copyright 2022 Thomas Pornin | `research/refs/crrl/LICENSE` | Keep the notice |
| fiat-crypto | MIT or Apache-2.0 or BSD-1-Clause, at the user's option | `FI/COPYRIGHT`, `FI/fiat-rust/Cargo.toml` | Keep the copyright notice and one licence text. `fiat-amd64/` has no licence file of its own |
| hp-ecc-vec | Conflict. `LICENSE.txt` and the README say BSD-3-Clause. 36 files under `src/` and `include/`, including every Curve448 source and both tables, carry an LGPL-3.0-or-later header | `HP/LICENSE.txt:1-4`, `HP/README.md:75-77`, `HP/src/edwards448.c:1-17` | Do not port code or table values until the author clarifies. Reimplementing the technique from the published paper avoids the question |
| rfc7748_precomputed | BSD-3-Clause, 2017 Armando Faz, University of Campinas, in each file header | `RP/LICENSE` | Keep the notice, no endorsement |
| circl | BSD-3-Clause, Cloudflare 2019. The amd64 field code says it was imported from rfc7748_precomputed | `CI/LICENSE`, `CI/math/fp448/fp_amd64.h:1` | Keep both notices |
| Botan | BSD-2-Clause | `research/refs/botan/license.txt` | Keep the notice and disclaimer |
| noble-curves | MIT | `research/refs/noble-curves/LICENSE` | Keep the notice |
| curve448-lean | Unlicense | `LE/UNLICENSE`, `LE/Cargo.toml:6` | Nothing |
| RustCrypto | Apache-2.0 or MIT. `montgomery.rs` carries a curve25519-dalek header. `sign/verifying_key.rs` says code is borrowed from crrl | `RC/../Cargo.toml:10`, `RC/montgomery.rs:1-9`, `RC/sign/verifying_key.rs:1-2` | Keep those notices |
| old cx448 | `Cargo.toml` says BSD-3-Clause. No LICENSE file exists in the repository at `58785c9` or in the working tree | `cx448/Cargo.toml:8` | The new crate should add the licence file. Its README credits crate-crypto/x448 and RustCrypto PR 1121 |

Compatibility with a BSD-3-Clause crate: MIT, BSD, Unlicense and the fiat triple can be included with their notices. Apache-2.0 code (OpenSSL) can be combined, but the combined work then carries Apache-2.0 obligations for those parts. The libdecaf originals are MIT and contain the same algorithms as the OpenSSL files, so porting from libdecaf avoids the Apache-2.0 terms.

## 15. Best known per layer

Operation counts, not benchmarks, unless a table of note 47 is cited.

| Layer | Best technique found | Where | Why |
|---|---|---|---|
| Field multiplication, 64-bit unsaturated | 8 x 56 with one Karatsuba level on 2^448 = 2^224 + 1 | `LD/p448/arch_ref64/f_impl.c:7-166` | 48 limb products against 64 distinct products for fiat's schoolbook. Note 47, Table 47-3: OpenSSL 50.0 ns against fiat 69.7 ns on the EPYC, but fiat is faster on the M4 (16.7 against 18.4 ns) |
| Field squaring, 64-bit unsaturated | Dedicated Karatsuba squaring | `LD/p448/arch_ref64/f_impl.c:192-301` | 30 limb products against 36 for fiat's schoolbook squaring. Note 47, Table 47-3 has fiat faster on two of three machines, so the count does not decide this alone |
| Field multiplication, saturated | 7 x 64 schoolbook with the two-step fold | `CR/backend/w64/gf448.rs:582-660` | 49 products, 28 for squaring. Portable Rust. Within 10% of Karatsuba on x86 (note 47, Table 47-3) |
| Field, verified | fiat-crypto tight and loose 8 x 56 | `FI/fiat-rust/src/p448_solinas_64.rs` | Only implementation with machine-checked bounds for every routine |
| Lazy addition | Unreduced add, biased sub, reduction decided by a headroom constant | `LD/include/field.h:39-53`, `LD/p448/arch_x86_64/f_impl.h:5-53` | 8 limb additions per add, no carry chain. fiat's contract gives the same with a proof but allows only one lazy step |
| Small-constant multiplication | Two 4-limb chains with a golden-ratio fold | `LD/p448/arch_ref64/f_impl.c:168-190` | 8 products |
| Inversion, Fermat | x^((p-3)/4) core shared with the square root | `LD/p448/f_arithmetic.c:13-46` | 445 S + 12 M, one chain serves inversion, square root and inverse square root |
| Inversion, fastest | Constant-time binary GCD with 31-step inner loops | `CR/backend/w64/gf448.rs:1263-1422` | Note 47, Table 47-3: 2.7 microseconds against 11.5 for a Fermat chain on a slower field. With 12 ns squarings a Fermat chain is about 5.4 microseconds (estimate) |
| Square root with ratio | u (u v)^((p-3)/4) with one check | `CR/decaf448.rs:144-189`, `LE/src/field.rs:356-360` | One exponentiation for decode. circl's variant costs 4 more multiplications |
| Scalar multiplication mod l | Montgomery form with dedicated squaring, or two folds by c = 2^446 - l | `CR/backend/w64/gfgen.rs:263-370`, `LE/src/scalar.rs:264-311` | libdecaf pays two Montgomery multiplications per product. The folding variant needs no Montgomery constants and is proved in curve448-lean |
| Wide reduction | Fold above 2^448 by 4c twice, then at bit 446 by c | `LE/src/scalar.rs:281-311` | No multiplication by R^2. crrl needs three Montgomery multiplications, libdecaf six |
| Point doubling | Twist extended, T computed only when needed | `LD/per_curve/decaf.tmpl.c:356-378` | 4 S + 3 M. The untwisted projective doubling is 3 M + 4 S, the same count, but its addition is 10 M + 1 S |
| Point addition | Twist, affine Niels operand, T skipped before a doubling | `LD/per_curve/decaf.tmpl.c:438-458` | 6 M or 7 M against 9 M + 1 S + 1 c for crrl's mixed addition on Ed448 |
| Fixed base | Signed all-odd comb 5 x 5 x 18 with affine Niels on the twist | `LD/per_curve/decaf.tmpl.c:982-1027` | About 675 M + 68 S against about 1011 M + 369 S for crrl and 1089 M + 220 S for curve448-lean (computed in 5.2). Note 47, Table 47-1 on the M4: OpenSSL signs in 23.4 microseconds against 35.2 for crrl. On x86 OpenSSL loses through its lookup, not through the algorithm (note 47, section 47.4) |
| Fixed base, fewest doublings | Botan's 30 rows of 16 entries | `BO/ed448_point.cpp:285-370` | 10 doublings and 90 additions, at the price of 80 KB built at run time |
| Table lookup | Full scan with word-wide masks | `CR/ed448.rs:753-777`, `LD/include/constant_time.h:135-170` | Avoids the byte-wise cost that note 47 measured in OpenSSL |
| Variable base, constant time | Signed 5-bit fixed windows with 16 projective Niels points on the twist | `LD/per_curve/decaf.tmpl.c:529-588` | 445 doublings at 4 S + 3 M and 89 additions at 7 or 8 M. crrl: 89 additions at 10 M + 1 S. RustCrypto: 452 doublings and 113 additions |
| Verification | Lagrange split to half-size scalars with a four-term Straus loop | `CR/ed448.rs:995-1136`, `CR/backend/w64/lagrange.rs:285-501` | About 225 doublings in place of about 446. Note 47, Table 47-1: crrl verifies in 217.6 microseconds on the EPYC against 248.1 for OpenSSL |
| Verification, simpler | Interleaved wNAF, width 5 fixed table and width 3 variable table, on the twist | `LD/per_curve/decaf.tmpl.c:1541-1610` | No lattice code. 7 M additions |
| X448 ladder | 5 M + 4 S + 1 c with unreduced additions | `LD/per_curve/decaf.tmpl.c:1276-1310` | One multiplication less than RustCrypto's step |
| X448 key generation | Edwards fixed base, then u = (Y/X)^2 | `LD/per_curve/decaf.tmpl.c:1375-1418`, `CR/x448.rs:95-109` | Note 47, Table 47-1: 3 to 7 times cheaper than the ladder. The precomputed-ladder variant needs 25 KB and is slower (note 47, section 47.11) |
| Ed448 decoding rules | y < p, byte 56 low bits zero, x = 0 with sign rejected, S < l with byte 113 zero | `CR/ed448.rs:218-285`, `LE/src/edwards.rs:579-588` | Passes the strict rows of 9.5 without relying on a side effect |
| Proof coverage | Functional correctness and panic freedom through Aeneas | `LE/verification/proofs/Curve448Core/SoundnessContract.lean` | See 15.1 |
| AVX2 | Four-way 16 x 28 field with packed point formulas | `HP/src/eltfp448_4w_redradix.c`, `HP/src/edwards448.c:495-598` | Note 47, Table 47-1. Licence unclear (14) |

### 15.1 What the curve448-lean proofs cover (delegated reader)

- Layout: `LE/verification/math/` holds standalone specifications. `LE/verification/proofs/Curve448Core/` holds the Aeneas output (`Types.lean`, `Funs.lean`, checked in), hand-written models of `subtle` and `zeroize` (`TypesExternal.lean`, `FunsExternal.lean`), the proof files, and `SoundnessContract.lean` with the top-level statements.
- A word-match search over all `.lean` files found no `sorry`, `admit`, `native_decide`, `axiom` or `opaque`. `scripts/verify-aeneas.sh:66-70` enforces this.
- Proved, as statements of the form "the function returns ok, the result satisfies the invariant, and it equals the mathematical model": field operations mod p under the limb invariant (`SoundnessContract.lean:94-176`), scalar operations including the wide reductions (`:186-232`), the X448 ladder against an RFC 7748 model (`:287-320`), Edwards addition, doubling, all scalar multiplications and decompression (`:399-452`), Decaf (`:463-535`), SHAKE256 against a FIPS 202 model (`:542-568`), and Ed448 verification as an equivalence with an explicit equation predicate plus sign-then-verify completeness (`:577-892`).
- Limits: the theorem that equates the ladder with Montgomery scalar multiplication assumes u is on the main curve. The twist is not covered (`:290-292`).
- Trusted and not proved (`LE/VERIFICATION.md:40-48`): rustc and LLVM, Charon, Aeneas and its standard-library models, the `subtle` and `zeroize` models including the assumption that a `Choice` is 0 or 1, real memory erasure, the group order of the curve as an external fact, and all timing behaviour. There is no cryptographic security statement and no third-party audit.
- Only the statements were read. The proof bodies were not.

## 16. Disagreements and traps

### 16.1 Material disagreements between implementations

| Topic | Positions | Consequence for the rewrite |
|---|---|---|
| Verification equation | Cofactored: libdecaf, OpenSSL (inferred), crrl, noble, curve448-lean `verify`. Cofactorless: Botan, RustCrypto, old cx448, curve448-lean `verify_strict`. Neither: circl and hp-ecc-vec compare an encoding with the bytes of R after dropping the torsion of A | Choose one and write it down. The byte-compare designs accept a different set of signatures than either RFC equation |
| Small-order and mixed-order A | Accepted by crrl, circl, curve448-lean `verify`, noble with `zip215`. Rejected by Botan, RustCrypto, old cx448, `verify_strict`. libdecaf and OpenSSL reject identity and order 2 but accept order 4 and mixed order (derived, 9.3) | The libdecaf behaviour is an accident of `gf_isr(0)`. Do not copy it without deciding it |
| x = 0 with the sign bit set | Explicit rejection: crrl, circl, Botan, curve448-lean, noble default. No explicit rule: libdecaf, OpenSSL, RustCrypto, old cx448. Accepted: hp-ecc-vec, noble `zip215` | Implement the explicit check |
| Non-canonical y | Rejected everywhere except hp-ecc-vec (in A), RustCrypto, old cx448 and noble `zip215` | Reject |
| Low 7 bits of byte 56 | Ignored by RustCrypto, old cx448, hp-ecc-vec. This is Wycheproof tcId 63 to 65 (note 47, section 47.9) | Reject |
| S range | hp-ecc-vec accepts S >= l and never reads byte 113. RustCrypto also rejects S = 0, which no other implementation does | Reject S >= l and nonzero byte 113. Decide S = 0 explicitly |
| Division by 4 before the isogeny | Modular (libdecaf, OpenSSL, circl, hp-ecc-vec, RustCrypto) against floor with a fix-up (old cx448) against no isogeny (crrl, Botan, curve448-lean, noble) | Modular division is correct only for points in the prime-order subgroup. See 16.2 |
| X448 all-zero output | Checked by libdecaf, OpenSSL, Botan, noble, curve448-lean `diffie_hellman`. Not checked by crrl, rfc7748_precomputed, hp-ecc-vec, circl (input blacklist only), RustCrypto, old cx448 | Check the output, in constant time, and still write it or not by an explicit decision |
| X448 low-order input | Blacklist after reduction (circl, noble), byte-exact blacklist that misses p and p + 1 (RustCrypto), none (others) | The output check covers every case. Note 47, section 47.9: Wycheproof tcId 70 and 71 |
| X448 non-canonical u | Reduced or used unreduced everywhere. Nobody rejects | Accept. Make sure the field code is correct for inputs in [p, 2^448) |
| X448 key generation scalar | Reduced mod l before the Edwards multiplication (libdecaf, crrl) | Valid only because the base point has prime order. The ladder itself must never reduce the scalar |
| a24 | 39081 paired with AA (libdecaf, OpenSSL, crrl, Botan, noble, hp-ecc-vec, curve448-lean). 39082 paired with BB (rfc7748_precomputed, circl, RustCrypto) | Both are correct. Mixing the constant of one with the formula of the other is wrong |
| Decaf generator representative | Twist base point (libdecaf, RustCrypto), 2B on Ed448 (curve448-lean, noble), 2B + N (crrl) | Encodings agree, internal points do not |
| Decaf sign convention | Low bit since libdecaf 1.0. High bit before (OpenSSL still carries `gf_hibit`) | Use the low bit. Old libdecaf vectors do not apply |
| Context longer than 255 bytes | Error, panic, truncation (old cx448 verify) or not expressible | Return an error in both sign and verify |
| Ed448 signing with a supplied public key | Trusted by OpenSSL, hp-ecc-vec, circl (stored half). Re-derived by libdecaf's deprecated entry point. libdecaf's history cites the ed25519-unsafe-libs issue (`LD/../HISTORY.txt:30-31`) | Sign from a keypair type that owns both halves |
| Scalar field routines that are not what their name says | RustCrypto `Reduce<U448>` leaves inputs in [2l, 2^448) unreduced (`RC/field/scalar.rs:486-492`). `Reduce<U896>` is not a reduction (`:500-506`). `from_canonical_bytes` uses OR (`RC/edwards/scalar.rs:34`). Old cx448 `halve` and `div_by_four` are shifts (`OLD/field/scalar.rs:687-689`, `:811-813`) | Do not carry these over. Test every reduction at l - 1, l, 2l, 2^446 and 2^448 - 1 |
| hp-ecc-vec scalar reduction | No final conditional subtraction, and the multiplier propagates the carry into three words only (`HP/src/edwards448.c:37-79`, `HP/src/bytestring.c:80-102`) | Not verified safe by the reader. Do not port |

OpenSSL against libdecaf, every difference found:

| Area | libdecaf | OpenSSL | Ref |
|---|---|---|---|
| Backends | `arch_32`, `arch_arm_32`, `arch_neon`, `arch_ref64`, `arch_x86_64` | `arch_32` and `arch_64` only, selected by 128-bit integer support | `OS/curve448utils.h:27-36` |
| 64-bit multiplication | Unrolled, loop form behind `I_HATE_UNROLLED_LOOPS` with the comment "like 80% slower" | The loop form | `LD/p448/arch_ref64/f_impl.c:23-53`, `OS/arch_64/f_impl64.c:39-61` |
| Select and swap | Generic memory routines over wide registers | Per-limb OpenSSL primitives | `LD/include/field.h:66-81`, `OS/field.h:225-263` |
| Serialization | `gf_serialize(serial, x)`, `gf_deserialize(x, serial, hi_nmask)` | Extra `with_hibit` argument and `gf_hibit`. With `with_hibit` zero the decoder also requires the high bit clear | `OS/f_generic.c:21-94` |
| Removed | | Decaf encode and decode, Elligator, `point_add`, `point_sub`, `point_scalarmul`, `point_double_scalarmul`, `point_dual_scalarmul`, `scalar_invert`, `precompute`, batch inversion, the Ed448 to X448 key conversions, all cofactor-8 branches | `OS/point_448.h`, `OS/curve448.c` |
| Tables | Generated at build time | Literal in `curve448_tables.c` | `OS/curve448_tables.c:16`, `:1141` |
| Comb loop | Signed index i from s - 1 down to 0 | Unsigned i from s down to 1 with `i - 1` | `LD/per_curve/decaf.tmpl.c:997-1004`, `OS/curve448.c:239-248` |
| wNAF recoding | Branch on the sign of delta | `current -= delta * (1 << pos)`, plus a portable count-trailing-zeros | `decaf.tmpl.c:1462-1466`, `OS/curve448.c:505-543`, `:592` |
| S check | `scalar_decode` result plus a zero check of byte 113 | Byte comparison against l first | `LD/per_curve/eddsa.tmpl.c:359-373`, `OS/eddsa.c:316-339` |
| `scalar_decode` return | `word_is_zero((decaf_word_t)accum)` | `word_is_zero((uint32_t)accum)`, a truncation to 32 bits | `LD/per_curve/scalar.tmpl.c:247`, `OS/scalar.c:154` |
| Signing | Re-derives or uses a keypair | Trusts the supplied public key | `eddsa.tmpl.c:229-235`, `OS/eddsa.c:166-172` |
| Context length | `uint8_t` | `size_t` with a check | `OS/eddsa.c:69-70`, `:413-414` |
| Prehash | Hash context object, 64-byte SHAKE output | The caller passes the prehash and a flag | `eddsa.tmpl.c:238-263`, `OS/eddsa.c:385-394` |
| Hash failures | Not possible | Every EVP call can fail and is checked | `OS/eddsa.c:23-48` |
| Wiping | `decaf_bzero` | `OPENSSL_cleanse` | |

### 16.2 Invariants that are easy to get wrong

1. **Limb bounds into the Karatsuba multiplier.** The multiplier forms `aa = a_lo + a_hi` and `bbb = b_lo + 2 b_hi` and sums 4 products per accumulator, with a signed combination `accum1 -= accum2`. With 56-bit limbs in 64-bit words and 128-bit accumulators, inputs of k times the limb size give terms of about 6 k^2 2^112 per product (derived here). The lazy formulas feed "6+e" operands into `gf_mul` (`LD/per_curve/decaf.tmpl.c:372`). The rewrite must state and test the largest operand that each multiplier accepts. libdecaf's `GF_HEADROOM 60` for `arch_x86_64` was not verified here.
2. **Subtraction inside Karatsuba.** `accum1 -= accum2` relies on unsigned wrap-around of the 128-bit accumulator being undone by later additions. curve448-lean instead relies on `sum[i] - low[i]` not underflowing (`LE/src/field.rs:170`). Either way the argument is part of the algorithm.
3. **Outputs of multiplication are not fully carried.** In libdecaf limbs 1 and 5 (or 0 and 4 for squaring) can exceed 56 bits by a small carry (`LD/p448/arch_ref64/f_impl.c:164-165`, `:299-300`). Any code that assumes limbs below 2^56 after a multiplication is wrong.
4. **The subtraction bias is 2p limb by limb, and limb 4 differs.** `co2 = co1 - 2` in limb 4 (`f_impl.c:18-20`). hp-ecc-vec spreads the same value differently over limbs 8 and 9 (`HP/src/eltfp448_4w_redradix.c:207-216`). A bias that is not a multiple of p changes the value.
5. **One lazy step only with fiat types.** `add`, `sub` and `opp` need tight inputs (`FI/fiat-rust/src/p448_solinas_64.rs:563-625`). The libdecaf formulas chain up to three lazy steps (`decaf.tmpl.c:365-372`), so they cannot be transcribed onto fiat types without extra carries.
6. **Canonical form is needed for parity, zero and equality.** Loose and saturated representations have two encodings for small values. crrl's `iszero` tests both 0 and p (`CR/backend/w64/gf448.rs:1702-1719`). The sign of x in Ed448 and the "negative" test in Decaf are the low bit of the canonical value.
7. **`gf_isr(0)` fails.** Inversion through it returns 0 for 0, and the point decoder rejects y = 1 and y = -1 because of it (9.3). A rewrite that changes the zero behaviour of the inverse square root changes which keys are accepted.
8. **The isogeny round trip is multiplication by 4, and each direction kills torsion.** Decoding through it is only sound for verification as a cofactored check. Multiplying an arbitrary point by a secret scalar through "s / 4 mod l, twist, back" gives [s]P only when P has no torsion component. RustCrypto has this defect in `scalar_mul` (`RC/edwards/extended.rs:359-367`). Old cx448 avoids it with floor(s/4) plus (s mod 4) P (`OLD/curve/edwards/extended.rs:559-568`).
9. **The libdecaf scalar adjustments.** Ed448 key and nonce: two modular halvings. X448 key: one modular halving after reduction mod l. Comb and window: add 2^450 - 1 mod l, then halve. These three are independent and stack. For a base multiplication in signing the scalar is halved three times in total (`LD/per_curve/eddsa.tmpl.c:181-188`, `decaf.tmpl.c:991-993`).
10. **The comb constant depends on the comb shape.** It is 2^(n t s) - 1 mod l. For the fixed window it is 2^(445 + w - (445 mod w)) - 1 mod l (`decaf.tmpl.c:49-53`). Both happen to be 2^450 - 1 for the shipped parameters. Changing the comb or the window width changes the constant.
11. **Affine Niels table entries are halved.** `pt_to_pniels` produces (Y-X, X+Y, 2 d' T, 2 Z) (`decaf.tmpl.c:404-412`). `batch_normalize_niels` then divides a, b and c by that stored z, which is 2 Z (`:880-905`, `:944-946`). A table entry is therefore ((y-x)/2, (y+x)/2, d' x y). `niels_to_pt` recovers y = b + a and x = b - a exactly (`:427-436`), and `add_niels_to_pt` uses Z1 where the projective formula uses 2 Z1 Z2 (`:452-453`), so every term of the mixed addition is the standard one divided by 2. This follows from the code and is not stated in a comment. A table generator that stores y - x, y + x and 2 d' x y unhalved produces wrong points without any failure signal. circl stores the unhalved form and doubles Z in its mixed addition instead (`CI/ecc/goldilocks/twistPoint.go:54-57`).
12. **Negating a Niels point** swaps a and b and negates c (`decaf.tmpl.c:395-402`).
13. **Sign of the isogeny.** hp-ecc-vec's decoder returns the negated image and its callers rely on it (`HP/src/edwards448.c:854-874`). libdecaf negates the challenge scalar instead (`LD/per_curve/eddsa.tmpl.c:356`). circl negates A before `CombinedMult` (`CI/sign/ed448/ed448.go:294-339`). Exactly one negation must be present.
14. **Ladder final swap.** RustCrypto and old cx448 omit it and are correct only for scalars with bit 0 clear (`RC/montgomery.rs:98-108`). Their one Montgomery test uses an even scalar (note 47, section 47.9).
15. **Ladder scalar width.** The ladder runs over all 448 bits of the clamped byte string. libdecaf applies the clamp per byte inside the loop (`decaf.tmpl.c:1277-1281`).
16. **X448 base map and the neutral.** u = (Y/X)^2 divides by zero for the neutral. crrl relies on x / 0 = 0 (`CR/x448.rs:105-106`), libdecaf on its inversion returning 0. A clamped scalar reduced mod l cannot be zero times the base in practice, but the code path exists.
17. **crrl digit range.** `recode_scalar` produces digits up to +16 and a top digit up to 2, so tables need 16 entries (`CR/ed448.rs:669-691`).
18. **crrl verification skips trailing doublings** and is valid only because the final test is "low order" (`CR/ed448.rs:1132-1133`). The Decaf wrapper reuses the routine.
19. **Lagrange outputs are signed 29-byte values** and the caller negates points and scalars by hand before using 28 bytes (`CR/ed448.rs:1021-1046`).
20. **The challenge hashes the bytes as received.** crrl verifies with the stored encoded key, not a re-encoding (`CR/ed448.rs:1448-1455`). An implementation that accepts non-canonical encodings and re-encodes before hashing computes a different challenge.
21. **Ed448 scalars are 57 bytes on the wire and 446 bits in value.** The 114-byte nonce and challenge hashes need a reduction that handles 912 bits. curve448-lean handles the 16 extra bits in a fifteenth limb (`LE/src/scalar.rs:102-106`).
22. **Mutation of inputs.** circl's `Modp`, `IsZero`, `ToAffine` and its scalar multiplications mutate their arguments (`CI/math/fp448/fp.go:33-58`, `CI/ecc/goldilocks/twistPoint.go:115`). rfc7748_precomputed writes into the private key (`RP/src/x448_x64.c:78-80`). Do not reproduce these interfaces.
23. **Truncated carry chains in saturated code.** Botan stops its second fold at limb 3 (`BO/curve448_gf.cpp:53-58`) and circl drops a final carry (`CI/math/fp448/fp_generic.go:330`). Both depend on input ranges that the sources do not prove.
24. **Comment against code.** Three places where the comment is wrong and the code is what counts: Botan's `root` exponent (`BO/curve448_gf.h:153`), crrl's "u = 9" for the X448 base (`CR/x448.rs:91`), RustCrypto's "floor(s/4)" (`RC/edwards/extended.rs:359-367`). libdecaf's `gf_lobit` and OpenSSL's `gf_lobit` both carry the comment of `gf_hibit` (`LD/per_field/f_generic.tmpl.c:35`, `OS/f_generic.c:55`).
