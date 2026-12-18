# cx448 against libdecaf

Written by `research/gen-libdecaf-map.py`. Do not edit.

libdecaf is `research/refs/libdecaf` at commit `41f5d28`. A path that starts with `src/`
is below it. A path that starts with `filled/` is below `research/refs/libdecaf-filled/`,
where this script fills libdecaf's templates for Curve448 with libdecaf's own
`src/generator/template.py`, as libdecaf's build does.

Each function is matched by name, so a row is where to read, and no claim that the code
agrees.

| Filled file | Template |
|---|---|
| `filled/ed448goldilocks/decaf.c` | `src/per_curve/decaf.tmpl.c` |
| `filled/ed448goldilocks/scalar.c` | `src/per_curve/scalar.tmpl.c` |
| `filled/ed448goldilocks/elligator.c` | `src/per_curve/elligator.tmpl.c` |
| `filled/ed448goldilocks/eddsa.c` | `src/per_curve/eddsa.tmpl.c` |
| `filled/p448/f_generic.c` | `src/per_field/f_generic.tmpl.c` |
| `filled/p448/f_field.h` | `src/per_field/f_field.tmpl.h` |

## Files ported from libdecaf

### `src/field.rs`

The field of integers modulo `p = 2^448 - 2^224 - 1`.  The functions follow `field.h`, `f_generic.tmpl.c` and `p448/f_arithmetic.c` of libdecaf (Copyright (c) 2014 Cryptography Research, Inc., MIT License), and keep their names.

| Line | Function | libdecaf |
|---:|---|---|
| 30 | `invert` | `gf_invert`, `filled/ed448goldilocks/decaf.c:131` |
| 94 | `literal` | none, Rust only |
| 99 | `weak_reduce` | `gf_weak_reduce`, `src/p448/arch_ref64/f_impl.h:30` |
| 110 | `strong_reduce` | `gf_strong_reduce`, `filled/p448/f_generic.c:76` |
| 136 | `add` | `gf_add`, `filled/p448/f_generic.c:117` |
| 141 | `sub` | `gf_sub`, `filled/p448/f_generic.c:110` |
| 147 | `add_nr` | `gf_add_nr`, a macro for `gf_add_RAW`, `src/include/field.h:39` |
| 152 | `sub_nr` | `gf_sub_nr`, `src/include/field.h:42` |
| 157 | `subx_nr` | `gf_subx_nr`, `src/include/field.h:49` |
| 167 | `mul` | `gf_mul`, `src/p448/arch_ref64/f_impl.c:7` |
| 172 | `sqr` | `gf_sqr`, `src/p448/arch_ref64/f_impl.c:192` |
| 177 | `sqrn` | `gf_sqrn`, `src/include/field.h:18` |
| 189 | `mulw_unsigned` | `gf_mulw_unsigned`, `src/p448/arch_ref64/f_impl.c:168` |
| 195 | `mulw` | `gf_mulw`, `src/include/field.h:56` |
| 201 | `isr` | `gf_isr`, `src/p448/f_arithmetic.c:13` |
| 236 | `invert` | `gf_invert`, `filled/ed448goldilocks/decaf.c:131` |
| 241 | `invert_fermat` | `gf_invert`, `filled/ed448goldilocks/decaf.c:131`. `invert` itself is a binary GCD on 64-bit targets, see `src/field/gcd.rs` |
| 250 | `eq` | `gf_eq`, `filled/p448/f_generic.c:123` |
| 260 | `lobit` | `gf_lobit`, `filled/p448/f_generic.c:47` |
| 267 | `mul_qnr` | `gf_mul_qnr`, `src/include/field.h:83` |
| 272 | `div_qnr` | `gf_div_qnr`, `src/include/field.h:94` |
| 277 | `cond_sel` | `gf_cond_sel`, `src/include/field.h:66` |
| 282 | `or_masked` | the loop body of `constant_time_lookup`, `src/include/constant_time.h:135` |
| 289 | `cond_neg` | `gf_cond_neg`, `src/include/field.h:71` |
| 295 | `cond_swap` | `gf_cond_swap`, `src/include/field.h:79` |
| 304 | `serialize` | `gf_serialize`, `filled/p448/f_generic.c:27` |
| 326 | `deserialize` | `gf_deserialize`, `filled/p448/f_generic.c:55` |
| 332 | `deserialize_reduce` | `gf_deserialize` with its result ignored, `filled/p448/f_generic.c:55` |
| 343 | `deserialize_with_flag` | `gf_deserialize`, `filled/p448/f_generic.c:55` |
| 372 | `default` | none, Rust only |
| 378 | `conditional_select` | none, Rust only |
| 385 | `conditional_swap` | `constant_time_cond_swap`, `src/include/constant_time.h:62` |
| 397 | `zeroize` | none, Rust only |

### `src/field/arch_ref64.rs`

Arithmetic modulo `p = 2^448 - 2^224 - 1` on eight limbs of 56 bits.  The multiplication and the squaring follow `gf_mul` and `gf_sqr` of libdecaf (`src/p448/arch_ref64/f_impl.c`, Copyright (c) 2014 Cryptography Research, Inc., MIT License).

| Line | Function | libdecaf |
|---:|---|---|
| 40 | `literal` | none, Rust only |
| 45 | `is_below` | none, Rust only |
| 50 | `widen` | `widemul`, `src/include/arch_ref64/arch_intrinsics.h` |
| 56 | `low` | none, Rust only |
| 65 | `word` | none, Rust only |
| 71 | `add_raw` | `gf_add_RAW` and `gf_sub_RAW` in `src/p448/arch_ref64/f_impl.h` |
| 77 | `sub_raw` | `gf_add_RAW` and `gf_sub_RAW` in `src/p448/arch_ref64/f_impl.h` |
| 87 | `bias` | `gf_bias`, `src/p448/arch_ref64/f_impl.h:25` |
| 93 | `weak_reduce` | `gf_weak_reduce`, `src/p448/arch_ref64/f_impl.h:30` |
| 111 | `mul` | `gf_mul`, `src/p448/arch_ref64/f_impl.c:7` |
| 157 | `sqr` | `gf_sqr`, `src/p448/arch_ref64/f_impl.c:192` |
| 220 | `mulw_unsigned` | `gf_mulw_unsigned`, `src/p448/arch_ref64/f_impl.c:168` |
| 262 | `limbs56` | none, Rust only |

### `src/field/arch_32.rs`

Arithmetic modulo `p = 2^448 - 2^224 - 1` on sixteen limbs of 28 bits.  The functions follow `src/p448/arch_32/f_impl.c` and `f_impl.h` of libdecaf (Copyright (c) 2014-2016 Cryptography Research, Inc., MIT License).

| Line | Function | libdecaf |
|---:|---|---|
| 48 | `literal` | none, Rust only |
| 60 | `widemul` | `widemul`, `src/include/arch_32/arch_intrinsics.h:22` |
| 66 | `low` | none, Rust only |
| 75 | `word` | none, Rust only |
| 81 | `add_raw` | `gf_add_RAW` and `gf_sub_RAW` in `src/p448/arch_32/f_impl.h` |
| 87 | `sub_raw` | `gf_add_RAW` and `gf_sub_RAW` in `src/p448/arch_32/f_impl.h` |
| 93 | `bias` | `gf_bias`, `src/p448/arch_32/f_impl.h:24` |
| 101 | `weak_reduce` | `gf_weak_reduce`, `src/p448/arch_32/f_impl.h:31` |
| 115 | `mul` | `gf_mul`, `src/p448/arch_32/f_impl.c:15` |
| 167 | `mulw_unsigned` | `gf_mulw_unsigned`, `src/p448/arch_32/f_impl.c:71` |
| 195 | `sqr` | `gf_sqr`, `src/p448/arch_32/f_impl.c:98` |
| 206 | `limbs56` | none, Rust only |

### `src/field/arch_x86_64.rs`

Arithmetic modulo `p = 2^448 - 2^224 - 1` on eight limbs of 56 bits, with additions that do not carry.  The functions follow libdecaf (`src/p448/arch_x86_64/f_impl.c` and `f_impl.h`, Copyright (c) 2014 Cryptography Research, Inc., MIT License), except for [`mul`]. It takes the order of the products from `arch_ref64`, which compiles to faster code than the order of `arch_x86_64`.

| Line | Function | libdecaf |
|---:|---|---|
| 42 | `literal` | none, Rust only |
| 47 | `is_below` | none, Rust only |
| 52 | `widen` | `widemul`, `src/include/arch_x86_64/arch_intrinsics.h` |
| 58 | `low` | none, Rust only |
| 67 | `word` | none, Rust only |
| 73 | `add_raw` | `gf_add_RAW` and `gf_sub_RAW` in `src/p448/arch_x86_64/f_impl.h` |
| 79 | `sub_raw` | `gf_add_RAW` and `gf_sub_RAW` in `src/p448/arch_x86_64/f_impl.h` |
| 85 | `bias` | `gf_bias`, `src/p448/arch_x86_64/f_impl.h:33` |
| 93 | `weak_reduce` | `gf_weak_reduce`, `src/p448/arch_x86_64/f_impl.h:55` |
| 111 | `mul` | `gf_mul`, `src/p448/arch_x86_64/f_impl.c:7` |
| 157 | `sqr` | `gf_sqr`, `src/p448/arch_x86_64/f_impl.c:182` |
| 220 | `mulw_unsigned` | `gf_mulw_unsigned`, `src/p448/arch_x86_64/f_impl.c:142` |
| 262 | `limbs56` | none, Rust only |

### `src/scalar.rs`

Scalars modulo the order of the prime-order subgroup, `q = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885`.  The functions follow `per_curve/scalar.tmpl.c` of libdecaf (Copyright (c) 2015-2016 Cryptography Research, Inc., MIT License), and keep their names.

| Line | Function | libdecaf |
|---:|---|---|
| 95 | `limbs` | none, Rust only |
| 108 | `literal` | none, Rust only |
| 120 | `sc_subx` | `sc_subx`, `filled/ed448goldilocks/scalar.c:40` |
| 141 | `sc_montmul` | `sc_montmul`, `filled/ed448goldilocks/scalar.c:64` |
| 180 | `mul` | `scalar_mul`, `filled/ed448goldilocks/scalar.c:102` |
| 186 | `sc_montsqr` | `sc_montsqr`, `filled/ed448goldilocks/scalar.c:112` |
| 191 | `limbs` | none, Rust only |
| 196 | `recode` | `scalar_add` then `scalar_halve` at the head of each multiplication, `filled/ed448goldilocks/decaf.c:552` |
| 201 | `invert` | `scalar_invert`, `filled/ed448goldilocks/scalar.c:116` |
| 263 | `sub` | `scalar_sub`, `filled/ed448goldilocks/scalar.c:178` |
| 268 | `add` | `scalar_add`, `filled/ed448goldilocks/scalar.c:186` |
| 280 | `set_unsigned` | `scalar_set_unsigned`, `filled/ed448goldilocks/scalar.c:202` |
| 291 | `eq` | `scalar_eq`, `filled/ed448goldilocks/scalar.c:217` |
| 300 | `scalar_decode_short` | `scalar_decode_short`, `filled/ed448goldilocks/scalar.c:229` |
| 311 | `reduce_and_check_range` | the second half of `scalar_decode`, `filled/ed448goldilocks/scalar.c:244` |
| 327 | `decode` | `scalar_decode`, `filled/ed448goldilocks/scalar.c:244` |
| 333 | `decode_reduce` | `scalar_decode` with its result ignored, `filled/ed448goldilocks/scalar.c:244` |
| 339 | `decode_long` | `scalar_decode_long`, `filled/ed448goldilocks/scalar.c:267` |
| 361 | `encode` | `scalar_encode`, `filled/ed448goldilocks/scalar.c:305` |
| 371 | `cond_sel` | `scalar_cond_sel`, `filled/ed448goldilocks/scalar.c:317` |
| 378 | `halve` | `scalar_halve`, `filled/ed448goldilocks/scalar.c:326` |
| 399 | `default` | none, Rust only |
| 405 | `conditional_select` | none, Rust only |
| 412 | `zeroize` | none, Rust only |
| 419 | `zeroize` | none, Rust only |

### `src/point.rs`

Points of the twisted Edwards curve `-x^2 + y^2 = 1 + d * x^2 * y^2` with `d = -39082`, which is 2-isogenous to Ed448-Goldilocks, and the Decaf448 group on it.  The functions follow `per_curve/decaf.tmpl.c` of libdecaf (Copyright (c) 2015-2016 Cryptography Research, Inc., MIT License), instantiated for `ed448goldilocks`, and keep their names.

| Line | Function | libdecaf |
|---:|---|---|
| 89 | `fmt` | none, Rust only |
| 197 | `skip_if` | the `before_double` argument |
| 217 | `cond_neg_niels` | `cond_neg_niels`, `filled/ed448goldilocks/decaf.c:407` |
| 225 | `cond_neg_niels` | `cond_neg_niels`, `filled/ed448goldilocks/decaf.c:407` |
| 245 | `default` | none, Rust only |
| 251 | `conditional_select` | none, Rust only |
| 272 | `recode_wnaf` | `recode_wnaf`, `filled/ed448goldilocks/decaf.c:1439` |
| 336 | `constant_time_insert` | `constant_time_insert`, `src/include/constant_time.h:194` |
| 343 | `fixed_window` | the code under `Fetch another block of bits`, `filled/ed448goldilocks/decaf.c:565` |
| 360 | `gf_batch_invert` | `gf_batch_invert`, `filled/ed448goldilocks/decaf.c:866` |
| 379 | `batch_normalize_niels` | `batch_normalize_niels`, `filled/ed448goldilocks/decaf.c:891` |
| 400 | `or_masked` | the loop body of `constant_time_lookup`, `src/include/constant_time.h:135` |
| 410 | `or_masked` | the loop body of `constant_time_lookup`, `src/include/constant_time.h:135` |
| 425 | `or_masked` | the loop body of `constant_time_lookup`, `src/include/constant_time.h:135` |
| 441 | `or_masked` | the loop body of `constant_time_lookup`, `src/include/constant_time.h:135` |
| 450 | `word_is_zero` | `word_is_zero`, `src/include/arch_ref64/arch_intrinsics.h:11` |
| 460 | `constant_time_lookup` | `constant_time_lookup`, `src/include/constant_time.h:135` |
| 513 | `deisogenize` | `deisogenize`, `filled/ed448goldilocks/decaf.c:146`, `filled/ed448goldilocks/decaf.c:156`, `filled/ed448goldilocks/elligator.c:29` |
| 547 | `point_encode` | `point_encode`, `filled/ed448goldilocks/decaf.c:244` |
| 554 | `point_decode` | `point_decode`, `filled/ed448goldilocks/decaf.c:250` |
| 611 | `point_sub` | `point_sub`, `filled/ed448goldilocks/decaf.c:303` |
| 640 | `point_add` | `point_add`, `filled/ed448goldilocks/decaf.c:335` |
| 669 | `double_in_place` | `point_double_internal` called with `p == q`, `filled/ed448goldilocks/decaf.c:368` |
| 694 | `point_double_internal` | `point_double_internal`, `filled/ed448goldilocks/decaf.c:368` |
| 701 | `point_double` | `point_double`, `filled/ed448goldilocks/decaf.c:391` |
| 706 | `point_negate` | `point_negate`, `filled/ed448goldilocks/decaf.c:395` |
| 715 | `pt_to_pniels` | `pt_to_pniels`, `filled/ed448goldilocks/decaf.c:415` |
| 725 | `pniels_to_pt` | `pniels_to_pt`, `filled/ed448goldilocks/decaf.c:425` |
| 736 | `niels_to_pt` | `niels_to_pt`, `filled/ed448goldilocks/decaf.c:439` |
| 747 | `add_niels_to_pt` | `add_niels_to_pt`, `filled/ed448goldilocks/decaf.c:450` |
| 753 | `add_scaled_niels` | the body of `add_niels_to_pt`, `filled/ed448goldilocks/decaf.c:450` |
| 778 | `sub_niels_from_pt` | `sub_niels_from_pt`, `filled/ed448goldilocks/decaf.c:472` |
| 784 | `sub_scaled_niels` | the body of `sub_niels_from_pt`, `filled/ed448goldilocks/decaf.c:472` |
| 809 | `add_pniels_to_pt` | `add_pniels_to_pt`, `filled/ed448goldilocks/decaf.c:494` |
| 814 | `sub_pniels_from_pt` | `sub_pniels_from_pt`, `filled/ed448goldilocks/decaf.c:506` |
| 820 | `prepare_fixed_window` | `prepare_fixed_window`, `filled/ed448goldilocks/decaf.c:518` |
| 835 | `point_scalarmul` | `point_scalarmul`, `filled/ed448goldilocks/decaf.c:540` |
| 885 | `point_double_scalarmul` | `point_double_scalarmul`, `filled/ed448goldilocks/decaf.c:601` |
| 946 | `point_dual_scalarmul` | `point_dual_scalarmul`, `filled/ed448goldilocks/decaf.c:679` |
| 1007 | `point_debugging_torque` | `point_debugging_torque`, `filled/ed448goldilocks/decaf.c:828` |
| 1017 | `point_debugging_pscale` | `point_debugging_pscale`, `filled/ed448goldilocks/decaf.c:847` |
| 1030 | `precompute` | `precompute`, `filled/ed448goldilocks/decaf.c:918` |
| 1102 | `precomputed_scalarmul` | `precomputed_scalarmul`, `filled/ed448goldilocks/decaf.c:993` |
| 1148 | `point_cond_sel` | `point_cond_sel`, `filled/ed448goldilocks/decaf.c:1040` |
| 1154 | `direct_scalarmul` | `direct_scalarmul`, `filled/ed448goldilocks/decaf.c:1050` |
| 1167 | `point_mul_by_ratio_and_encode_like_eddsa` | `point_mul_by_ratio_and_encode_like_eddsa`, `filled/ed448goldilocks/decaf.c:1067` |
| 1205 | `point_decode_like_eddsa_and_mul_by_ratio` | `point_decode_like_eddsa_and_mul_by_ratio`, `filled/ed448goldilocks/decaf.c:1160` |
| 1263 | `point_mul_by_ratio_and_encode_like_x448` | `point_mul_by_ratio_and_encode_like_x448`, `filled/ed448goldilocks/decaf.c:1386` |
| 1278 | `prepare_wnaf_table` | `prepare_wnaf_table`, `filled/ed448goldilocks/decaf.c:1496` |
| 1303 | `precompute_wnafs` | `precompute_wnafs`, `filled/ed448goldilocks/decaf.c:1528`, `filled/ed448goldilocks/decaf.c:1533` |
| 1315 | `base_double_scalarmul_non_secret` | `base_double_scalarmul_non_secret`, `filled/ed448goldilocks/decaf.c:1552` |
| 1398 | `base_double_scalarmul_eq_non_secret` | none. It replaces `base_double_scalarmul_non_secret`, `filled/ed448goldilocks/decaf.c:1552`, and `point_eq` in the verification, with the scalars of `src/scalar/lattice.rs` |
| 1410 | `eq_with_split_non_secret` | none, Rust only |
| 1526 | `point_eq` | `point_eq`, `filled/ed448goldilocks/decaf.c:783` |
| 1535 | `point_valid` | `point_valid`, `filled/ed448goldilocks/decaf.c:809` |
| 1555 | `zeroize` | none, Rust only |
| 1565 | `zeroize` | none, Rust only |
| 1572 | `zeroize` | none, Rust only |
| 1580 | `zeroize` | none, Rust only |
| 1589 | `zeroize` | none, Rust only |
| 1609 | `detect` | none, Rust only |
| 1620 | `decaf_x448` | `decaf_x448`, `filled/ed448goldilocks/decaf.c:1264` |
| 1634 | `decaf_x448_avx2` | none. On processors with AVX2 it replaces `decaf_x448`, `filled/ed448goldilocks/decaf.c:1264`, with the four-way ladder of Nath and Sarkar on `src/field/avx2.rs` |
| 1675 | `decaf_x448_portable` | `decaf_x448`, `filled/ed448goldilocks/decaf.c:1264` |
| 1744 | `decaf_ed448_convert_public_key_to_x448` | `decaf_ed448_convert_public_key_to_x448`, `filled/ed448goldilocks/decaf.c:1343` |
| 1766 | `decaf_x448_generate_key` | `decaf_x448_generate_key`, `filled/ed448goldilocks/decaf.c:1379` |
| 1771 | `decaf_x448_derive_public_key` | `decaf_x448_derive_public_key`, `filled/ed448goldilocks/decaf.c:1406` |

### `src/elligator.rs`

The Elligator 2 map onto the Decaf448 group and its inverse.  The functions follow `per_curve/elligator.tmpl.c` of libdecaf (Copyright (c) 2015-2016 Cryptography Research, Inc., MIT License), instantiated for `ed448goldilocks`, and keep their names.

| Line | Function | libdecaf |
|---:|---|---|
| 51 | `point_from_hash_nonuniform` | `point_from_hash_nonuniform`, `filled/ed448goldilocks/elligator.c:39` |
| 110 | `point_from_hash_uniform` | `point_from_hash_uniform`, `filled/ed448goldilocks/elligator.c:98` |
| 122 | `invert_elligator_nonuniform` | `invert_elligator_nonuniform`, `filled/ed448goldilocks/elligator.c:117` |
| 155 | `invert_elligator_uniform` | `invert_elligator_uniform`, `filled/ed448goldilocks/elligator.c:191` |

### `src/eddsa.rs`

Ed448 signatures of RFC 8032.  The functions follow `per_curve/eddsa.tmpl.c` of libdecaf (Copyright (c) 2015-2016 Cryptography Research, Inc., MIT License), instantiated for `ed448goldilocks`, and keep their names.

| Line | Function | libdecaf |
|---:|---|---|
| 72 | `fmt` | none, Rust only |
| 93 | `fmt` | none, Rust only |
| 109 | `from_bytes` | none, Rust only |
| 121 | `to_bytes` | none, Rust only |
| 140 | `zeroize` | none, Rust only |
| 148 | `drop` | none, Rust only |
| 156 | `clamp` | `clamp`, `filled/ed448goldilocks/eddsa.c:41` |
| 164 | `hash_hash` | the macro `hash_hash`, `filled/ed448goldilocks/eddsa.c:29` |
| 171 | `hash_final` | the macro `hash_final`, `filled/ed448goldilocks/eddsa.c:27` |
| 177 | `hash_init_with_dom` | `hash_init_with_dom`, `filled/ed448goldilocks/eddsa.c:56` |
| 195 | `decaf_ed448_prehash_init` | `decaf_ed448_prehash_init`, `filled/ed448goldilocks/eddsa.c:83` |
| 200 | `decaf_ed448_convert_private_key_to_x448` | `decaf_ed448_convert_private_key_to_x448`, `filled/ed448goldilocks/eddsa.c:90` |
| 209 | `decaf_ed448_derive_public_key` | `decaf_ed448_derive_public_key`, `filled/ed448goldilocks/eddsa.c:104` |
| 221 | `derive_public_key_and_point` | none, Rust only |
| 251 | `decaf_ed448_sign_internal` | `decaf_ed448_sign_internal`, `filled/ed448goldilocks/eddsa.c:143` |
| 317 | `decaf_ed448_sign` | `decaf_ed448_sign`, `filled/ed448goldilocks/eddsa.c:228` |
| 336 | `decaf_ed448_sign_prehash` | `decaf_ed448_sign_prehash`, `filled/ed448goldilocks/eddsa.c:247` |
| 354 | `private_key` | none, Rust only |
| 359 | `public_key` | none, Rust only |
| 364 | `decaf_ed448_derive_keypair` | `decaf_ed448_derive_keypair`, `filled/ed448goldilocks/eddsa.c:274` |
| 369 | `derive_with_point` | none, Rust only |
| 379 | `decaf_ed448_keypair_extract_public_key` | `decaf_ed448_keypair_extract_public_key`, `filled/ed448goldilocks/eddsa.c:282` |
| 386 | `decaf_ed448_keypair_extract_private_key` | `decaf_ed448_keypair_extract_private_key`, `filled/ed448goldilocks/eddsa.c:289` |
| 397 | `decaf_ed448_keypair_sign` | `decaf_ed448_keypair_sign`, `filled/ed448goldilocks/eddsa.c:302` |
| 411 | `decaf_ed448_keypair_sign_prehash` | `decaf_ed448_keypair_sign_prehash`, `filled/ed448goldilocks/eddsa.c:315` |
| 426 | `decaf_ed448_verify` | `decaf_ed448_verify`, `filled/ed448goldilocks/eddsa.c:335` |
| 447 | `verify_decoded` | none, Rust only |
| 505 | `decaf_ed448_verify_prehash` | `decaf_ed448_verify_prehash`, `filled/ed448goldilocks/eddsa.c:400` |
| 521 | `verify_prehash_decoded` | none, Rust only |

### `src/point/tables.rs`

Multiples of the generator, written by `research/gen-tables.py` from libdecaf.
The source is `src/ed448goldilocks/decaf_tables.c`.

## Files with no libdecaf source

| File | Lines | Module doc |
|---|---:|---|
| `src/decaf/group.rs` | 61 | The traits of the `group` crate for Decaf448, a group of prime order. |
| `src/decaf.rs` | 361 | The Decaf448 group of RFC 9496, a group of prime order built on Ed448-Goldilocks. |
| `src/edwards/group.rs` | 61 | The traits of the `group` crate for the subgroup of prime order of Ed448-Goldilocks.  [`EdwardsPoint`](super::EdwardsPoint) has no such traits. The curve has order `4 * l`, and the scalars are integers modulo `l`, so `(p * a) * b` and `p * (a * b)` differ for a point `p` outside the subgroup. |
| `src/edwards/subgroup.rs` | 163 | The subgroup of prime order of Ed448-Goldilocks. |
| `src/edwards.rs` | 657 | The points of Ed448-Goldilocks, the curve `x^2 + y^2 = 1 - 39081 * x^2 * y^2` of RFC 8032. |
| `src/field/avx2.rs` | 743 | Four field elements side by side in AVX2 registers, the vector backend of the X448 ladder.  # Limbs  An element has sixteen limbs of 28 bits, as in `arch_32`. Limb `i` of four elements fills one register, element `k` in the low 32 bits of lane `k` of 64 bits. The high 32 bits of a lane are zero outside a multiplication. This is the representation of Nath and Sarkar, "Efficient 4-way vectorizations of the Montgomery ladder" (ePrint 2020/378), section 4, equation (6), and of hp-ecc-vec (`src/eltfp448_4w_redradix.c`, lines 35 to 56). hp-ecc-vec orders its registers as limb 0, 8, 1, 9 and so on. Here the low eight limbs come first.  # Lanes  The lanes are independent, so the type serves both published arrangements. The ladders of Nath and Sarkar (Algorithm 8) and of Hisil, Egrice and Yassi ("Fast 4 way vectorized ladder for the complete set of Montgomery curves", 2022, Figure 1) put `X2, Z2, X3, Z3` in the lanes. rind (`rind/src/low/x86_64/curve448_ifma.rs`, `tw4_double` and `tw4_add_niels`) and hp-ecc-vec (`src/edwards448.c`, lines 495 to 598) put the coordinates of one twisted Edwards point in them.  # Algorithm  Each lane holds the values of `arch_32`: `vpmuludq` is its `widemul`, and the additions of limbs wrap at 32 bits as `u32` does. The multiplication is therefore the one of libdecaf (`src/p448/arch_32/f_impl.c`, Copyright (c) 2014-2016 Cryptography Research, Inc., MIT License). It takes one Karatsuba step on `2^448 = 2^224 + 1`, with three products of eight limbs, and carries along two interleaved chains. Nath and Sarkar give the same method in appendix A, equations (8) to (14), and name the chains in section 4.  libdecaf and Nath and Sarkar compute a product of eight limbs from 64 limb products. Here a second Karatsuba step on four limbs computes it from 48, so that a multiplication takes 144 `vpmuludq` where theirs takes 192. The columns are the same modulo `2^64`. hp-ecc-vec has the same two steps (`src/eltfp448_4w_redradix.c`, `mul_karat_8x8`). The squaring computes its columns from 108 limb products, as equation (9) and section 6 of Nath and Sarkar do.  The ladder step is Algorithm 8 of Nath and Sarkar, the form of their Algorithm 1 for registers. It takes two Hadamard transforms (their Algorithms 5 and 6), two multiplications, a squaring and a multiplication by `(A + 2) / 4` (section 3). Their transforms act on two limbs in a lane of 64 bits. Here they act on one, and the weak reduction of libdecaf takes the place of their shorter chain. The multiplication by the constant adds the products of their step 13 before it carries. Its chain is their `Reduce2` and the one of `gf_mulw_unsigned` of libdecaf (`arch_32/f_impl.c`).  The step uses the squares of lanes 2 and 3 only. It computes them from 56 limb products in place of 108, by the arrangement of Nath and Sarkar, section 6. Lanes 0 and 1 take the high limbs of lanes 2 and 3, so that one squaring of eight limbs yields the low and the high square. They then take the sums of the low and the high limbs in reverse order, so that a product of the sums in column `j` of lanes 2 and 3 falls in column `14 - j` of lanes 0 and 1.  No code is taken from hp-ecc-vec. Its `LICENSE.txt` is BSD-3-Clause, but its Curve448 files carry an LGPL-3.0-or-later header.  # Bounds  A limb is reduced when it is below `REDUCED`, `2^28 + 2^4`.  - `new` needs limbs of 56 bits below `2^60`, so that their high parts fit 32 bits, and returns reduced limbs. Not sourced. A debug assertion and the tests check it. - `weak_reduce` needs lanes below `2^32` and returns reduced limbs: 28 bits and a carry of 4 bits. Source: `gf_weak_reduce` of libdecaf, `arch_32/f_impl.h`, lines 31 to 39. - `add_nr` needs sums below `2^32` and returns them unreduced. Source: `gf_add_RAW`, `arch_32/f_impl.h`, lines 12 to 16. - `sub_nr` needs a subtrahend with limbs of at most `2^29 - 4`, the smallest limb of `2p`, and returns reduced limbs. A reduced element and a product are both within it. Source: `gf_sub_nr`, `src/include/field.h`, lines 42 to 46, biases by `2p` and reduces for a headroom of 2. The bound on the subtrahend is not sourced. A debug assertion and the tests check it. - `mul` and `sqr` need limbs below `HEADROOM` times `REDUCED`. They return limbs below `2^28`, and limbs 1 and 9 below `2^29`. Sources: `GF_HEADROOM` is 2 in `arch_32/f_impl.h`, line 5. Nath and Sarkar, section 6, remark 3, state that two more bits in every limb overflow the multiplication. Their appendix A gives the output, "one bit extra in the second and ninth limb". Debug assertions check the operands, and the tests run the largest ones. - `sqr_second_pair` needs the same limbs as `sqr`. It computes the columns of `sqr` in lanes 2 and 3, from the same limbs and the same sums of a low and a high limb, below `2 * (2^29 + 2^5) = 2^30 + 2^6`, and so returns the same limbs there. - The second Karatsuba step multiplies sums of four limbs. A sum must fit the 32 bits `vpmuludq` reads. Not sourced. Four limbs within the bound above add up to less than `2^31 + 2^7`, and the tests compare with `arch_32` at that bound. - `ladder_step` needs limbs of at most `2^29 - 4` in its state, as the subtrahend of `sub_nr`, since each Hadamard transform subtracts lanes of its input. It returns a product. A transform adds two such limbs, or one and `2p`, below `2^30`, and reduces. The constant multiplies a reduced limb and adds a product: below `2^29 + 2^16 * (2^28 + 2^4) < 2^45`, so that a carry is at most `2^17`, and the chain leaves limbs of at most `2^28`. Every operand of a multiplication is therefore reduced, a product, or the base. Not sourced. Debug assertions and the tests check it.  The tests compare every limb of every lane with `arch_32`, and every value with the scalar backend of the build. One test sets every limb of both operands to the bound. That it covers the largest column is not sourced: it holds if a column, a sum of limb products once the Karatsuba terms cancel, grows with every limb. |
| `src/field/gcd.rs` | 227 | Inversion in the field by a constant-time extended binary GCD.  The algorithm is the one of Pornin, "Optimized binary GCD for modular inversion" (2020), in the form that Mahboubi, Melquiond, Strub and Vallejos Parada proved correct ("Functional correctness of an optimized modular inversion algorithm", ITP 2026, Listing 2), with `k = 32`. The steps on words follow crrl (`src/backend/w64/gf448.rs`, Copyright (c) 2022 Thomas Pornin, MIT License). crrl runs 27 outer iterations and 57 more steps on the low words. This module runs the 29 outer iterations of the proof. |
| `src/lib.rs` | 58 |  |
| `src/repr.rs` | 35 | The byte representation the `ff` and `group` traits ask for. |
| `src/scalar/lattice.rs` | 174 | Scalars as fractions of two integers of half the length, by lattice basis reduction in dimension two. The time of every function here depends on its inputs.  The algorithm is Algorithm 4 of Pornin, "Optimized lattice basis reduction in dimension 2, and fast Schnorr and EdDSA signature verification" (2020), with words dropped as in its section 3. The steps on words follow crrl (`src/backend/w64/lagrange.rs`, Copyright (c) 2022 Thomas Pornin, MIT License). crrl runs until the inner product stops shrinking. This module leaves at line 9 of the algorithm. |
| `src/scalars/ff.rs` | 112 | The traits of the `ff` crate for the scalars, the integers modulo the prime `l`. |
| `src/scalars.rs` | 325 | The scalars of Decaf448 and of Ed448, integers modulo the order of the prime-order subgroup. |
| `src/sign/pkcs8.rs` | 107 | The PKCS#8 and SPKI encodings of Ed448 keys, as in RFC 8410. |
| `src/sign/signature.rs` | 59 | The traits of the `signature` crate for Ed448. |
| `src/sign.rs` | 400 | Ed448 keys and signatures of RFC 8032. |
| `src/x448.rs` | 216 | X448 key agreement of RFC 7748. |
