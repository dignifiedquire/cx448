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
| 87 | `literal` | none, Rust only |
| 92 | `weak_reduce` | `gf_weak_reduce`, `src/p448/arch_ref64/f_impl.h:30` |
| 103 | `strong_reduce` | `gf_strong_reduce`, `filled/p448/f_generic.c:76` |
| 129 | `add` | `gf_add`, `filled/p448/f_generic.c:117` |
| 134 | `sub` | `gf_sub`, `filled/p448/f_generic.c:110` |
| 140 | `add_nr` | `gf_add_nr`, a macro for `gf_add_RAW`, `src/include/field.h:39` |
| 145 | `sub_nr` | `gf_sub_nr`, `src/include/field.h:42` |
| 150 | `subx_nr` | `gf_subx_nr`, `src/include/field.h:49` |
| 160 | `mul` | `gf_mul`, `src/p448/arch_ref64/f_impl.c:7` |
| 165 | `sqr` | `gf_sqr`, `src/p448/arch_ref64/f_impl.c:192` |
| 170 | `sqrn` | `gf_sqrn`, `src/include/field.h:18` |
| 180 | `mulw_unsigned` | `gf_mulw_unsigned`, `src/p448/arch_ref64/f_impl.c:168` |
| 186 | `mulw` | `gf_mulw`, `src/include/field.h:56` |
| 192 | `isr` | `gf_isr`, `src/p448/f_arithmetic.c:13` |
| 227 | `invert` | `gf_invert`, `filled/ed448goldilocks/decaf.c:131` |
| 232 | `invert_fermat` | `gf_invert`, `filled/ed448goldilocks/decaf.c:131`. `invert` itself is a binary GCD on 64-bit targets, see `src/field/gcd.rs` |
| 241 | `eq` | `gf_eq`, `filled/p448/f_generic.c:123` |
| 251 | `lobit` | `gf_lobit`, `filled/p448/f_generic.c:47` |
| 258 | `mul_qnr` | `gf_mul_qnr`, `src/include/field.h:83` |
| 263 | `div_qnr` | `gf_div_qnr`, `src/include/field.h:94` |
| 268 | `cond_sel` | `gf_cond_sel`, `src/include/field.h:66` |
| 273 | `or_masked` | the loop body of `constant_time_lookup`, `src/include/constant_time.h:135` |
| 280 | `cond_neg` | `gf_cond_neg`, `src/include/field.h:71` |
| 286 | `cond_swap` | `gf_cond_swap`, `src/include/field.h:79` |
| 295 | `serialize` | `gf_serialize`, `filled/p448/f_generic.c:27` |
| 317 | `deserialize` | `gf_deserialize`, `filled/p448/f_generic.c:55` |
| 323 | `deserialize_reduce` | `gf_deserialize` with its result ignored, `filled/p448/f_generic.c:55` |
| 334 | `deserialize_with_flag` | `gf_deserialize`, `filled/p448/f_generic.c:55` |
| 363 | `default` | none, Rust only |
| 369 | `conditional_select` | none, Rust only |
| 376 | `conditional_swap` | `constant_time_cond_swap`, `src/include/constant_time.h:62` |
| 388 | `zeroize` | none, Rust only |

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
| 93 | `limbs` | none, Rust only |
| 106 | `literal` | none, Rust only |
| 118 | `sc_subx` | `sc_subx`, `filled/ed448goldilocks/scalar.c:40` |
| 139 | `sc_montmul` | `sc_montmul`, `filled/ed448goldilocks/scalar.c:64` |
| 178 | `mul` | `scalar_mul`, `filled/ed448goldilocks/scalar.c:102` |
| 184 | `sc_montsqr` | `sc_montsqr`, `filled/ed448goldilocks/scalar.c:112` |
| 189 | `limbs` | none, Rust only |
| 194 | `recode` | `scalar_add` then `scalar_halve` at the head of each multiplication, `filled/ed448goldilocks/decaf.c:552` |
| 199 | `invert` | `scalar_invert`, `filled/ed448goldilocks/scalar.c:116` |
| 261 | `sub` | `scalar_sub`, `filled/ed448goldilocks/scalar.c:178` |
| 266 | `add` | `scalar_add`, `filled/ed448goldilocks/scalar.c:186` |
| 278 | `set_unsigned` | `scalar_set_unsigned`, `filled/ed448goldilocks/scalar.c:202` |
| 289 | `eq` | `scalar_eq`, `filled/ed448goldilocks/scalar.c:217` |
| 298 | `scalar_decode_short` | `scalar_decode_short`, `filled/ed448goldilocks/scalar.c:229` |
| 309 | `reduce_and_check_range` | the second half of `scalar_decode`, `filled/ed448goldilocks/scalar.c:244` |
| 325 | `decode` | `scalar_decode`, `filled/ed448goldilocks/scalar.c:244` |
| 331 | `decode_reduce` | `scalar_decode` with its result ignored, `filled/ed448goldilocks/scalar.c:244` |
| 337 | `decode_long` | `scalar_decode_long`, `filled/ed448goldilocks/scalar.c:267` |
| 359 | `encode` | `scalar_encode`, `filled/ed448goldilocks/scalar.c:305` |
| 369 | `cond_sel` | `scalar_cond_sel`, `filled/ed448goldilocks/scalar.c:317` |
| 376 | `halve` | `scalar_halve`, `filled/ed448goldilocks/scalar.c:326` |
| 397 | `default` | none, Rust only |
| 403 | `conditional_select` | none, Rust only |
| 410 | `zeroize` | none, Rust only |
| 417 | `zeroize` | none, Rust only |

### `src/point.rs`

Points of the twisted Edwards curve `-x^2 + y^2 = 1 + d * x^2 * y^2` with `d = -39082`, which is 2-isogenous to Ed448-Goldilocks, and the Decaf448 group on it.  The functions follow `per_curve/decaf.tmpl.c` of libdecaf (Copyright (c) 2015-2016 Cryptography Research, Inc., MIT License), instantiated for `ed448goldilocks`, and keep their names.

| Line | Function | libdecaf |
|---:|---|---|
| 83 | `fmt` | none, Rust only |
| 191 | `skip_if` | the `before_double` argument |
| 211 | `cond_neg_niels` | `cond_neg_niels`, `filled/ed448goldilocks/decaf.c:407` |
| 219 | `cond_neg_niels` | `cond_neg_niels`, `filled/ed448goldilocks/decaf.c:407` |
| 239 | `default` | none, Rust only |
| 245 | `conditional_select` | none, Rust only |
| 266 | `recode_wnaf` | `recode_wnaf`, `filled/ed448goldilocks/decaf.c:1439` |
| 330 | `constant_time_insert` | `constant_time_insert`, `src/include/constant_time.h:194` |
| 337 | `fixed_window` | the code under `Fetch another block of bits`, `filled/ed448goldilocks/decaf.c:565` |
| 354 | `gf_batch_invert` | `gf_batch_invert`, `filled/ed448goldilocks/decaf.c:866` |
| 373 | `batch_normalize_niels` | `batch_normalize_niels`, `filled/ed448goldilocks/decaf.c:891` |
| 394 | `or_masked` | the loop body of `constant_time_lookup`, `src/include/constant_time.h:135` |
| 404 | `or_masked` | the loop body of `constant_time_lookup`, `src/include/constant_time.h:135` |
| 419 | `or_masked` | the loop body of `constant_time_lookup`, `src/include/constant_time.h:135` |
| 435 | `or_masked` | the loop body of `constant_time_lookup`, `src/include/constant_time.h:135` |
| 444 | `word_is_zero` | `word_is_zero`, `src/include/arch_ref64/arch_intrinsics.h:11` |
| 454 | `constant_time_lookup` | `constant_time_lookup`, `src/include/constant_time.h:135` |
| 507 | `deisogenize` | `deisogenize`, `filled/ed448goldilocks/decaf.c:146`, `filled/ed448goldilocks/decaf.c:156`, `filled/ed448goldilocks/elligator.c:29` |
| 541 | `point_encode` | `point_encode`, `filled/ed448goldilocks/decaf.c:244` |
| 548 | `point_decode` | `point_decode`, `filled/ed448goldilocks/decaf.c:250` |
| 605 | `point_sub` | `point_sub`, `filled/ed448goldilocks/decaf.c:303` |
| 634 | `point_add` | `point_add`, `filled/ed448goldilocks/decaf.c:335` |
| 663 | `double_in_place` | `point_double_internal` called with `p == q`, `filled/ed448goldilocks/decaf.c:368` |
| 688 | `point_double_internal` | `point_double_internal`, `filled/ed448goldilocks/decaf.c:368` |
| 695 | `point_double` | `point_double`, `filled/ed448goldilocks/decaf.c:391` |
| 700 | `point_negate` | `point_negate`, `filled/ed448goldilocks/decaf.c:395` |
| 709 | `pt_to_pniels` | `pt_to_pniels`, `filled/ed448goldilocks/decaf.c:415` |
| 719 | `pniels_to_pt` | `pniels_to_pt`, `filled/ed448goldilocks/decaf.c:425` |
| 730 | `niels_to_pt` | `niels_to_pt`, `filled/ed448goldilocks/decaf.c:439` |
| 741 | `add_niels_to_pt` | `add_niels_to_pt`, `filled/ed448goldilocks/decaf.c:450` |
| 747 | `add_scaled_niels` | the body of `add_niels_to_pt`, `filled/ed448goldilocks/decaf.c:450` |
| 772 | `sub_niels_from_pt` | `sub_niels_from_pt`, `filled/ed448goldilocks/decaf.c:472` |
| 778 | `sub_scaled_niels` | the body of `sub_niels_from_pt`, `filled/ed448goldilocks/decaf.c:472` |
| 803 | `add_pniels_to_pt` | `add_pniels_to_pt`, `filled/ed448goldilocks/decaf.c:494` |
| 808 | `sub_pniels_from_pt` | `sub_pniels_from_pt`, `filled/ed448goldilocks/decaf.c:506` |
| 814 | `prepare_fixed_window` | `prepare_fixed_window`, `filled/ed448goldilocks/decaf.c:518` |
| 829 | `point_scalarmul` | `point_scalarmul`, `filled/ed448goldilocks/decaf.c:540` |
| 879 | `point_double_scalarmul` | `point_double_scalarmul`, `filled/ed448goldilocks/decaf.c:601` |
| 940 | `point_dual_scalarmul` | `point_dual_scalarmul`, `filled/ed448goldilocks/decaf.c:679` |
| 1001 | `point_debugging_torque` | `point_debugging_torque`, `filled/ed448goldilocks/decaf.c:828` |
| 1011 | `point_debugging_pscale` | `point_debugging_pscale`, `filled/ed448goldilocks/decaf.c:847` |
| 1024 | `precompute` | `precompute`, `filled/ed448goldilocks/decaf.c:918` |
| 1096 | `precomputed_scalarmul` | `precomputed_scalarmul`, `filled/ed448goldilocks/decaf.c:993` |
| 1142 | `point_cond_sel` | `point_cond_sel`, `filled/ed448goldilocks/decaf.c:1040` |
| 1148 | `direct_scalarmul` | `direct_scalarmul`, `filled/ed448goldilocks/decaf.c:1050` |
| 1161 | `point_mul_by_ratio_and_encode_like_eddsa` | `point_mul_by_ratio_and_encode_like_eddsa`, `filled/ed448goldilocks/decaf.c:1067` |
| 1199 | `point_decode_like_eddsa_and_mul_by_ratio` | `point_decode_like_eddsa_and_mul_by_ratio`, `filled/ed448goldilocks/decaf.c:1160` |
| 1257 | `point_mul_by_ratio_and_encode_like_x448` | `point_mul_by_ratio_and_encode_like_x448`, `filled/ed448goldilocks/decaf.c:1386` |
| 1272 | `prepare_wnaf_table` | `prepare_wnaf_table`, `filled/ed448goldilocks/decaf.c:1496` |
| 1297 | `precompute_wnafs` | `precompute_wnafs`, `filled/ed448goldilocks/decaf.c:1528`, `filled/ed448goldilocks/decaf.c:1533` |
| 1309 | `base_double_scalarmul_non_secret` | `base_double_scalarmul_non_secret`, `filled/ed448goldilocks/decaf.c:1552` |
| 1388 | `point_eq` | `point_eq`, `filled/ed448goldilocks/decaf.c:783` |
| 1397 | `point_valid` | `point_valid`, `filled/ed448goldilocks/decaf.c:809` |
| 1417 | `zeroize` | none, Rust only |
| 1427 | `zeroize` | none, Rust only |
| 1434 | `zeroize` | none, Rust only |
| 1442 | `zeroize` | none, Rust only |
| 1451 | `zeroize` | none, Rust only |
| 1461 | `decaf_x448` | `decaf_x448`, `filled/ed448goldilocks/decaf.c:1264` |
| 1530 | `decaf_ed448_convert_public_key_to_x448` | `decaf_ed448_convert_public_key_to_x448`, `filled/ed448goldilocks/decaf.c:1343` |
| 1552 | `decaf_x448_generate_key` | `decaf_x448_generate_key`, `filled/ed448goldilocks/decaf.c:1379` |
| 1557 | `decaf_x448_derive_public_key` | `decaf_x448_derive_public_key`, `filled/ed448goldilocks/decaf.c:1406` |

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
| 501 | `decaf_ed448_verify_prehash` | `decaf_ed448_verify_prehash`, `filled/ed448goldilocks/eddsa.c:400` |
| 517 | `verify_prehash_decoded` | none, Rust only |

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
| `src/field/gcd.rs` | 227 | Inversion in the field by a constant-time extended binary GCD.  The algorithm is the one of Pornin, "Optimized binary GCD for modular inversion" (2020), in the form that Mahboubi, Melquiond, Strub and Vallejos Parada proved correct ("Functional correctness of an optimized modular inversion algorithm", ITP 2026, Listing 2), with `k = 32`. The steps on words follow crrl (`src/backend/w64/gf448.rs`, Copyright (c) 2022 Thomas Pornin, MIT License). crrl runs 27 outer iterations and 57 more steps on the low words. This module runs the 29 outer iterations of the proof. |
| `src/lib.rs` | 58 |  |
| `src/repr.rs` | 35 | The byte representation the `ff` and `group` traits ask for. |
| `src/scalars/ff.rs` | 112 | The traits of the `ff` crate for the scalars, the integers modulo the prime `l`. |
| `src/scalars.rs` | 325 | The scalars of Decaf448 and of Ed448, integers modulo the order of the prime-order subgroup. |
| `src/sign/pkcs8.rs` | 107 | The PKCS#8 and SPKI encodings of Ed448 keys, as in RFC 8410. |
| `src/sign/signature.rs` | 59 | The traits of the `signature` crate for Ed448. |
| `src/sign.rs` | 400 | Ed448 keys and signatures of RFC 8032. |
| `src/x448.rs` | 216 | X448 key agreement of RFC 7748. |
