# cx448 optimization plan

Drafted on 2026-12-16 for cx448 at commit `f9ca82b`. Nothing in this plan is started.

The plan builds on [`IMPLEMENTATIONS.md`](IMPLEMENTATIONS.md), the technique inventory, and on
the measurements of 2026-12-16. The measurement data, the survey called note 47 and the files
named `RESULTS.md` and `bytecode/` below are kept outside this repository, with the benchmark
harness.

## Goal

cx448 is the fastest implementation we can measure for X448 and Ed448 on every machine we have,
in a default build. It may leave the algorithms of libdecaf to get there (decision of
2026-12-16).

"Fastest" needs a list of rivals and of machines, and both are incomplete today (see track M).

## Where cx448 stands against the best rival

Measured on 2026-12-19. Default build, microseconds. cx448 is `exp/avx2` at `0badfa8`, whose
X448 shared secret runs the four-way ladder where the processor has AVX2. Each figure is the
median over 21 link layouts and 6 starts of each, with every implementation in one binary and
one run per machine. The method, the harness and the raw output are in note 54, kept outside
this repository. hp-ecc-vec and rfc7748_precomputed are linked into that binary, so no figure
comes from a separate C timing loop.

A rival in bold is faster than cx448. A cx448 figure in bold is faster than every rival of its
row on that machine. Both mean that the whole 95% interval of the ratio lies on one side of 1,
and no interval of these two tables includes 1.

| Operation | M4: cx448 | Best rival | EPYC: cx448 | Best scalar rival | Vector rival | Xeon: cx448 | Best scalar rival | Vector rival |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| X448 public key | **17.53** | 18.07 libdecaf | 45.64 | 50.56 libdecaf | **36.85** | 38.99 | 45.36 libdecaf | **28.59** |
| X448 shared secret | **60.55** | 63.47 rind | 140.43 | 170.69 libdecaf | **112.29** | 113.69 | 147.02 rfc7748 | **106.38** |
| Ed448 key generation | **18.09** | 18.55 libdecaf | 47.39 | 51.60 libdecaf | **37.42** | 40.50 | 46.44 libdecaf | **28.93** |
| Ed448 sign | **18.93** | 20.28 rind | 49.62 | 54.95 libdecaf | **39.50** | 42.80 | 49.75 libdecaf | **31.20** |
| Ed448 verify | **51.55** | 52.67 rind | 152.79 | 180.99 rind | **145.87** | 126.43 | 161.54 libdecaf | **80.86 rind** |

The fourth machine, a Ryzen 9 5950X, was added on 2026-12-19:

| Operation | Ryzen: cx448 | Best scalar rival | Vector rival |
|---|---:|---:|---:|
| X448 public key | 27.67 | 31.90 libdecaf | **20.03** |
| X448 shared secret | 85.18 | 109.36 libdecaf | **62.47** |
| Ed448 key generation | 28.76 | 32.55 libdecaf | **20.38** |
| Ed448 sign | 30.15 | 34.46 libdecaf | **21.81** |
| Ed448 verify | 93.38 | 108.21 rind | **79.17** |

The vector rival is hp-ecc-vec with AVX2, except where the cell names rind. rind runs its Ed448
on AVX-512 IFMA where the processor has it, which among these machines is the Xeon. Its key
generation takes 32.76 and its signing 33.54 there, faster than cx448 and slower than
hp-ecc-vec. No rival has vector code for aarch64.

cx448 leads in 20 cells of 20 against scalar rivals, and in none of 15 against vector rivals.

The ratio of cx448 to the rival, with its 95% interval from a bootstrap over the layouts:

| Operation | M4, best rival | EPYC, scalar | EPYC, vector | Xeon, scalar | Xeon, vector | Ryzen, scalar | Ryzen, vector |
|---|---:|---:|---:|---:|---:|---:|---:|
| X448 public key | 0.970 (0.967 to 0.975) | 0.903 (0.898 to 0.908) | 1.239 (1.232 to 1.249) | 0.860 (0.858 to 0.861) | 1.364 (1.356 to 1.374) | 0.867 (0.866 to 0.869) | 1.381 (1.371 to 1.398) |
| X448 shared secret | 0.954 (0.949 to 0.957) | 0.823 (0.807 to 0.837) | 1.251 (1.050 to 1.272) | 0.773 (0.765 to 0.786) | 1.069 (1.058 to 1.087) | 0.779 (0.764 to 0.786) | 1.363 (1.337 to 1.375) |
| Ed448 key generation | 0.976 (0.973 to 0.978) | 0.918 (0.913 to 0.924) | 1.266 (1.262 to 1.278) | 0.872 (0.871 to 0.874) | 1.400 (1.389 to 1.407) | 0.883 (0.882 to 0.886) | 1.411 (1.399 to 1.430) |
| Ed448 sign | 0.933 (0.931 to 0.936) | 0.903 (0.897 to 0.909) | 1.256 (1.251 to 1.266) | 0.860 (0.859 to 0.862) | 1.372 (1.365 to 1.381) | 0.875 (0.874 to 0.876) | 1.382 (1.372 to 1.403) |
| Ed448 verify | 0.979 (0.974 to 0.981) | 0.844 (0.843 to 0.847) | 1.047 (1.040 to 1.056) | 0.783 (0.781 to 0.784) | 1.564 (1.560 to 1.568) | 0.863 (0.862 to 0.867) | 1.179 (1.178 to 1.185) |

- **The machines the claim covers:** an Apple M4, an EPYC 7302P (Zen 2), a Xeon 8358P (Ice
  Lake) and a Ryzen 9 5950X (Zen 3). No 32-bit target, no Cortex-M, no newer core.
- **The rivals:** libdecaf, OpenSSL 3.6, crrl, rind, the RustCrypto crates, the `curve448`
  crate, rfc7748_precomputed and hp-ecc-vec, with fiat-crypto for the field. circl, Botan and
  wolfSSL are not compared.
- **The portable code.** `rewrite` at `4ffffff` differs from the table only in the X448 shared
  secret on x86-64, where it has no four-way ladder: 180.77 on the EPYC, 146.54 on the Xeon and
  108.04 on the Ryzen. libdecaf is faster on the EPYC, by 5.9% (5.5% to 6.4%). On the Xeon the
  interval against rfc7748_precomputed includes 1 (0.994 to 1.002). `rewrite` leads in 18
  scalar cells of 20.
- **`zeroize`** moves no operation by more than 1.4%, except on the Xeon, where key generation
  and signing of `exp/avx2` are 2.0% to 2.4% faster with it. No verdict of the tables changes.
- **Disturbed runs.** The load average reached 35.8 on the M4 and 15.9 on the Xeon during
  their runs, from other work. It stayed below 2.2 on the EPYC and the Ryzen.
- **The spread of the four-way ladder** over the layouts and starts is 130 to 152 on the
  EPYC. hp-ecc-vec takes 112 there in most layouts and up to 141 in some, which widens the
  interval of that ratio.
- **With `-C target-cpu=native`,** and `-march=native` for the C rivals, measured on the three
  x86-64 machines, cx448 still leads every scalar rival. It also leads hp-ecc-vec in Ed448
  verify on the EPYC, 128.70 against 142.68. hp-ecc-vec and rind keep the other 14 vector
  cells.

Primitives, nanoseconds unless marked, same run:

| Primitive | M4: cx448 | Best rival | EPYC: cx448 | Best rival | Xeon: cx448 | Best rival | Ryzen: cx448 | Best rival |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Field multiplication | **14.2** | 14.3 libdecaf | 44.2 | **40.5 libdecaf** | **37.8** | 39.7 libdecaf | 29.4 | **28.2 libdecaf** |
| Field squaring | 12.9 | **12.6 libdecaf** | 36.4 | **34.3 libdecaf** | 31.4 | **31.1 OpenSSL** | 24.1 | **23.0 OpenSSL** |
| Field inversion | 3.58 µs | **2.87 µs crrl** | 6.72 µs | **5.28 µs crrl** | 5.89 µs | **4.91 µs crrl** | 4.07 µs | **3.29 µs crrl** |

- **Inversion** is 1.20 to 1.27 times slower than crrl's on every machine. Both are a
  constant-time binary GCD since A1.
- **Squaring** trails the best rival by 1% to 6%, and multiplication trails libdecaf by 9% on
  the EPYC and 4% on the Ryzen (see B2).
- **Not measured:** the inversion of libdecaf, which it does not export, and the field of
  hp-ecc-vec and of rfc7748_precomputed.

## What each track can reach

The figures in this section are arithmetic on the measured primitives, not measurements.

| Track | Reaches the goal on |
|---|---|
| A, portable algorithms | The M4, if the projections hold. Scalar rivals on x86-64 for four operations of five |
| B, code generation | Helps A. Alone it gives parity with libdecaf at best |
| C, vector backends | The only way to approach hp-ecc-vec on x86-64. Matching it is plausible. Beating it is not promised. On aarch64 the gain is unknown |
| M, measurement | Decides whether the claim "fastest" can be made at all |

## Rules for every item

1. Each technique that libdecaf lacks needs a published source with a stored copy, and an
   existing implementation to read. The sources named below are already in `research/papers/`.
2. Read the machine code first. Benchmark only where the reading predicts a difference.
3. Measure on all three machines, in alternating passes under the bench lock, fastest of three.
   On the EPYC add hardware counters.
4. Accept a change when it gains at least 3% on a named operation on one machine and loses no
   more than 1% on any operation on any machine.
5. One change per commit. `cargo make check` and the constant-time analysis pass before each.
6. A change that leaves libdecaf gets a doc comment, a row in `research/LIBDECAF-MAP.md` and a
   line in the README History.
7. `unsafe` and `cpufeatures` enter only with track C, in one module per backend.

## Track A: portable algorithms

### A1. Inversion by constant-time binary GCD

- **Source:** Pornin, "Optimized binary GCD for modular inversion" (2020), listed as [Por20].
  Mahboubi and others (2026) prove its correctness, listed as [MMSV26]. Implementation to read:
  crrl, `backend/w64/gf448.rs:1263-1422` (inventory 2.2).
- **Applies to:** the one plain inversion at the end of an X448 call, of an X448 key generation,
  of an Ed448 key generation and of a signature. It does not apply to square roots.
- **Projection**, from the primitive figures above, conversion between limb forms not counted:

| Operation | M4 | Best rival | EPYC | Best scalar rival | Xeon | Best scalar rival |
|---|---:|---:|---:|---:|---:|---:|
| X448 public key | 16.5 | 18.23 | 45.9 | 51.00 | 37.8 | 45.26 |
| X448 shared secret | 58.8 | 68.20 | 171.6 | 170.34 | 141.8 | 150.73 |
| Ed448 key generation | 17.2 | 18.75 | 47.5 | 51.91 | 39.3 | 46.37 |
| Ed448 sign | 18.0 | 20.53 | 49.9 | 60.49 | 41.7 | 49.75 |

- **Risk:** the input is secret, so the constant-time analysis decides. crrl works on 7 limbs of
  64 bits and cx448 on 8 of 56, so the port is not verbatim. The gain shrinks by the conversion.
- **First step:** read crrl's routine and [Por20] together, and count what a version on our
  limbs costs.

### A2. Squaring

Done in `61e15baf1f4c`, and not as first planned.

- **fiat's formula was tried and rejected.** Inside our portable backend it made the operations
  built on squaring 4% to 6% slower on the M4. Its lead in the harness came from being inlined
  into the benchmark loop, where our squaring is a call.
- **What that showed instead:** as a call, each squaring of a chain passes its result through
  memory. A square root is a chain of 445 squarings, each waiting for the one before.
- **The change:** the squaring is inlined into `sqrn`, so the limbs stay in registers along a
  chain. Decoding, encoding and the map from a hash are 24% to 30% faster on all three machines,
  verification 4% to 5%, and the X448 shared secret 3% to 4%.

### A3. Verification with half-size scalars

Done on 2026-12-16.

- **Sources:** the lattice reduction is Algorithm 4 of Pornin, "Optimized lattice basis reduction
  in dimension 2, and fast Schnorr and EdDSA signature verification" (2020). The equation with
  three points is from Antipa and others (2005), section 4. The steps on words and the split of
  the generator scalar at bit 225 follow crrl.
- **Measured:** verification is 21% faster on the EPYC and 18% faster on the Xeon.
- **Bound on the loop:** the paper bounds its Algorithm 3 at `1 + 4 * ceil(log2 l)` iterations
  and gives no separate bound for Algorithm 4. The reduction therefore gives up after 1785 steps,
  and verification then takes the full multiplication, so an input chosen by a signer cannot
  keep a verifier in the loop.
- **Accept and reject decisions** are unchanged. Every Wycheproof vector, the RFC vectors, all
  912 single-bit changes and the low-order points run through both paths and are compared.
- **Cost:** a second table of 32 multiples of `2^225 * B`, 6 KB.

### A6. Verification, second pass

rind (`kixel-ai/rind` as of 2026-12-16, `rind/src/low/generic/curve448.rs`) verifies in
45.5 µs on the M4 with a decoded key, in portable code, against our 51.2 µs. Both use scalars
of half the length. Read on 2026-12-17, its `ed448_verify_vartime` differs from ours in two
places, neither measured in our code yet:

- **Wider generator tables.** Two static tables of 64 odd multiples with a width of 8, where
  ours have 32 with a width of 6. That is about 25 additions for each half of the generator
  scalar in place of about 32, for 12 KB more of constants.
- **The split of the scalar.** rind calls a division-free half-GCD (`half_gcd_split_448`). Ours
  is the lattice reduction of Pornin, about 158 steps of five shifted additions on average. Its
  share of a verification is not measured.

First step: time our lattice reduction alone, and count the additions of both verifications on
the same input. Then decide between the two changes by their measured share.

### A4. Table lookup that the compiler vectorizes

Tried on 2026-12-16 and not merged. The masks were computed before the loop behind one barrier,
and the lookup was kept out of line, so that the compiler masks in vector registers only.

- **Machine code:** instructions per table entry fell from 53 to 36 on aarch64 and from 55 to
  42 on x86-64 for the fixed-base table (libdecaf: 30 and 58).
- **Measured:** the fixed-base multiplication was 2.5% slower on the EPYC in a clean run, and
  1% to 2% slower on the M4 in a noisy one. The Xeon run was too noisy to read.
- **Conclusion:** fewer instructions did not make it faster, so the lookup stays as it is. Tests
  that check the lookup and the insert at every index came out of this and are merged.
- **Left open:** the insert, used only by the dual multiplication, fell from 157 to 38
  instructions per entry on aarch64. No benchmark covers that function, so it is not merged.

### A5. Differences left from the audit of the port

Read on 2026-12-16 from the machine code. None is worth a change.

| Item | Finding |
|---|---|
| The fixed-window table is written twice | About 1,300 instructions in a multiplication of about a million |
| Each `Choice` costs a call | 2 calls per ladder step of about 2,900 instructions, 1 to 3 per window elsewhere |
| Field elements aligned to 8 bytes | The same loads on aarch64 for any alignment. On x86-64 the same count with unaligned moves |

## Track B: code generation

### B1. Squaring on aarch64 against libdecaf

Dropped. The gap was an artifact of the harness, see the corrections above.

### B2. Stack stores in the x86-64 field on AMD

Measured: 40 stack stores against 16 in a multiplication, 9% to 10% slower than libdecaf on the
EPYC, faster on the Xeon (`bytecode/`). Two untested ideas: limb sums as arrays, and a product
order with fewer live values. High risk, since a gain on one vendor has so far been a loss on
the other. If A2 adopts another squaring formula, repeat the reading before any work here.

### B3. wasm32 backend choice

The 64-bit backend makes 48 library calls per multiplication on wasm32. Measure both limb
widths under wasmtime and select the faster. Backend selection only.

## Track C: vector backends

Decision of 2026-12-16: cx448 gets a vector implementation on every backend where it
is worth it. Writing one ourselves is acceptable. Each must be constant time, use intrinsics
(`core::arch`, no assembly), and pass the full tests.

This lifts the earlier limit that a vector backend needs an existing reference. Rule 1 still
holds for mathematical claims: a bound or an identity we rely on is cited or machine-checked,
not asserted.

### Candidates

rind is a second reference, found on 2026-12-17: `rind/src/low/x86_64/curve448_ifma.rs`, licence
"Apache-2.0 OR ISC OR MIT-0". It runs Ed448 on AVX-512 IFMA with 10 limbs in the mixed radix
(45, 45, 45, 45, 44) twice, and holds the four coordinates of one point in the four lanes, as
the vector backends of curve25519-dalek do. On the Xeon it signs in 33.7 µs and verifies with a
decoded key in 65.0 µs, against 31.8 µs and 104.6 µs (with decoding) for hp-ecc-vec and 42.8 µs
and 127.1 µs for cx448.

| Backend | Reference to read | What is known |
|---|---|---|
| AVX2, x86-64 | hp-ecc-vec (BSD-3-Clause), inventory 1.5. Faz-Hernández, López, Dahab, ACM TOMS 45(3), 2019. Hışıl and others (2022), four-way ladder. Faz-Hernández and López (2026). All stored | Measured potential in note 47: 1.2 to 1.7 times over cx448 today (first table) |
| AVX-512 IFMA, x86-64 | rind, `curve448_ifma.rs` | Measured: the fastest Ed448 on the Xeon. Only the Xeon of our machines has IFMA |
| NEON, aarch64 | None found (note 47) | Unknown. Own design. The scalar multiplier of the M4 is strong, so the gain is not assured |
| NEON, 32-bit ARM | libdecaf `arch_neon`, inline assembly, limbs interleaved in pairs (inventory 1.1) | No machine of ours measures it |
| simd128, wasm32 | None found | Unknown. Depends on B3 |

### Shape of the work

Four field elements side by side in 28-bit limbs, with the point formulas packed to fill the
lanes, is the published design for AVX2. It is a second arithmetic, not a faster copy of the
scalar one, so the point formulas and the ladder are written again for it.

### Gate per backend: is it worth it

Before a backend is built in full, one prototype of its field multiplication and squaring is
measured against the scalar backend on the target machine. The backend goes ahead when the
prototype, scaled by the operation counts of the ladder and of the fixed-base multiplication,
predicts at least 15% on a whole operation. The threshold is a proposal.

### Requirements, from the decision

| Requirement | How it is met |
|---|---|
| Constant time | Probes in the cargo-checkct driver for every vector routine that sees a secret. Note 37 found "unknown" verdicts for AVX2 code in the tool, so this must be tried on the prototype, before the backend is written. A backend whose probes cannot be made conclusive does not ship |
| Intrinsics | `core::arch` only. `unsafe` confined to one module per backend, each block with its full SAFETY argument. `forbid(unsafe_code)` becomes `deny` |
| Run-time selection | `cpufeatures`, in the RustCrypto way, with the enum around whole operations that was agreed for the backend architecture. Not needed where the feature is in the target baseline (NEON on aarch64) |
| Full testing | The existing per-backend test macro runs every field test on the vector field. Each vector routine is compared with the scalar backend on random and on boundary inputs. The RFC and Wycheproof vectors run once per selectable backend. CI runs each backend, under emulation where no runner has the feature. Mutation runs as for the scalar backends |

### AVX2 gate, measured on 2026-12-17

The prototype is `src/field/avx2.rs` on the branch `exp/avx2`: four field elements in 16 limbs
of 28 bits, behind the `hazmat` feature, used by no operation. Build with `hazmat,zeroize`,
fastest of three passes, nanoseconds. The Xeon ran under a load average of 120 to 380.

| Primitive | EPYC 7302P | Xeon 8358P |
|---|---:|---:|
| Scalar multiplication, one call | 47.5 | 40.6 |
| Scalar squaring, one call | 38.3 | 34.1 |
| Scalar squaring, in a chain of 100 | 27.8 | 22.8 |
| Four-way multiplication, one call | 79.0 | 61.4 |
| Four-way multiplication, one Karatsuba level, one call | 98.4 | 71.9 |
| Four-way squaring, one call | 64.5 | 49.8 |
| Four-way squaring, in a chain of 100 | 47.5 | 35.5 |
| Four-way `add_nr` and `sub_nr`, two calls | 65.5 | 53.7 |
| Four-way conditional swap, one call | 20.4 | 12.8 |
| Three copies of a four-way element, no operation | 19.7 | 13.7 |

- **A call from the benchmark costs 14 to 17 ns for a four-way value**, since 512 bytes are
  copied three times. The chain of squarings is the one figure without it.
- **In a chain, four squarings in the vector take 2.3 (EPYC) and 2.6 (Xeon) times less** than
  four scalar ones, not 4 times. The multiplication has 144 `vpmuludq` in 661 instructions, of
  which about 300 move registers to and from the stack.
- **Prediction, arithmetic on these figures:** X448 shared secret 126 to 151 µs on the EPYC
  (today 180.4) and 96 to 117 µs on the Xeon (today 148.5). Ed448 signing 41 to 46 µs on the
  EPYC (today 49.2) and 35 to 39 µs on the Xeon (today 42.5), with one point in the four lanes.
  The low end of each range estimates the additions from their instruction count, the high end
  takes them as measured through the benchmark.
- **Verdict:** X448 passes the gate of 15% on both machines at both ends. Signing passes it
  only at the low end. Neither reaches hp-ecc-vec on the EPYC.
- **Before the backend is built:** one ladder step inside a single function with AVX2, to
  replace the estimate of the additions by a measurement, and a multiplication with fewer
  moves.

### AVX2 constant-time evidence, measured on 2026-12-18

- **Why the first trial failed.** cargo-checkct models `cpuid` as a processor without
  optional features, so the probes of the four-way field passed without entering it. With AVX2
  enabled at build time, BINSEC stopped at three instructions outside the vector arithmetic:
  `vextractf128` and `vpermpd` from auto-vectorised scalar code, and `vtestps` in Keccak's
  detection. It decodes every instruction of `mul`, `sqr` and `swap_pairs`.
- **`cargo make checkct-avx2`** runs the x86-64 probes of the default build again with a
  `cpuid` that reports AVX2 (`checkct/cpuid-avx2.binsec`). All 55 are secure, and the probes of
  the four-way field must reach `field::avx2::load`.
- **The check can fail.** A load indexed by a secret lane, planted in the four-way
  multiplication, is reported as a leak by `checkct-avx2`, while `checkct` alone passes it. A
  model without the AVX2 bit fails the four-way probes as taking the fallback path.
- **Still open.** Whether BINSEC lifts every vector instruction of the backend correctly:
  binsec/binsec#61 reports two 256-bit forms as mislifted. AVX-512 is not decoded at all, so
  IFMA still needs another method.

### AVX2 ladder step, measured on 2026-12-18

The first item the gate left open is `ladder_step` in `src/field/avx2.rs` (`a044316`), probed in
`6a6497c` and measured in `01de670`. Raw output, scripts and machine code are in note 51. The M4
runs no AVX2 code and was not measured.

- **The step** is Algorithm 8 of Nath and Sarkar, with `X2, Z2, X3, Z3` in the lanes and a base
  of `0, 0, 1, x_1`: two four-way multiplications, a squaring of all four lanes, the constant
  `(A + 2) / 4 = 39082` with `BB`, and two Hadamard transforms. It is one function with AVX2,
  but `mul` and `sqr` remain calls from it: LLVM does not inline them, and `#[inline(always)]`
  is an error with `#[target_feature]`. Its own code is about 600 instructions, so a step
  executes about 2,400, against about 4,000 for the loop body of the scalar ladder.
- **Tests:** the step equals the scalar step on random and boundary states, and 448 steps equal
  `decaf_x448`. All 15 injected faults (wrong lane, operand order, dropped carry, wrong
  constant) fail a test.
- **Constant time:** `checkct` 264 of 264 and `checkct-avx2` 56 of 56 secure. The new probe
  reaches `ladder_step` and `mul`. Its first form was `unknown`: BINSEC rejects
  `vbroadcastf128`, `vblendps` and `vpermpd`, the forms LLVM gives a lane move whose value only
  passes through memory. Each lane move now shares a loop with an integer addition. That is a
  property of the compilers used here, so the backend must check it with each compiler.
- **The scalar step** has no function of its own. A copy of the loop body in the benchmark crate
  makes 9 calls that `decaf_x448` inlines, so it is discarded. The scalar iteration below is the
  shared secret less the Fermat chain and one multiplication, over 448. About 700 instructions
  outside the loop are not measured.

Fastest of three passes, binary of `01de670`, nanoseconds unless marked:

| | EPYC run 2 | EPYC run 3 | Xeon run 2 | Xeon run 3 |
|---|---:|---:|---:|---:|
| Load average | 1.06 to 2.13 | 1.05 to 2.92 | 7.63 to 43.85 | 26.54 to 104.01 |
| X448 shared secret, µs | 180.39 | 180.09 | 149.34 | 149.06 |
| Fermat chain, µs | 12.82 | 12.84 | 10.60 | 10.81 |
| Scalar iteration, derived | 373.9 | 373.2 | 309.6 | 308.5 |
| Four-way step | 305.8 | 284.2 | 241.1 | 242.5 |
| Four-way swap and step | 342.2 | 325.3 | 255.4 | 255.1 |
| Copy of a four-way value | 19.6 | 19.6 | 13.5 | 14.3 |

The prediction replaces the 448 scalar iterations by four-way swaps and steps, once as measured
and once less the copy the benchmark adds to each call:

| X448 shared secret | EPYC run 2 | EPYC run 3 | Xeon run 2 | Xeon run 3 |
|---|---:|---:|---:|---:|
| As measured | 166.2 µs, 7.9% | 158.6 µs, 11.9% | 125.1 µs, 16.3% | 125.1 µs, 16.1% |
| Less the copy | 157.4 µs, 12.7% | 149.8 µs, 16.8% | 119.0 µs, 20.3% | 118.7 µs, 20.3% |

- **Verdict:** X448 passes the gate of 15% on the Xeon at both ends in both runs. On the EPYC it
  fails as measured in both runs, and passes less the copy in one. The step as built does not
  pass the gate on the EPYC.
- **Code layout on the EPYC:** a binary of `e93a5be`, with the same library code and other
  benchmarks, measured the four-way swap and step at 301.3 and 301.9 ns in two runs, a
  prediction of 18% to 23% with the Fermat chain of `01de670`. It also takes 83.5 ns for the
  one-call squaring, against 64.5 ns in `01de670`, in every pass. Within one binary the step
  spreads by 4% to 12% between passes. As in the open question from A1, a difference of this
  size can come from code placement alone.
- **Counters on the EPYC** (`perf stat`, user space, 5 s each, 3.29 GHz): the four-way swap and
  step runs at 2.63 instructions per cycle in `01de670` and 2.87 in `e93a5be`, the step alone at
  2.94 and 2.81. The four-way multiplication runs at 3.43 and the X448 shared secret at 3.16 in
  both binaries.
- **Against the gate's estimate** of 126 to 151 µs on the EPYC and 96 to 117 µs on the Xeon:
  the scalar iteration is below 5 M + 4 S of the one-call figures (374 against 391 ns, 310
  against 339 ns), and the four-way step costs 62 to 83 ns (EPYC) and 69 ns (Xeon) more
  than its two multiplications and its squaring by their one-call figures.
- **Item 2, a multiplication with fewer moves,** was left, because the step predicts less than
  15% on the EPYC. A reading made before the measurement found no reviewable change. The
  multiplication has 659 instructions on the servers' compilers, with 144 `vpmuludq`, 96 stores
  to the stack and 223 stack accesses in all. hp-ecc-vec's product of the same design, built by
  clang 19 for the EPYC, has 801 instructions and 243 stack accesses, and 120 when clang may
  use the 32 registers of AVX-512VL on the Xeon. Three orders that sum the columns as in
  equation (14) of Nath and Sarkar need 181 to 194 stack accesses against 173 for the present
  code (rustc 1.100.0).
- **Not tried:** the squaring of two lanes of Nath and Sarkar (56 `vpmuludq` in place of 108),
  their dense packing for the transforms, and `mul` and `sqr` inlined into the step.

### AVX2 ladder step, the items not tried and the gate settled, measured on 2026-12-18

This section takes up the three items the section above left, and replaces its verdict for the
EPYC, which rested on one binary. The squaring of two lanes is in `4767408`. Raw output, the
counting harness, the scripts, the discarded variant and the machine code are in note 51. The
M4 runs no AVX2 code and was not measured.

**How the figures are taken.** Two effects outside the code move the four-way step by more
than the margin of the gate:

- **Code layout.** Linking the same build in another order moves the swap and step from 904 to
  969 cycles on the EPYC and from 791 to 844 on the Xeon (four layouts each, address
  randomisation off).
- **Address randomisation.** Six starts of one binary spread by up to 16.6% on the EPYC and
  15.0% on the Xeon, and by 0.2% to 2.7% with `setarch -R`, apart from one outlying start on
  the loaded Xeon. The fastest of three passes of one binary therefore picks a lucky start. In
  two runs of the same binary it moved by up to 13%.

The harness in note 51 runs one benchmark body many times in one process and `perf stat`
counts the user-space cycles, the instructions and the task clock, less a run of zero
iterations. Each build is linked in 21 layouts (lld `--shuffle-sections` with seeds 1 to 20,
and the default order), and each layout runs six times, with address randomisation on as in
use. Within a layout the builds alternate. That gives 126 runs per body and build. The
instructions per iteration are the same in every run, so the spread is in the cycles alone.

- **The verdict rests on** the median of the 126 runs in wall time (task clock), with a 95%
  interval from a bootstrap that resamples the layouts. The median describes a typical program
  and start, which the library cannot choose. Wall time is used because the Xeon runs the
  four-way code at a lower clock than the scalar code (3.25 against 3.35 GHz), so that its
  cycles give the four-way code 2 points more gain than its time does. On the EPYC the two
  agree within 0.1 points.
- **Load averages:** EPYC 0.85 to 1.22. Xeon 25.89 to 102.15, from other users of the machine.
  An earlier run on the Xeon at 1.24 to 2.21 (33 runs per body) gave the same prediction for
  the step without item 2 within 0.5 points.

**Item 1, the calls from the step to `mul` and `sqr`.** On the servers' compilers the step has
605 instructions and calls `mul` (659) twice and `sqr` (489) once, 2,412 in all. A call costs a
`call`, a `ret`, two or three `lea` and the callee's adjustment of the stack pointer: about 7
instructions, 0.8% of the step. `mul` and `sqr` save no registers and need no `vzeroupper`.
They load their operands and store their results through pointers, 163 accesses per step, but
the step keeps these values on its stack anyway, since the 16 limbs of one value fill all 16
registers.

- `#[inline]` on `mul` and `sqr` changes nothing: LLVM does not inline a function of 600
  instructions with two callers. `#[inline(always)]` is a compile error with
  `#[target_feature]`.
- One copy per call site, through a constant parameter that only names the site
  (`variants/inline-by-site.patch` in note 51), gives each copy one caller, and LLVM inlines it.
  The step becomes one function of 2,361 instructions (51 fewer) with 983 memory accesses (20
  more). Measured, it is slower: the median step takes 1,220 cycles against 919 on the EPYC
  (+33%) and 808 against 756 on the Xeon (+7%), 33 runs each. On the EPYC its micro-ops come
  from the decoder (2,476 of 2,569 per step) where the called form takes most or all of them
  from the op cache. The likely cause is size: the inlined step is 2,361 instructions of
  straight code, against 1,753 for the step and its callees together. Dropped.
- Not tried, because they fall outside the rules: a macro that repeats the body of the
  multiplication (a decision for the user), the body in an `#[inline(always)] unsafe fn`
  without `#[target_feature]` (a new unsafe pattern), and LLVM's inline threshold as a build
  flag (not in the library's control). Each would put the same code into the step as the copy
  per site, so the machine code gives no reason to expect a gain.

**Item 2, the squaring of two lanes,** by the arrangement of Nath and Sarkar, section 6. Lanes 0
and 1 take the high limbs of lanes 2 and 3, then their sums of low and high limbs in reverse
order. The squaring takes 56 `vpmuludq` in place of 108 and adds 38 lane moves, as the paper
counts. LLVM merges the 16 copies and blends into 16 `vperm2i128`.

- **Reading:** the step and its callees drop from 2,412 to 2,261 instructions (6.3%), from 398
  to 346 `vpmuludq`, and from 759 to 713 stack accesses. A gain is predicted on both servers.
- **Tests:** lanes 2 and 3 equal `arch_32` and the scalar backend on random and boundary
  operands, and the step tests pass. All 9 injected faults (wrong lane, operand order, a dropped
  term, a wrong constant) fail a test. The routine has no carry of its own.
- **Constant time:** `checkct` 264 of 264 and `checkct-avx2` 56 of 56 secure. The probe of the
  step covers the new code: in the build of the analysis it is inlined into `ladder_step`,
  with its 16 `vperm2i128`, which BINSEC decodes.

Median per iteration of the harness loop, which adds a copy of the state (158 and 160
instructions, 43.5 cycles on the EPYC and 30.2 on the Xeon). Intervals are for the change
against `b3766c2`:

| | EPYC `b3766c2` | EPYC `4767408` | Xeon `b3766c2` | Xeon `4767408` |
|---|---:|---:|---:|---:|
| Step, cycles | 926.0 | 911.0 | 777.0 | 717.1 |
| Step, instructions | 2,595 | 2,456 | 2,596 | 2,457 |
| Step, ns | 281.3 | 276.7, -1.6% (-5.6% to +2.7%) | 237.7 | 220.2, -7.4% (-9.5% to -4.2%) |
| Swap and step, cycles | 1,016.1 | 1,013.1 | 841.4 | 765.3 |
| Swap and step, ns | 308.6 | 307.7, -0.3% (-4.0% to +5.2%) | 258.6 | 235.1, -9.1% (-11.3% to -5.7%) |

- **Rule 4:** the change gains 9.1% on the swap and step and 7.4% on the step on the Xeon. On
  the EPYC its medians gain 0.3% and 1.6%, and the intervals cannot tell a change of a few
  percent either way. The operations it leaves alone differ by -0.9% to +0.9% on both
  servers, in this run and in a run of 11 layouts that measured every benchmark body. Kept.
- **Why the EPYC does not follow the reading:** over the 21 layouts, one start each, the share
  of micro-ops that come from the decoder instead of the op cache correlates with the cycles of
  the step (0.54 to 0.72). The fastest layouts take all their micro-ops from the op cache, and
  there the step takes 855 cycles before the change and 835 after (2.3% less). Why the op cache
  of Zen 2 misses this code in some placements is not established.

**Item 3, dense packing for the transforms,** was not done. It was to follow only if the EPYC
still fell short of the gate after items 1 and 2, and by the figure the verdict rests on it
does not.

**The X448 prediction, restated.** The prediction replaces the 448 scalar iterations by
four-way swaps and steps: Fermat chain, one multiplication and 448 swaps and steps against the
shared secret, medians in the same binaries:

| | EPYC `b3766c2` | EPYC `4767408` | Xeon `b3766c2` | Xeon `4767408` |
|---|---:|---:|---:|---:|
| X448 shared secret, µs | 180.4 | 181.0 | 148.7 | 147.4 |
| Fermat chain, µs | 12.82 | 12.83 | 10.68 | 10.70 |
| Predicted, µs | 151.1 | 150.7 | 126.6 | 116.1 |
| Gain, as measured | 16.3% (14.1% to 18.8%) | 16.7% (14.2% to 18.5%) | 14.9% (13.5% to 16.2%) | 21.2% (19.4% to 22.4%) |
| Gain, less the copy | 19.5% | 20.0% | 17.6% | 24.0% |

- **Verdict:** with `4767408`, X448 passes the gate of 15% on both servers by the median: 16.7%
  on the EPYC and 21.2% on the Xeon. On the Xeon the whole interval lies above the gate. On
  the EPYC its lower end, 14.2%, lies below it. The verdict of the section above, a failure on
  the EPYC, came from the binary of the benchmarks, which sits in the slow quarter: its swap
  and step takes 325 ns, against a median of 309 ns over the 126 runs.
- **Not measured:** the conversion into and out of the four-way form, the about 700
  instructions outside the loop of `decaf_x448`, and the four-way code inside a real ladder
  loop, whose layout differs again.

**Recommendation: build the X448 backend,** under track C with `cpufeatures` (rule 7), with three
conditions:

1. Accept it only on the method above: the median over many layouts and starts of the real
   `decaf_x448` path, on both servers, against the scalar code in the same binaries.
2. Keep the code of the ladder loop small, with one multiplication function called from the
   step. On the EPYC the step is fastest where its micro-ops come from the op cache, and the
   inlined form, a third larger, lost that.
3. If the backend measures below 15% on the EPYC, try the dense packing (item 3) before
   giving up. That outcome is a decision for the user.

### AVX2 X448 backend, measured on 2026-12-18

The recommendation above is built in `f258ae4` to `e4ef010`. Raw output, the harness, the
scripts and the machine code are in note 52. The M4 runs no AVX2 code, and only its portable
ladder was measured.

- **The backend.** `decaf_x448` matches on an enum that `Backend::detect` fills at run time: the
  four-way ladder where `cpufeatures` finds AVX2, the portable ladder of libdecaf otherwise.
  The four-way ladder is Algorithm 7 of Nath and Sarkar on the step of the sections above, with
  the scalar conditioning and the final swap of the portable ladder. It converts `X2` and `Z2`
  out of the four-way form and inverts with the Fermat chain of the portable ladder.
- **The loop** calls `swap_pairs` and `ladder_step`, and `mul` stays one function, called twice
  from the step (condition 2). The loop copies the 512 bytes of the state with `memcpy` after
  each step. An in-place step, tried and discarded, moved the copy into the step.
- **The read-out** of the four-way form compiled to `vextractps`, which BINSEC cannot interpret.
  It now reads lanes of 64 bits and keeps their low halves outside the AVX2 code.
- **Dead code.** The four-way addition, subtraction, full and repeated squaring, and the wrapper
  of the multiplication compile only for the tests, since the ladder uses none of them. Their
  benchmarks and the probes `field_x4_mul` and `field_x4_sqr` are gone. `mul` itself stays
  covered by the probes of the step and of X448. Without `hazmat` and without the allowance of
  the hazmat modules, `src/field/avx2.rs` has no dead code on x86-64.
- **Tests:** 211 tests with limbs of 56 bits and 203 with limbs of 28 bits pass on both servers.
  The RFC 7748 vectors, the iteration of 1,000 included, and every Wycheproof X448 vector run on
  both backends. The four-way ladder equals the portable one on 25 pairs of edge inputs and on
  64 random pairs. The workflow is unchanged. On its x86-64 runners the tests run both
  backends, and they fail on a runner without AVX2. The branch has not run in CI.
- **Faults:** 13 of 15 injected faults fail a test: wrong lanes, an inverted swap mask, dropped
  terms and skipped iterations in the ladder, and two in the read-out. The other two cannot
  change a result. One drops the final swap, which does nothing, since RFC 7748, section 5,
  clears the two low bits of the scalar. The other makes the dispatch take the portable ladder
  on AVX2, and `checkct-avx2` fails it as taking the fallback path.
- **Constant time:** `checkct` 262 of 262 and `checkct-avx2` 54 of 54 secure. With AVX2 the X448
  probes reach the four-way code and visit 1,296,145 instructions. Without it they take the
  portable ladder, 1,883,479 instructions.

**How the figures are taken.** As in the section above: 21 layouts and 6 starts of each, address
randomisation on, the median in wall time with a 95% interval from a bootstrap over the layouts.
The measured tree adds a public copy of the portable ladder, whose machine code equals that of
`decaf_x448` at `6e69e12`. The machine code of `decaf_x448` in the measured tree equals that of
`e4ef010` on both servers. The X448 shared secret is `decaf_x448`. `x448()` adds the check of the
peer's point, which both paths share, so its gain is taken against the portable ladder plus that
check.

| | EPYC 7302P | Xeon 8358P |
|---|---:|---:|
| Load average | 0.25 to 1.08 | 8.54 to 16.63 |
| Portable ladder, µs | 180.1 | 147.1 |
| Four-way ladder, µs | 147.0 | 116.7 |
| Gain, X448 shared secret | 18.3% (16.4% to 20.7%) | 20.7% (20.3% to 22.1%) |
| Gain, `x448()` | 18.1% (16.3% to 20.1%) | 20.8% (20.3% to 22.2%) |
| Instructions, portable and four-way | 1,881,603 and 1,293,067 | 1,881,603 and 1,293,518 |
| Cycles, portable and four-way | 592,924 and 483,939 | 494,949 and 382,690 |

- **Verdict:** the backend meets condition 3. It gains 18.3% on the X448 shared secret on the
  EPYC by the median, and the whole interval lies above 15%. On the Xeon it gains 20.7%. Both lie
  within the predictions of the section above (16.7% and 21.2% as measured, 20.0% and 24.0%
  less the copy).
- **Spread on the EPYC:** the four-way ladder takes 435,337 to 538,227 cycles over the 126 runs,
  the portable ladder 588,304 to 599,788. The dependence on code placement found for the step
  remains in the whole operation.
- **The M4:** `decaf_x448` there inlines the portable ladder with a different register
  allocation, 762 instructions against 771 at `6e69e12`. It takes 60.10 µs against 60.05 µs,
  fastest of three alternating passes of the criterion benchmark, one layout each.
- **Against hp-ecc-vec** in the first table, a C timing loop comparable to a few percent at
  best: 147.0 against 153.6 µs on the EPYC, 116.7 against 94.9 µs on the Xeon.
- **Not done:** the four-way Fermat chain, the binary GCD after the four-way ladder, a step
  without the copy of the state, and the dense packing (item 3). Mutation testing is not set up
  in this repository, and the injected faults stand in for it.

### AVX2 X448 ladder, intermediate values cleared, measured on 2026-12-19

With `zeroize`, the portable ladder clears every local that held a secret. The four-way ladder
of the section above cleared its state and the coordinates it read out, and nothing else.
`1e0f2a3` to `53ddb80` close that gap. Raw output, the scripts, the variant not chosen and the
machine code are in note 53. The M4 runs no AVX2 code and was not measured.

- **The read-out.** `limbs` and `elements` clear the two buffers they fill from the registers,
  128 stores of zero in each X448.
- **The step.** `ladder_step` keeps `abdc`, `abab`, `products`, `h`, `factors`, `squares` and
  `left` in a `LadderScratch` of its caller, 3,584 bytes. `decaf_x448_avx2` clears it once after
  the loop, as the portable ladder clears `t1` and `t2`. Clearing inside the step would add 112
  stores to each of the 448 steps, and was not built.
- **No copies.** `mul`, `sqr_second_pair`, `carry_columns` and `mulw_add` write their result
  through a pointer. With returned values LLVM built `products` and `left` on the stack of the
  step and copied them into the scratch with `memcpy`. The last multiplication writes the next
  state in place, so the loop no longer copies the 512 bytes of the state after each step, and
  no temporary of the loop keeps the last state.
- **Machine code,** the same counts on both servers' compilers: the step has 931 instructions
  and 167 stores of a register, against 946 and 175. Its frame shrinks from 4,352 to 736 bytes.
  `mul` keeps its 614 instructions. X448 takes 1,251,240 instructions, 3.2% fewer.
- **Without `zeroize`** the library holds no clearing code: `elements` has the 176 instructions
  of `c9a9f44`.
- **Tests:** 210 tests with limbs of 56 bits and 202 with limbs of 28 bits pass on both servers.
  A new test runs a step, requires every value of the scratch to be nonzero, and requires all
  of them to be zero after `zeroize`.
- **Faults:** 7 of 10 injected faults fail a test: three that skip one value in the clearing of
  the scratch, one that skips all, and three in the step. The other three drop the clearing of
  the scratch in `decaf_x448_avx2` and of each read-out buffer. No test can see a local of
  another function, and the machine code shows these calls and stores.
- **Constant time:** `checkct` 314 of 314 and `checkct-avx2` 54 of 54 secure, with `x448` and
  `x448_base` on the four-way path. The driver builds without `zeroize`. A run with `zeroize`
  added to the driver gives the same verdicts.

**How the figures are taken.** As in the two sections above: 21 layouts and 6 starts of each,
address randomisation on, the median in wall time with a 95% interval from a bootstrap over the
layouts, built with `hazmat,zeroize`. Both commits are measured in one run, alternating within a
layout. The portable ladder is the public copy the measured trees add. Its machine code is the
same in both trees, and it measures 0.4% and 0.5% slower in the tree of `53ddb80`.

| | EPYC 7302P | Xeon 8358P |
|---|---:|---:|
| Load average | 1.00 to 3.23 | 1.54 to 4.20 |
| Portable ladder, µs | 180.0 | 146.1 |
| Four-way ladder, `c9a9f44`, µs | 148.1 | 115.8 |
| Four-way ladder, `53ddb80`, µs | 139.8 | 113.6 |
| Change | -5.6% (-8.0% to -3.1%) | -1.9% (-3.5% to +0.9%) |
| Gain over the portable ladder, `c9a9f44` | 17.7% (15.6% to 19.6%) | 20.7% (19.6% to 22.9%) |
| Gain over the portable ladder, `53ddb80` | 22.6% (21.0% to 23.9%) | 22.7% (21.9% to 23.4%) |
| Cycles, `c9a9f44` and `53ddb80` | 487,386 and 460,112 | 380,668 and 373,227 |

- **Verdict:** the clearing costs nothing. The four-way ladder is 5.6% faster on the EPYC, and
  on the Xeon its median is 1.9% lower with an interval that includes no change. It keeps 22.6%
  over the portable ladder on the EPYC, above the gate of 15%.
- **`x448()`,** which runs the same ladder: -5.3% (-7.4% to -3.6%) on the EPYC and +0.4% (-1.1%
  to +2.4%) on the Xeon. The two bodies differ by up to 2% in one binary on the Xeon, more than
  the 1,072 instructions between them explain, so its medians are no finer than that.

**The sums before their reduction are not in the scratch.** The step names nine values: the
seven above, and the outputs `sums` and `copies` of each Hadamard transform, which hold `A`,
`B`, `D`, `C` and then `DA + CB`, `DA - CB` before the weak reduction. A scratch with all nine
adds their 48 stores and more: the step grows to 1,019 instructions and 236 stores. Two runs
of both forms against `c9a9f44`, change of the X448 shared secret:

| | EPYC, run 1 | EPYC, run 2 | Xeon, run 1 | Xeon, run 2 |
|---|---:|---:|---:|---:|
| Load average | 1.00 to 1.91 | 1.00 to 2.90 | 1.58 to 3.03 | 4.07 to 21.32 |
| Nine values | -1.2% (-3.9% to +0.4%) | -0.4% (-3.5% to +1.4%) | +2.0% (+0.7% to +4.8%) | +2.2% (-0.4% to +5.7%) |
| Seven values | -4.8% (-7.0% to -2.0%) | -4.6% (-7.4% to -2.3%) | -0.9% (-2.6% to +2.1%) | -0.7% (-2.7% to +2.4%) |

- **Chosen: seven values.** Nine cost 2% on the Xeon, over the limit of 1% of rule 4, and 3% to
  5% against seven on both servers. The reduced values `abdc`, `abab` and `h` hold the same
  field elements and are cleared.
- **Open for the user:** whether the unreduced sums must be cleared at that price. The patch is
  in note 53.
- **Not cleared in either form:** the registers the step spills to its own frame, the frame of
  `mul` (1,384 bytes), and the registers. The portable field does not clear the frames of its
  multiplication either.
- **A lead, not pursued:** the copy of step 4 commutes with the weak reduction. Reducing once
  and copying after it brings the step to 861 instructions on the Mac's compiler, but LLVM then
  emits 4 `vpermpd`, which BINSEC rejects.

### Order within the track

1. AVX2, because it has a published design and a measured target.
2. NEON on aarch64, because the M4 is a machine we measure and track A alone may not hold the
   lead there.
3. AVX-512 IFMA, wasm simd128 and 32-bit NEON, each only after its gate.

## Track M: measurement

The goal cannot be claimed with the present harness.

| Gap | Action |
|---|---|
| hp-ecc-vec and rfc7748_precomputed are measured by a separate C timing loop | Link them into `bench448` through FFI, as libdecaf is |
| circl, Botan and wolfSSL are read but not measured | Add them, or state in the results that they are not compared |
| Three machines only: M4, Zen 2, Ice Lake | Name the machines the claim covers. No 32-bit, no Cortex-M, no newer AMD or Intel core |
| No figure with the `zeroize` feature on | One run of the harness with it |
| The Cortex-M4 results in the stored papers are assembly | Out of reach without assembly, which cx448 excludes |

## Order

1. **M:** hp-ecc-vec and rfc7748_precomputed in the harness, so that targets and results share
   one measurement. Done for the two servers.
2. **A1:** inversion. Done in `f2f786e`, except inside the X448 ladder, see the open question
   below.
3. **A2:** squaring. Done in `61e15baf1f4c`, in another form than planned, see A2.
4. **A3:** verification. Done.
5. Re-measure and restate this plan. Done on 2026-12-19, see the first section.
6. **A4, A5:** read and measured, nothing merged but tests. **B3** is open.
7. **C:** vector backends, AVX2 first. The constant-time trial on a prototype can start earlier,
   beside track A, because its outcome decides whether the track is possible.
8. **B2** only if the gap on AMD survives the steps above.

## Open question from A1

With the binary GCD at the end of the X448 ladder, the ladder loop itself ran 7% slower on the
M4 (59 µs against 55 µs), with the same instructions in both builds. The shared secret was 5%
slower on the M4 and only 2% faster on the servers, where the saved inversion is worth 6%. The
ladder therefore keeps the chain of libdecaf, and every machine keeps its earlier speed there.

Ruled out by measurement on the M4: inlining of the inversion, the alignment of field elements
(16 and 32 bytes), the size of the function (loop moved to its own function), and the placement
of functions and loops (all aligned to 64 bytes). The inversion itself takes the same time on
every input. The cause is not found. A ladder at the old loop speed with the new inversion
would be about 4% faster than today.

Consequence for the rules: an effect of this size without a change of instructions is larger
than the 1% to 3% that rule 4 uses. Until it is understood, a difference below 5% on one
operation is not evidence for or against a change by itself. It needs the reading of the
machine code to agree with it.

## What this plan does not promise

- That the projections hold. They are sums of measured primitives.
- That an AVX2 backend in Rust beats hp-ecc-vec, or that a NEON backend beats the scalar code
  on the M4. Each gate answers that before the work is done.
- That the constant-time tool can give a verdict on vector code. If it cannot, the requirement
  of the decision is not met, and the backend waits.
- Anything for platforms we do not measure.
- Left alone on purpose: the by-value doubling, which costs one copy and affects only the public
  `double`.

## Rejected on 2026-12-16, with figures

| Idea | Result |
|---|---|
| Thin run-time wrapper with AVX2, BMI2 and ADX around the scalar ladder | -1.0% EPYC, -4.4% Xeon |
| Carries without double-word shifts | -3% to -5% EPYC, +4% to +6% Xeon |
| One shared inlined doubling body | Lone doubling -4.8%, verification +1.0% |
| libdecaf's product order in the x86-64 multiplication | 8% slower in Rust (2026-12-15) |
| fiat's squaring formula in the portable backend | Squaring chains +5% to +6% on the M4 |
| Ladder products written straight into their destination | Shared secret +10% M4, +7% Xeon, +4% EPYC |

## Open decisions

1. Is 15% on a whole operation the right gate for a vector backend?
2. Which rivals and machines must the claim "fastest" cover (track M)?
