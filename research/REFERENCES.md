# cx448 literature: annotated bibliography

Every constant and assumption in the code has a row in `SOURCES.md`, which `check-constants.py` writes and checks against the stored sources.

Collected 2026-12-15. Scope: the p448 field, the Ed448-Goldilocks Edwards curve, Curve448 and X448, Ed448 signatures, Decaf448, hash-to-curve, and arithmetic modulo the group order.

## How to read this document

Every entry has a status.

- **Downloaded** means the file is in `research/papers/`, its type was checked with `file`, and the title on the first page was compared with the intended paper. The page count comes from `pdfinfo`. The SHA-256 is also listed in `research/papers.sha256`. Run `research/fetch-papers.sh` to download the files again and check the sums.
- **Not downloaded** means no file was obtained. The entry then states what the notes rest on. In most cases that is the ePrint abstract page, which was fetched and compared with the expected title and authors. Notes on such entries describe the abstract only. They are not a reading of the paper.

### Access limit that shaped this collection

The IACR ePrint server forbids automated PDF download. Its `robots.txt` disallows `*.pdf` for every client and a bot challenge returns HTTP 403 to `curl`. The abstract pages (`https://eprint.iacr.org/YYYY/NNN`) are allowed, so every ePrint number below was checked against the title and author metadata on its abstract page. PDFs were then taken from authors' pages, arXiv, HAL, journals with open access, NSF PAR, NIST and the RFC Editor. Papers that exist only on ePrint are listed as not downloaded with their URL. A person can fetch them in a browser.

The same limit applies to `www.iacr.org/archive`, `www.ams.org` and `core.ac.uk`, which also returned 403 to `curl`.

### Reference library paths

Paths under "Implemented in" are relative to `research/refs/`. They were checked to exist. Where a source file cites the paper, the line is given.

---

## 1. Curve and encodings

### [Ham15] Hamburg, "Ed448-Goldilocks, a new elliptic curve" (2015)

- Venue: IACR ePrint 2015/625 (number confirmed on the abstract page). The ePrint page gives the publication as the NIST ECC Workshop 2015.
- Source URL: https://www.shiftleft.org/papers/goldilocks/goldilocks.pdf
- Local file: `papers/hamburg-2015-ed448-goldilocks.pdf`, SHA-256 `86544903c7a752af691c8cda619e47869c2e9c8485e00886a96651c6a29c306c`
- Verified: title page text matched, 10 pages. Sections 1 to 6 were read in full.
- Notes: Section 3.2 defines p = 2^448 - 2^224 - 1 and gives the golden-ratio Karatsuba identity with phi = 2^224: (a + b phi)(c + d phi) = (ac + bd) + ((a + b)(c + d) - ac) phi mod p. This is the core of every fast multiplication for this field. The same section gives the limb choices: 16 limbs of 28 bits on 32-bit machines and 8 limbs of 56 bits on 64-bit machines. It also gives the headroom bounds. With 28-bit limbs, inputs below 2^28 * 5/4 allow one unreduced addition per multiplicand. With 56-bit limbs the paper states that reduced limbs can be magnified by a factor of up to 41 before the 128-bit accumulator can overflow. Section 3.2 also states that a 448-bit string reduced mod p has bias about 2^-224, and that scalars may be produced by truncating to 446 bits. Section 4 fixes the curve x^2 + y^2 = 1 + d x^2 y^2 with d = -39081, cofactor 4, and gives the base point. Section 5 states that the implementation works internally on the 4-isogenous twisted Edwards curve with a = -1 and d = -39082, uses signed all-bits-set combs for key generation and signing (5 combs of 5 teeth on 64-bit, 15 KiB), wNAF for verification and a Montgomery ladder for ECDH.
- Implemented in: `libdecaf/src/p448/arch_x86_64/f_impl.c`, `libdecaf/src/p448/arch_neon/f_impl.c`, `libdecaf/src/per_curve/decaf.tmpl.c` (comb and wNAF configuration at lines 38 to 46), `openssl/crypto/ec/curve448/arch_64/f_impl64.c`.
- Used in cx448: section 4 states that d = -39081 is not a square modulo p, which the completeness of the addition and the decoding in `src/edwards.rs` rest on. Section 3.2 is the source of the split at phi = 2^224 in the field multiplications. Rows in `SOURCES.md`.

### [Ham14] Hamburg, "Twisting Edwards curves with isogenies" (2014)

- Venue: author's note. The ePrint number was not checked.
- Source URL: https://www.shiftleft.org/papers/isogeny/isogeny.pdf
- Local file: `papers/hamburg-2014-twisting-edwards-isogenies.pdf`, SHA-256 `b7fea1bb29f38fd655cf510176034b80238376471920af9071eebac3d003c9a9`
- Verified: title page text matched, 4 pages. Sections 1 and 2 were read.
- Notes: Section 1 states the problem for fields with p = 3 mod 4. The a = -1 twisted Edwards addition costs 8 multiplications plus one by d, against 9 plus one by d for a = 1, but the a = -1 law is not complete because d or -d is a square. Section 2 gives the 4-isogeny from E(d, a) to E(d - a, -a): (x, y) maps to (2xy / (y^2 - a x^2), (y^2 + a x^2) / (2 - y^2 - a x^2)). Its kernel is the 4-torsion, so the image of an order 4q curve is the prime-order subgroup of the twisted curve, where the fast formulas have no exceptions. The cost is about one doubling. This is the map that takes edwards448 (d = -39081) to the internal curve with d = -39082. [CS25] shows that using it in verification changes the accepted signature set.
- Implemented in: `libdecaf/src/per_curve/decaf.tmpl.c` (`EDDSA_USE_SIGMA_ISOGENY`, line 46), `openssl/crypto/ec/curve448/eddsa.c` (comment at lines 124 to 128).

### [BL07] Bernstein, Lange, "Faster addition and doubling on elliptic curves" (2007)

- Venue: IACR ePrint 2007/286 (number confirmed). The conference venue was not checked.
- Source URL: https://cr.yp.to/newelliptic/newelliptic-20070906.pdf
- Local file: `papers/bernstein-lange-2007-faster-addition-doubling.pdf`, SHA-256 `1f8cc085bf5269c1e99b567e5fb918d227ef23a60da583bb369c9f9def6e3902`
- Verified: title page text matched, 20 pages. Sections 1, 3 and 4 were scanned for the operation counts.
- Notes: Section 3 proves that the Edwards addition law is complete when d is not a square. This is the property that edwards448 (a = 1, d = -39081 a non-square) has and its a = -1 twist lacks. Section 4 gives projective addition in 10M + 1S + 1D and mixed addition in 9M + 1S + 1D. The table on page 13 compares curve shapes. The formulas are superseded for speed by extended coordinates [His10], but the completeness theorem is the correctness basis for any code that adds arbitrary points of edwards448.
- Implemented in: `noble-curves/src/ed448.ts` and `crrl/src/ed448.rs` work on the a = 1 curve. The exact formula set was not traced to this paper.

### [BBJLP08] Bernstein, Birkner, Joye, Lange, Peters, "Twisted Edwards curves" (2008)

- Venue: IACR ePrint 2008/013 (number confirmed). The conference venue was not checked.
- Source URL: https://cr.yp.to/newelliptic/twisted-20080313.pdf
- Local file: `papers/bernstein-2008-twisted-edwards.pdf`, SHA-256 `568b8bdd8145bacc46ef4f0601d73a94fccb4e3be0e6ba7d72b6ef68cb64c6d0`
- Verified: title page text matched, 17 pages. Sections 3, 6 and 7 were scanned.
- Notes: Section 3 gives the birational equivalence between Montgomery curves and twisted Edwards curves, which is the link between Curve448 and the curve NIST calls E448. Section 6 gives projective twisted Edwards addition in 10M + 1S + 2D and inverted coordinates in 9M + 1S + 2D. The table in Section 7 (page 14) lists doubling at 3M + 4S for standard coordinates. The 3M + 4S projective doubling is still the doubling used inside extended-coordinate chains.
- Implemented in: not traced.

### [His10] Hisil, "Elliptic curves, group law, and efficient computation" (PhD thesis, 2010)

- Venue: Queensland University of Technology. Stands in for [HWCD08], which could not be downloaded.
- Source URL: https://eprints.qut.edu.au/33233/1/Huseyin_Hisil_Thesis.pdf
- Local file: `papers/hisil-2010-thesis.pdf`, SHA-256 `dd26892d6a80fd2b78b735ddb85d14734bd7b8e9773f63ef10eefee4ec49eebd`
- Verified: title page text matched, 225 pages. Only Section 5.1 (printed pages 74 to 85, PDF pages 96 to 107) was read.
- Notes: Section 5.1.3 gives extended coordinates (X : Y : T : Z) with T = XY/Z. For a = -1 the dedicated addition costs 8M + 10a and the unified addition costs 8M + 1D + 9a. With the second operand cached, the cost falls to 8M plus a few additions. Section 5.1.4 gives the mixed strategy: double in projective coordinates at 3M + 4S, compute T only before an addition (4M + 4S for that doubling), so one addition step in a doubling chain costs an effective 8M. Table 5.2 collects the counts for a = 1 and a = -1. These are the formulas behind the internal a = -1 curve of libdecaf and OpenSSL.
- Implemented in: `crrl/src/ed448.rs` (cites ePrint 2008/522 at line 94), `circl/ecc/goldilocks/twistPoint.go` (cites DOI 10.1007/978-3-540-89255-7_20 at lines 35 and 63), `circl/ecc/goldilocks/point.go` (line 159).

### [HWCD08] Hisil, Wong, Carter, Dawson, "Twisted Edwards curves revisited" (2008)

- Venue: DOI 10.1007/978-3-540-89255-7_20 as cited in `circl`. IACR ePrint 2008/522 (number confirmed). The conference name was not checked.
- Status: NOT DOWNLOADED. The ePrint PDF is blocked for automated clients and `www.iacr.org/archive/asiacrypt2008/53500329/53500329.pdf` returned 403. Manual URL: https://eprint.iacr.org/2008/522.pdf
- Notes: no reading. The content is covered by Section 5.1 of [His10], written by the first author.
- Used in cx448: section 3.1 gives the unified addition of `EdwardsPoint` and states that it is complete when d is not a square and a is a square (`src/edwards.rs`, `add_point`). Row in `SOURCES.md`.

### [LYX24] Li, Yu, Xu, "Fast and simple point operations on Edwards448 and E448" (2024)

- Venue: PKC 2024, LNCS. DOI 10.1007/978-3-031-57728-4_13.
- Status: NOT DOWNLOADED, paywalled. The Springer PDF URL returned an HTML page. No ePrint version was found by search.
- Notes: not read. A search result summary of the abstract claims new formulas for the a = 1 curves with full addition in 8M and mixed addition in 7M, and the same per-bit cost as Edwards25519. If that holds, scalar multiplication could stay on edwards448 itself and skip the 4-isogeny, which would also avoid the verification issue in [CS25]. This is unverified and is the first paper to obtain by hand.

---

## 2. Field arithmetic for p = 2^448 - 2^224 - 1

See [Ham15] Section 3.2 for the Karatsuba identity and the limb bounds.

### [NS21] Nath, Sarkar, "Reduction modulo 2^448 - 2^224 - 1" (2021)

- Venue: Mathematical Cryptology 0(1), pages 8 to 21. Preprint IACR ePrint 2019/1304 (number confirmed).
- Source URL: https://journals.flvc.org/mathcryptology/article/download/123700/127683/211548
- Local file: `papers/nath-sarkar-2021-reduction-448.pdf`, SHA-256 `d82bbc0143e33dedaf3b10bdbda1427e467f00efc5823aa0fb126e03f0cda05b`
- Verified: title page text matched, 14 pages. Sections 1, 1.1, 2, 4 and 5 were read. Section 3 and the appendix were scanned.
- Notes: The paper treats the saturated representation with 7 limbs of 64 bits. Section 1 states that on Skylake and later this is faster than 8 limbs of 56 bits. Algorithm 1 (Section 3.1) reduces a 14-limb product to 7 limbs, Section 3.2 reduces the 8-limb result of multiplying by the ladder constant 39082, and Algorithm 2 (Section 3.3) is subtraction. Each comes with a proof that it terminates without overflow. Appendix A states that the reduction strategy described in the earlier paper [OLHFR17] is incomplete as written, although the code that accompanies that paper is correct. Table 1 (Section 4) gives X448 shared secret timings: 434,831 cycles on Skylake with mulx/adcx/adox against 530,984 for the previous code, and 719,217 on Haswell with mulx only against 732,013. [She21] reports an error in the proof of the subtraction algorithm. For portable Rust without carry-chain intrinsics, the saturated form depends on how well the compiler handles `u128` carries, so the result does not transfer automatically.
- Implemented in: `botan/src/lib/pubkey/curve448/curve448_gf.h` (cites ePrint 2019/1304 at lines 27 to 29).

### [She21] Shelton, "A note on 'Reduction modulo 2^448 - 2^224 - 1'" (2021)

- Venue: IACR ePrint 2021/804 (number confirmed).
- Status: NOT DOWNLOADED, ePrint only. Manual URL: https://eprint.iacr.org/2021/804.pdf
- Notes: abstract only. It reports an error in the correctness proof of the subtraction algorithm of [NS21] and offers a replacement argument that changes neither the algorithm nor the statement. Read it before porting `sub448`.

### [NS18] Nath, Sarkar, "Efficient arithmetic in (pseudo-)Mersenne prime order fields" (2018, journal 2022)

- Venue: Advances in Mathematics of Communications 16(2), 2022, DOI 10.3934/amc.2020113. IACR ePrint 2018/985 (number confirmed).
- Status: NOT DOWNLOADED. ePrint only for open access. Manual URL: https://eprint.iacr.org/2018/985.pdf
- Notes: abstract only. General multiplication, squaring and reduction algorithms for Mersenne and pseudo-Mersenne primes. The prime of Curve448 is a Solinas trinomial and is not of the form 2^n - c with small c, so [NS21] is the paper that applies. [NS21] cites this one as reference [17] for the general integer multiplication and squaring algorithms with mulx/adcx/adox.

### [NS19] Nath, Sarkar, "Security and efficiency trade-offs for elliptic curve Diffie-Hellman at the 128-bit and 224-bit security levels" (2019)

- Venue: IACR ePrint 2019/1259 (number confirmed). A journal version was not located.
- Status: NOT DOWNLOADED, ePrint only. Manual URL: https://eprint.iacr.org/2019/1259.pdf
- Notes: abstract only. Best known 64-bit assembly for Curve25519 at the time, and new Montgomery and Edwards curve pairs at both levels. It does not change how Curve448 itself is computed.

### [EPGSC19] Erbsen, Philipoom, Gross, Sloan, Chlipala, "Simple high-level code for cryptographic arithmetic - with proofs, without compromises" (2019)

- Venue: IEEE S&P 2019.
- Source URL: http://adam.chlipala.net/papers/FiatCryptoSP19/FiatCryptoSP19.pdf
- Local file: `papers/erbsen-2019-fiat-crypto.pdf`, SHA-256 `bbb0f6fcd768b8208392bfa27d34d40e24b16a4715659783a1f78f11ceaff75e`
- Verified: title page text matched, 18 pages. Only the passages that mention the 448-bit prime were read (pages 4, 9, 15, 17, 18).
- Notes: The table on page 4 lists p448 on 64-bit targets with 8 limbs and weights 2^(56 i). Page 9 names Karatsuba multiplication as one of the motivating examples that the framework verifies. The benchmark tables on pages 17 and 18 include rows for 2^448 - 2^224 - 1. The generated code is proven to compute the field operations for all inputs within the stated limb bounds, which makes it the natural differential-test oracle and a fallback backend.
- Implemented in: `fiat-crypto/fiat-rust/src/p448_solinas_64.rs`, `fiat-crypto/fiat-rust/src/p448_solinas_32.rs`.

---

## 3. Inversion and square roots

### [BY19] Bernstein, Yang, "Fast constant-time gcd computation and modular inversion" (2019)

- Venue: TCHES 2019(3). IACR ePrint 2019/266 (number confirmed).
- Source URL: https://gcd.cr.yp.to/safegcd-20190413.pdf
- Local file: `papers/bernstein-yang-2019-safegcd.pdf`, SHA-256 `2d4cd3d695ccd28010f29792f53fa3529ffcf5a7177b73923f84be148a1c3e98`
- Verified: title page text matched, 59 pages. The introduction, Section 11 and the start of Section 12 were read.
- Notes: Section 11 and Figure 11.1 give the integer gcd and modular inversion built from `divstep`. Theorem 11.2 gives the iteration bound: for inputs with f^2 + 4 g^2 <= 5 * 2^(2d) and d >= 46, floor((49d + 57)/17) divsteps suffice. For d = 448 this evaluates to 1294 divsteps (my arithmetic from the theorem, not a figure in the paper). Section 12 is the case study for 2^255 - 19: 10,050, 8,778 and 8,543 cycles on Haswell, Skylake and Kaby Lake, against 11,854, 9,301 and 8,971 for the Fermat inversion of Nath and Sarkar. The paper gives no figure for a 448-bit modulus. A Fermat inversion in this field costs about 447 squarings plus a short multiplication chain, so the relative gain should be larger than at 255 bits, but this is not measured anywhere in the literature I found.
- Implemented in: none of the 448 reference libraries. `crrl` uses [Por20] instead.

### [Por20] Pornin, "Optimized binary GCD for modular inversion" (2020)

- Venue: IACR ePrint 2020/972 (number confirmed).
- Source URL: https://eprint.iacr.org/2020/972.pdf (fetched by hand, ePrint forbids automated download)
- Local file: `papers/pornin-2020-binary-gcd-inversion.pdf`, SHA-256 `f66c3c630953797ea6cdf0507ed79e3623189a73d6d00d3a05bea8a67646d534`
- Notes: abstract only. A constant-time extended binary GCD that works on word-sized approximations of the operands and applies the accumulated update factors in bulk. The abstract states 6,253 cycles for inversion modulo 2^255 - 19 on Coffee Lake. [BY19] Section 12 gives 8,543 cycles on Kaby Lake for the same task, so this method is the faster one at 255 bits by the authors' own figures. The published iteration count needs the correction in [MMSV26].
- Implemented in: `crrl/src/backend/w64/gf448.rs` (cites ePrint 2020/972 at line 1289).
- Used in cx448: `src/field/gcd.rs` inverts with this algorithm on 64-bit targets. The code follows Listing 2 of [MMSV26] for the structure and the iteration count, and crrl for the steps on words. The paper itself was read only as far as its abstract.

### [MMSV26] Mahboubi, Melquiond, Strub, Vallejos Parada, "Functional correctness of an optimized modular inversion algorithm" (2026)

- Venue: ITP 2026, LIPIcs volume 382, article 9. DOI 10.4230/LIPIcs.ITP.2026.9.
- Source URL: https://drops.dagstuhl.de/storage/00lipics/lipics-vol382-itp2026/LIPIcs.ITP.2026.9/LIPIcs.ITP.2026.9.pdf
- Local file: `papers/mahboubi-2026-pornin-inversion-correctness.pdf`, SHA-256 `c48e866846221d260068fd02a71acd98291ccccf917e19c376e690fa52f30c98`
- Verified: title page text matched, 19 pages. The abstract, Section 1 and Section 2 were read.
- Notes: The first machine-checked proof (Why3 and Rocq) of the algorithm of [Por20]. The abstract states that the originally published pen-and-paper proof of the iteration count was wrong. Page 4 gives the correction: ceil((2 l(m) - 1) / k) outer iterations are not enough, the count must be ceil((2 l(m) - 1) / (k - 1)), where l(m) is the bit length of the modulus and each outer iteration performs k - 1 inner steps. Section 2.2 proves that 2 l(m) - 1 inner iterations suffice. For a 448-bit modulus that is 895 inner iterations, or 29 outer iterations with k = 32 (my arithmetic). Any port of the algorithm must use the corrected count, and the proof artefact can be used to check loop bounds.
- Implemented in: none found. crrl runs 27 outer iterations of 31 steps and 57 more steps on the low words, 894 in all, one less than the 895 of the proof. Whether crrl's tail is covered by the proof was not checked.
- Used in cx448: `src/field/gcd.rs` runs the 29 outer iterations of Listing 2 with k = 32, 899 steps, and multiplies by 2^-899 as line 30 does. Pages 1 to 8 were read for this (Listing 2, section 2.2 with Corollary 10 and Remark 11, and the statement of Theorem 20).

### [Ham21] Hamburg, "Computing the Jacobi symbol using Bernstein-Yang" (2021)

- Venue: IACR ePrint 2021/1271 (number confirmed, and the author's page links only to ePrint).
- Status: NOT DOWNLOADED, ePrint only. Manual URL: https://eprint.iacr.org/2021/1271.pdf
- Notes: abstract only. Adapts the right-to-left divstep iteration to compute the Jacobi symbol, which needs sign corrections that plain inversion does not. Relevant to a constant-time squareness test in Elligator 2 and in Decaf decoding, where a Legendre symbol could replace one exponentiation.

### [AHST23] Aranha, Hvass, Spitters, Tibouchi, "Faster constant-time evaluation of the Kronecker symbol with application to elliptic curve hashing" (2023)

- Venue: ACM CCS 2023, DOI 10.1145/3576915.3616597. IACR ePrint 2023/1261 (number confirmed).
- Status: NOT DOWNLOADED. ePrint only for open access. Manual URL: https://eprint.iacr.org/2023/1261.pdf
- Notes: abstract only. Generalizes [BY19] to the Kronecker symbol, describes a word-sized optimized version that it attributes to Hamburg, and states that this version is formally verified. The abstract reports savings of 14.7% to 48.1% for SwiftEC hashing. This is the verified successor of [Ham21].

### [Sco18] Scott, "On inversion modulo pseudo-Mersenne primes" (2018)

- Venue: IACR ePrint 2018/1038 (number confirmed).
- Status: NOT DOWNLOADED, ePrint only. Manual URL: https://eprint.iacr.org/2018/1038.pdf
- Notes: abstract only. A heuristic for short addition chains for Fermat inversion modulo 2^n - c. The abstract does not say whether the Goldilocks prime is covered. Note that the task list guessed this number for the Faz-Hernandez, Lopez, Dahab paper. That guess was wrong.

### [PorNCC] Pornin, "Faster modular inversion and Legendre symbol, and an X25519 speed record" (2020)

- Venue: NCC Group research blog, not a paper. URL: https://www.nccgroup.com/research/faster-modular-inversion-and-legendre-symbol-and-an-x25519-speed-record/
- Status: NOT DOWNLOADED. It is a web page and was not fetched. The task list placed it in 2021 as a paper.
- Notes: a search summary states that it is the companion of [Por20] and reports a Legendre symbol by the same method. Not read.

**Square root.** No paper is needed for the basic method. Since p = 3 mod 4, a square root is one exponentiation, and RFC 9496 Section 5.2 and RFC 8032 Section 5.2.3 specify the combined square root of a ratio u/v as a single exponentiation. See [RFC9496] and [RFC8032].

---

## 4. Scalar field (arithmetic modulo the group order)

No paper with a treatment of reduction modulo the Ed448 group order was found. The order is 2^446 minus a 224-bit value ([Ham15] Section 4), so a folding reduction that uses this shape is possible, but I found no publication that analyses it.

What the reference libraries do, from the source:

- `libdecaf/src/per_curve/scalar.tmpl.c` (line 14, `MONTGOMERY_FACTOR`) and `openssl/crypto/ec/curve448/scalar.c` (line 17) use word-serial Montgomery multiplication.
- The other libraries were not inspected for this layer.

[Por20b] below covers the one published scalar-field technique that affects speed: lattice reduction of the verification scalar.

---

## 5. Scalar multiplication

### [Ham12] Hamburg, "Fast and compact elliptic-curve cryptography" (2012)

- Venue: IACR ePrint 2012/309 (number confirmed).
- Source URL: https://www.shiftleft.org/papers/fff/fff.pdf
- Local file: `papers/hamburg-2012-fast-compact-ecc.pdf`, SHA-256 `754c7abf11dc12ea4d4919c6290121f64916b2680c180e173cb03cb34590eb95`
- Verified: title page text matched, 21 pages. Sections 3.2 to 3.4 and Table 1 were read.
- Notes: Section 3.2 defines "extensible" coordinates with doubling at 3M + 4S and addition at 8M, and a half-scaled variant of Niels coordinates for stored points. Addition of an extensible point and a Niels point costs 7M, and addition with an affine table entry costs 8M (page 10). Section 3.3 defines the signed multi-comb for fixed-base multiplication with parameters (t teeth, n combs, s spacing). Table 1 (page 11) gives the space and time trade-off for a 250-bit scalar. With (5, 5, 10) and Niels entries the table is 7.5 KiB and the constant-time cost is about 2.03 multiplications per scalar bit. Section 3.4 uses wNAF with a precomputed base table for verification. The 448-bit comb in [Ham15] (5 combs of 5 teeth) is this algorithm with a longer scalar.
- Implemented in: `libdecaf/src/per_curve/decaf.tmpl.c` (`COMBS_N`, `COMBS_T`, `COMBS_S` at lines 38 to 41), `libdecaf/src/per_curve/decaf_gen_tables.tmpl.c`, `openssl/crypto/ec/curve448/curve448.c`, `openssl/crypto/ec/curve448/curve448_tables.c`.

### [LL94] Lim, Lee, "More flexible exponentiation with precomputation" (1994)

- Venue: DOI 10.1007/3-540-48658-5_11. Commonly cited as CRYPTO 1994, which was not checked on the file.
- Source URL: https://link.springer.com/content/pdf/10.1007/3-540-48658-5_11.pdf
- Local file: `papers/lim-lee-1994-flexible-exponentiation.pdf`, SHA-256 `519c716b654960377298e73d4073ca43ebad8b15af687d36821c185ba691d2fc`
- Verified: title page text matched, 13 pages. Only the abstract was read. The file is a scan with a noisy text layer.
- Notes: The origin of the comb method that [Ham12] cites and improves. It splits the exponent into blocks and sub-blocks and precomputes products of the fixed base. Kept as the primary citation for the comb. No operation counts were extracted.
- Implemented in: see [Ham12].

### [BCLN14] Bos, Costello, Longa, Naehrig, "Selecting elliptic curves for cryptography: an efficiency and security analysis" (2014)

- Venue: IACR ePrint 2014/130 (number confirmed). Journal version DOI 10.1007/s13389-015-0097-y per a search result, not checked.
- Source URL: https://www.microsoft.com/en-us/research/wp-content/uploads/2014/02/curves.pdf (the February 2014 preprint)
- Local file: `papers/bos-2014-selecting-curves.pdf`, SHA-256 `768517faed589cca696e23065aa2dec3d8c150543c192247244b6fa068f33aae`
- Verified: title page text matched, 41 pages. Section 4 (pages 10 to 14) was scanned.
- Notes: Section 4 gives constant-time scalar multiplication without exceptions. The variable-base method recodes an odd scalar into exactly ceil(log2(r)/(w - 1)) + 1 odd signed nonzero digits in {+-1, +-3, ..., +-(2^(w-1) - 1)} (Algorithm 6), so every window performs one table lookup and one addition. The fixed-base method uses the modified LSB-set comb (Algorithms 7 and 8). The paper proves for its Weierstrass curves that no exceptional case occurs. The regular recoding is the standard choice for variable-base multiplication of secret scalars on Edwards curves. The paper does not cover Curve448.
- Implemented in: not traced. The ePrint URL appears 19 times across the reference libraries, but not in the 448 files I inspected.

### [Ber02] Bernstein, "Pippenger's exponentiation algorithm" (2002)

- Venue: author's draft, dated 2002.
- Source URL: https://cr.yp.to/papers/pippenger.pdf
- Local file: `papers/bernstein-2002-pippenger.pdf`, SHA-256 `ec45c2193abf5acfb5adaaf71c4b4f7b487d90b21f80b7b6d48fd51fd655ccae`
- Verified: the text layer of this PDF is unreadable, so the first page was rendered to an image and the title and author were read from it. 21 pages. Only the introduction on page 1 was read.
- Notes: The introduction summarizes the cost bounds for computing products of powers with exponents below B. Straus's algorithm uses about (1 + p / lg lg B) lg B multiplications for p powers. Pippenger's algorithm uses about (min(p, q) + pq / lg(pq lg B)) lg B for q products of p powers. This is the reference for multi-scalar multiplication in batch verification and in Decaf448 protocols. It gives no curve-specific figures.
- Implemented in: `curve448-lean` advertises variable-time multi-scalar multiplication for Decaf448 (`curve448-lean/README.md` line 7). The algorithm used was not checked.

### [dR94] de Rooij, "Efficient exponentiation using precomputation and vector addition chains" (1994)

- Venue: DOI 10.1007/BFb0053453. Commonly cited as Eurocrypt 1994, which was not checked on the file.
- Source URL: https://link.springer.com/content/pdf/10.1007/BFb0053453.pdf
- Local file: `papers/derooij-1994-efficient-exponentiation.pdf`, SHA-256 `bf598eb033d634df56b48b67d177742235c2c0bab261d23eeda46c60c8c53001`
- Verified: title page text matched, 11 pages. Only the abstract and section titles were read. The file is a scan.
- Notes: The published description of the vector addition chain method that later papers call Bos-Coster. [BDLO12] names Bos-Coster as the multi-scalar method used for Ed25519 batch verification. Kept as the primary citation. No counts were extracted.
- Implemented in: none found.

### [BDLO12] Bernstein, Doumen, Lange, Oosterwijk, "Faster batch forgery identification" (2012)

- Venue: IACR ePrint 2012/549 (number confirmed). The conference venue was not checked.
- Source URL: https://cr.yp.to/badbatch/badbatch-20120919.pdf
- Local file: `papers/bernstein-2012-batch-forgery.pdf`, SHA-256 `72ca433369b9085bcdec6be375ae40c62819c7663acbb2555051f21d589d5612`
- Verified: title page text matched, 20 pages. Sections 1 to 3 were scanned.
- Notes: Page 4 states the batch test as a random linear combination with independent uniform 128-bit randomizers, and that the test then fails with probability at most 2^-128. Section 2 shows a break of a batch scheme that omits the randomizers. Section 3 gives a binary search that finds the forged signatures in a failing batch. For Ed448 the randomizer length should follow the security level, and page 8 says to draw them from a b-bit range where b is the security level. Batch verification is necessarily cofactored, which ties this paper to [CS25] and [CGN20].
- Implemented in: none of the 448 reference libraries were found to offer batch verification. This was a search for the word only, not a code review.

### [ABGLSV05] Antipa, Brown, Gallant, Lambert, Struik, Vanstone, "Accelerated verification of ECDSA signatures" (2005)

- Venue: CACR technical report 2005-28. The conference version was not checked.
- Source URL: https://cacr.uwaterloo.ca/techreports/2005/cacr2005-28.pdf
- Local file: `papers/antipa-2005-accelerated-ecdsa-verification.pdf`, SHA-256 `80443aa8de2136475b032e7893e1b74fc77a5255f7f005722250f281ef8a6d47`
- Verified: title page text matched, 13 pages. Sections 1 and 4 were scanned.
- Notes: Section 4 rewrites the verification equation so that the scalar on the variable point is replaced by a fraction u/v mod n with u and v of about half the bit length, found with the extended Euclidean algorithm. The equation then has four half-size scalar multiplications that share one doubling chain. The abstract claims a speed-up of about 40% for ECDSA. For Ed448 this halves the 446 doublings of verification at the price of one extra half-length scalar on R and a second precomputed base table for 2^223 B.
- Implemented in: see [Por20b].
- Used in cx448: `Point::base_double_scalarmul_eq_non_secret` in `src/point.rs` checks an Ed448 signature by equation (5) of section 4, with the generator split at bit 225 as crrl does. Section 3 and section 4 up to 4.1 were read for this. The paper finds u and v with the extended Euclidean algorithm and gives no bound for them, so cx448 takes them from [Por20b].

### [Por20b] Pornin, "Optimized lattice basis reduction in dimension 2, and fast Schnorr and EdDSA signature verification" (2020)

- Venue: IACR ePrint 2020/454 (number confirmed).
- Source URL: https://eprint.iacr.org/2020/454.pdf (fetched by hand, ePrint forbids automated download)
- Local file: `papers/pornin-2020-lattice-reduction-verification.pdf`, SHA-256 `06dc376b77c14ebfd25aec735942c52d663ffb294f71138167e87a424a422c1d`
- Verified: title page text matched, 16 pages. All of it was read.
- Notes: A variant of Lagrange's reduction whose quotient is a power of two, so that a step is two shifts, additions and subtractions. Section 2.4 proves that Algorithm 3 ends, with a shortest vector, in at most 1 + 2 * ceil(log2 of the first inner product) steps. Algorithm 4 specializes it to the basis (n, 0), (k, 1): it leaves at the first vector whose squared norm has len(n) + 1 bits, and keeps the coordinates in floor((len(n) + 4) / 2) bits. The paper does not prove separately that Algorithm 4 ends. It follows from the proof for Algorithm 3 and the bound (2 / sqrt(3)) * n of section 2.2 on the squared norm of a shortest vector. Section 3 drops limbs as the norms shrink, reports 15,250 cycles for a 252-bit order on Coffee Lake and 30% to 33% faster verification on Curve9767, and warns that with a cofactor the modified equation can accept where the plain one does not, unless the result is multiplied by the cofactor. No Ed448 figure is given.
- Implemented in: `crrl/src/backend/w64/lagrange.rs`, which does not name the paper. It has the steps of Algorithm 4. For Ed448 it is called with a target of 223 bits for the squared norm, which is out of reach, so it runs until the inner product stops shrinking and returns a shortest vector (`backend/w64/gfgen.rs:1296-1300`). Its comment bounds the result by sqrt((2 / sqrt(3)) * l), about 1.075 * 2^223.
- Used in cx448: `src/scalar/lattice.rs` is Algorithm 4 with the exit of the paper, so its result is bounded by c0^2 + c1^2 < 2^447, and with the dropping of limbs of section 3. The steps on words follow crrl.

### [Por22] Pornin, "Point-halving and subgroup membership in twisted Edwards curves" (2022)

- Venue: IACR ePrint 2022/1164 (number confirmed).
- Status: NOT DOWNLOADED, ePrint only. Manual URL: https://eprint.iacr.org/2022/1164.pdf
- Notes: abstract only. A halving procedure that tests membership in the prime-order subgroup, stated to be about twice as fast on Curve25519 as multiplication by the group order. Relevant to a strict Ed448 verifier that rejects mixed-order keys.
- Implemented in: `crrl/src/ed448.rs` (cites ePrint 2022/1164 at line 496).

### [JT09] Joye, Tunstall, "Exponent recoding and regular exponentiation algorithms" (2009)

- Venue: Africacrypt 2009, LNCS 5580. DOI 10.1007/978-3-642-02384-2_21.
- Status: NOT DOWNLOADED, paywalled. A guessed author URL returned 404. No open copy was found.
- Notes: not read. [BCLN14] Algorithm 6 covers the same regular signed recoding and is available.

### [OT03] Okeya, Takagi, "The width-w NAF method provides small memory and fast elliptic scalar multiplications secure against side channel attacks" (2003)

- Venue: DOI 10.1007/3-540-36563-X_23. Commonly cited as CT-RSA 2003, not checked.
- Status: NOT DOWNLOADED, paywalled. The Springer PDF URL returned an HTML page.
- Notes: not read.

### Straus, Shamir interleaving

- Status: NOT DOWNLOADED and not searched for. The cost bound for Straus's algorithm is quoted from [Ber02].

---

## 6. Signatures and verification

### [BDLSY11] Bernstein, Duif, Lange, Schwabe, Yang, "High-speed high-security signatures" (2011)

- Venue: CHES 2011 full version (per the ePrint page). Journal DOI 10.1007/s13389-012-0027-1 as cited in `circl`. IACR ePrint 2011/368 (number confirmed).
- Source URL: https://ed25519.cr.yp.to/ed25519-20110926.pdf
- Local file: `papers/bernstein-2011-high-speed-signatures.pdf`, SHA-256 `820dcf8ad51f90849fd60f16971fdcfedaeb5e7aaed0f300154fe39c0d3da0e2`
- Verified: title page text matched, 23 pages. Sections 2, 4 and 5 were scanned.
- Notes: Section 2 defines the signature system and states that checking 8SB = 8R + 8H(R, A, M)A is enough for security (page 7). Section 4 computes the fixed-base multiplication in radix 16 with a table of multiples of 16^i B. Section 5 covers single verification and batch verification by random linear combination. This is the design that Ed448 instantiates with a different hash and cofactor.
- Implemented in: `circl/sign/ed448/ed448.go` (cited at line 23).

### [BJLSY15] Bernstein, Josefsson, Lange, Schwabe, Yang, "EdDSA for more curves" (2015)

- Venue: IACR ePrint 2015/677 (number confirmed).
- Source URL: https://ed25519.cr.yp.to/eddsa-20150704.pdf
- Local file: `papers/bernstein-2015-eddsa-more-curves.pdf`, SHA-256 `30760ec329299f0bbea3d2aa56ae408bcc71e932f9d0d3f3c96a502a272b925d`
- Verified: title page text matched, 5 pages. Read in full for the parts on parameters and verification.
- Notes: Page 1 generalizes EdDSA to a parameter b with 2^(b-1) > q, so keys have b bits and signatures 2b bits. Page 2 defines the prehash variant and the strict parser that rejects S >= l. Page 3 defines verification with the cofactor and separately defines cofactorless verification, and states that a signature that passes the cofactorless check also passes the cofactored one. Pages 4 and 5 give Ed448 examples with b = 456, c = 2, n = 448, a = 1 and d = -39081, but with SHA-512/912 as the hash. RFC 8032 later fixed SHAKE256 with the `dom4` prefix, so this paper must not be used as the Ed448 specification.
- Implemented in: `circl/sign/ed448/ed448.go` (cited at line 22).

### [RFC8032] Josefsson, Liusvaara, "Edwards-curve digital signature algorithm (EdDSA)" (2017)

- Venue: RFC 8032.
- Source URL: https://www.rfc-editor.org/rfc/rfc8032.txt (copied from `crypto-research/sources/` and confirmed byte-identical to the RFC Editor file)
- Local file: `papers/rfc8032.txt`, SHA-256 `ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3`
- Verified: header matched. Section list read, Section 8.8 read.
- Notes: Section 5.2 is the Ed448 and Ed448ph specification: 5.2.1 arithmetic, 5.2.2 encoding (57 bytes), 5.2.3 decoding with the square root for p = 3 mod 4, 5.2.4 point addition, 5.2.5 key generation, 5.2.6 signing and 5.2.7 verification. Section 7.4 and 7.5 hold the test vectors. Section 8.8 states that the verification formulas multiply by the cofactor, that this is not strictly necessary for security, and that disagreement between implementations on the set of valid signatures is undesirable. Section 8.4 covers malleability and Section 8.9 the use of SHAKE256. [CS25] discusses how the "sufficient, but not required" wording in 5.2.7 has been read.
- Implemented in: `libdecaf/src/per_curve/eddsa.tmpl.c`, `openssl/crypto/ec/curve448/eddsa.c`, `crrl/src/ed448.rs`, `circl/sign/ed448/ed448.go`, `noble-curves/src/ed448.ts`, `hp-ecc-vec/src/sign448.c`.

### [CS25] Cinal, Sobolewski, "On cofactored verification of EdDSA signatures" (2025)

- Venue: International Journal of Electronics and Telecommunications 71(2), pages 453 to 461. DOI 10.24425/ijet.2025.153592.
- Source URL: https://ijet.ise.pw.edu.pl/index.php/ijet/article/download/10.24425-ijet.2025.153592/3005
- Local file: `papers/cinal-sobolewski-2025-cofactored-verification.pdf`, SHA-256 `bd554e568aea7812444b8aca8baccc502b47ae5efdfce765a1c761f6cac3989c`
- Verified: title page text matched, 9 pages. The abstract and Sections III, VI and VII were read.
- Notes: Section III shows that verifying on the isogenous curve, as [Ham14] proposes, checks [s]phi(B) = phi(R) + [h]phi(A). Because the 4-torsion is the kernel of phi, this is cofactored verification. The paper states that OpenSSL and CIRCL verify Ed448 this way while they verify Ed25519 without the cofactor, and that wolfSSL built Ed448 from the Ed25519 reference design and behaves differently. Section IV constructs an Ed448 signature that OpenSSL and CIRCL accept and wolfSSL rejects. Section VI quotes FIPS 186-5 and RFC 8032 and argues that both sanction only the cofactored equation. Section VII recommends that the standards say so in the manner of ZIP 215. The consequence for cx448 is a design decision that must be explicit: the verifier has to state which equation it implements, and an implementation that uses the 4-isogeny internally is cofactored whether or not the code says so.
- Implemented in: the behaviour is in `openssl/crypto/ec/curve448/eddsa.c` and `circl/sign/ed448/ed448.go` (comments at lines 349, 373 and 385 say "cofactor-clearing verification"). `curve448-lean/README.md` (lines 6 and 62) offers both a cofactored default and a strict cofactorless `verify_strict`.

### [CGN20] Chalkias, Garillot, Nikolaenko, "Taming the many EdDSAs" (2020)

- Venue: SSR 2020, LNCS 12529, DOI 10.1007/978-3-030-64357-7_4. IACR ePrint 2020/1244 (number confirmed).
- Status: NOT DOWNLOADED. ePrint only for open access. Manual URL: https://eprint.iacr.org/2020/1244.pdf
- Notes: abstract only. Analyses differences between standards and Ed25519 implementations in the verification equation, in binding and malleability, and between batch and single verification, and provides edge-case test vectors. The abstract mentions only Ed25519. [CS25] is the paper that carries the analysis to Ed448.
- Implemented in: cited 12 times in the reference libraries. The citing files were not listed for 448.

### [GCBM23] Grierson, Chalkias, Buchanan, Maglaras, "Double public key signing function oracle attack on EdDSA software implementations" (2023)

- Venue: arXiv 2308.15009v2.
- Source URL: https://arxiv.org/pdf/2308.15009
- Local file: `papers/grierson-2023-double-public-key-oracle.pdf`, SHA-256 `30ce559648f8633eb4f79b71a608eea18853ce490e95e0a43864285b9ba18eb9`
- Verified: title page text matched, 10 pages. Pages 2, 4 and 5 were read.
- Notes: Page 4 describes the attack. If a signing function takes the public key as a separate argument, two calls with the same secret key and message but different public keys give signatures with the same R and different S, and the secret scalar follows by subtraction. Page 2 reports 45 affected libraries, 8 of them fixed at the time of writing. Page 5 gives the two countermeasures: accept only the secret key and derive the public key again inside the signing function, or store both keys together and check them. The discussion on page 5 covers both Ed25519 and Ed448. Note that page 2 of the paper misprints the prime as 2^448 - 2^244 - 1. The API rule for cx448 is that signing must never accept a caller-supplied public key without binding it to the secret key.
- Implemented in: not checked per library.

### [BCJZ21] Brendel, Cremers, Jackson, Zhao, "The provable security of Ed25519: theory and practice" (2021)

- Venue: IEEE S&P 2021. IACR ePrint 2020/823 (number confirmed).
- Status: NOT DOWNLOADED. The CISPA repository URL returned an empty file and `core.ac.uk` returned 403. Manual URL: https://eprint.iacr.org/2020/823.pdf
- Notes: not read.

### Fault attacks on deterministic EdDSA

- Romailler, Pelissier, "Practical fault attack against the Ed25519 and EdDSA signature schemes" (FDTC 2017). Status: NOT DOWNLOADED. The Kudelski URL returned an HTML page.
- Samwel, Batina, Bertoni, Daemen, Susella, "Breaking Ed25519 in WolfSSL" (IACR ePrint 2017/985, number confirmed). Status: NOT DOWNLOADED, ePrint only.
- Poddebniak, Somorovsky, Schinzel, Lochter, Roesler, "Attacking deterministic signature schemes using fault attacks" (IACR ePrint 2017/1014, number confirmed). Status: NOT DOWNLOADED, ePrint only.
- Notes: none of these was read. No fault attack paper specific to Ed448 was found. [ABSAM22] below lists fault countermeasures for Ed448 on Cortex-M4.

---

## 7. Decaf and hash-to-curve

### [Ham15d] Hamburg, "Decaf: eliminating cofactors through point compression" (2015)

- Venue: CRYPTO 2015. IACR ePrint 2015/673 (number confirmed).
- Source URL: https://www.shiftleft.org/papers/decaf/decaf.pdf
- Local file: `papers/hamburg-2015-decaf.pdf`, SHA-256 `3598c88d07d2c8bf99d4e722bc9cf8b00ab21ae920a6730b6237641e14ea1616`
- Verified: title page text matched, 20 pages. The section list, the table on page 10 and the headings of the appendices were read.
- Notes: Section 4 builds the prime-order group from the Jacobi quartic: 4.2 encoding, 4.3 decoding, 4.5 equality, 4.7 batch encoding. The table on page 10 gives the costs with I2 an inverse square root: the second proposal encodes in 1 I2 + 7M and decodes in 1 I2 + 10M, and the batchable variant encodes in 1I + 6M. Page 11 puts the overhead at well under 1% of a scalar multiplication. Section 5 and Appendix B give the modified Montgomery ladder that works directly on Decaf encodings. Section 6 and Appendix C give Elligator 2 on the Jacobi quartic as the map into the group. Section 7 sketches the removal of larger cofactors. RFC 9496 is the normative encoding and differs in details, so the paper is the rationale and the RFC is the specification.
- Implemented in: `libdecaf/src/per_curve/decaf.tmpl.c`, `libdecaf/src/per_curve/elligator.tmpl.c`, `crrl/src/decaf448.rs`, `curve448-lean` (Decaf448 per `README.md` line 7). `libdecaf/README.md` cites ePrint 2015/673 at line 77.

### [RFC9496] de Valence, Grigg, Hamburg, Lovecruft, Tankersley, Valsorda, "The ristretto255 and decaf448 groups" (2023)

- Venue: RFC 9496.
- Source URL: https://www.rfc-editor.org/rfc/rfc9496.txt (copied from `crypto-research/sources/` and confirmed byte-identical)
- Local file: `papers/rfc9496.txt`, SHA-256 `d875c6e703827da487eae8f0656fd25e4a278f1dcb0f06041669adad27c03ff3`
- Verified: header matched. Section list read, Section 5.3.4 read.
- Notes: Section 5 is decaf448: 5.1 constants, 5.2 square root of a ratio, 5.3.1 decode, 5.3.2 encode, 5.3.3 equality, 5.3.4 element derivation and 5.4 the scalar field. Element derivation takes a 112-byte string, applies MAP to each 56-byte half and adds the results. MAP reduces its input mod p and, unlike decoding, accepts non-canonical values. Section 2.2 requires constant-time operations. This RFC is the stable Ristretto document: the `ristretto.group` site was not fetched and no other stable write-up was collected.
- Implemented in: `crrl/src/decaf448.rs`, `curve448-lean` (RFC 9496 per `README.md` line 7), `noble-curves/src/ed448.ts`.

### [BHKL13] Bernstein, Hamburg, Krasnova, Lange, "Elligator: elliptic-curve points indistinguishable from uniform random strings" (2013)

- Venue: ACM CCS 2013. IACR ePrint 2013/325 (number confirmed).
- Source URL: https://elligator.cr.yp.to/elligator-20130828.pdf
- Local file: `papers/bernstein-2013-elligator.pdf`, SHA-256 `1c8a323108b7cac70457f68b29beb1bcb39a08cb0581d00ca363575af0b3093a`
- Verified: title page text matched, 13 pages. Only the section list and the passages that introduce Elligator 2 (pages 4, 9 and 11) were read.
- Notes: Page 4 introduces Elligator 2 as an injective map to any curve with a point of order 2, which includes Curve448. Page 11 states that the definition is parametrized by a non-square. The paper gives no 448-specific constants. RFC 9380 fixes the non-square for curve448 and RFC 9496 fixes the map for decaf448, so this paper is background for those two.
- Implemented in: `libdecaf/src/per_curve/elligator.tmpl.c`.

### [Ham20] Hamburg, "Indifferentiable hashing from Elligator 2" (2020, written 2013)

- Venue: IACR ePrint 2020/1513 (number confirmed).
- Source URL: https://www.shiftleft.org/papers/indifferentiable/indifferentiable.pdf
- Local file: `papers/hamburg-2020-indifferentiable-elligator2.pdf`, SHA-256 `61cc7dda3af51f6ddae2a5d4659e478d341c61c2de266aebff0e1ebb438429e8`
- Verified: title page text matched, 14 pages. The abstract and section list were read. The author marks it as a rough draft.
- Notes: Section 5 gives a "wallpapering" construction that covers the curve with two complementary partial maps, and Section 6 analyses hashing twice and adding the results. The second construction is what RFC 9496 Section 5.3.4 and the `_RO_` suites of RFC 9380 use. This is the security argument for the two-map element derivation.
- Implemented in: see [RFC9496].

### [RFC9380] Faz-Hernandez, Scott, Sullivan, Wahby, Wood, "Hashing to elliptic curves" (2023)

- Venue: RFC 9380.
- Source URL: https://www.rfc-editor.org/rfc/rfc9380.txt
- Local file: `papers/rfc9380.txt`, SHA-256 `a2e6ab02b2117d6f52ac293020857752972b2e23ae005c33f612e40436ff4b6d`
- Verified: header matched. The section list was read.
- Notes: Section 5.3.2 defines `expand_message_xof`, Section 6.7.1 the Elligator 2 map for Montgomery curves, and Section 6.8 the twisted Edwards mapping through the rational map. Section 8.6 defines the suites `curve448_XOF:SHAKE256_ELL2_RO_`, `curve448_XOF:SHAKE256_ELL2_NU_`, `edwards448_XOF:SHAKE256_ELL2_RO_` and `edwards448_XOF:SHAKE256_ELL2_NU_`. Appendices J.6 and J.7 hold the test vectors. The suite parameters were not extracted here.
- Implemented in: `noble-curves/src/ed448.ts`. Other libraries were not checked.

---

## 8. X448 and the Montgomery form

### [RFC7748] Langley, Hamburg, Turner, "Elliptic curves for security" (2016)

- Venue: RFC 7748.
- Source URL: https://www.rfc-editor.org/rfc/rfc7748.txt (copied from `crypto-research/sources/` and confirmed byte-identical)
- Local file: `papers/rfc7748.txt`, SHA-256 `279ca0ecc5e92e2962e27b846986aeb74729d9dd34bd4a04a362f80dcb596ad3`
- Verified: header matched. Section list read, Sections 6.2 and 7 read in part.
- Notes: Section 4.2 defines curve448 and the maps to edwards448. Section 5 defines the X448 function and the ladder, 5.1 the side-channel requirements and 5.2 the test vectors. Section 6.2 states that both sides MAY check for the all-zero shared secret. Section 7 states that protocols must not assume contributory behaviour. `curve448-lean/README.md` (line 61) rejects the all-zero output in constant time, and `circl/dh/x448/doc.go` (lines 16 and 17) discusses the same validation and cites Cremers and Jackson.
- Implemented in: `crrl/src/x448.rs`, `rfc7748_precomputed/src/x448_x64.c`, `circl/dh/x448/`, `hp-ecc-vec/src/dh448.c`, `hp-ecc-vec/src/ladder448.c`.

### [CS17] Costello, Smith, "Montgomery curves and their arithmetic: the case of large characteristic fields" (2017)

- Venue: Journal of Cryptographic Engineering (per the ePrint page). arXiv 1703.01863. IACR ePrint 2017/212 (number confirmed).
- Source URL: https://arxiv.org/pdf/1703.01863
- Local file: `papers/costello-smith-2017-montgomery-curves.pdf`, SHA-256 `ac5ff46176d9c9876e32203d93e58c86a567040772dfa4309ee8a368cae732aa`
- Verified: title page text matched, 26 pages. Sections 2.5, 3 and 4 were scanned.
- Notes: Section 2.5 gives the correspondence with twisted Edwards models. Section 3 gives the x-only pseudo-operations: Algorithm 1 is the differential addition xADD and Algorithm 2 is the pseudo-doubling xDBL with one multiplication by (A + 2)/4. Section 4 gives the ladder (Algorithm 3) and the Okeya-Sakurai recovery of the y-coordinate from the ladder output. The recovery is what lets a ladder result be turned back into an Edwards or Decaf point.
- Implemented in: cited 6 times in the reference libraries. The files were not listed.

### [BL17] Bernstein, Lange, "Montgomery curves and the Montgomery ladder" (2017)

- Venue: chapter in "Topics in computational number theory inspired by Peter L. Montgomery" (per the ePrint page). IACR ePrint 2017/293 (number confirmed).
- Source URL: https://cr.yp.to/papers/montladder-20170330.pdf
- Local file: `papers/bernstein-lange-2017-montgomery-ladder.pdf`, SHA-256 `b9c9eb00c3dbd5b1962a59ef5e3edfc0ae848c90ce14beb01ff8b81bfa29ed5e`
- Verified: title page text matched, 43 pages. Sections 4.3 to 4.6 were scanned.
- Notes: Section 4.4 derives doubling without y. Section 4.5 derives differential addition and states the condition that X1 and Z1 are each nonzero. Section 4.6 counts one ladder step with Z1 = 1 at 5M + 4S plus one multiplication by a constant (Figure 4.2, page 26). The chapter names Curve448 as an example on page 16. It is the reference for the exceptional cases of the ladder, which matter for the inputs 0 and the points of small order.
- Implemented in: not traced.

### [OLHFR17] Oliveira, Lopez, Hisil, Faz-Hernandez, Rodriguez-Henriquez, "How to (pre-)compute a ladder: improving the performance of X25519 and X448" (2017)

- Venue: SAC 2017, LNCS 10719, DOI 10.1007/978-3-319-72565-9_9. IACR ePrint 2017/264 (number confirmed, the ePrint title begins "A note on how to").
- Status: NOT DOWNLOADED. ePrint only for open access. Two lab URLs returned 404. Manual URL: https://eprint.iacr.org/2017/264.pdf
- Notes: abstract only. A right-to-left Montgomery ladder with a table of precomputed multiples of the base point for the fixed-base (key generation) case. `rfc7748_precomputed/README.md` (line 49) gives the table size as 25 KB for X448. [NS21] uses this paper's Algorithm 5 for key generation and Algorithm 7 for the shared secret, and reports that the reduction it describes is incomplete on paper. [FL26] Table 2 gives X448 key generation at 107.7 thousand cycles on Skylake for the AVX2 successor of this code.
- Implemented in: `rfc7748_precomputed/src/x448_x64.c`, `rfc7748_precomputed/src/fp448_x64.c` (README cites the paper at lines 20 to 22), `circl/dh/x448/curve_amd64.s` (cites "Equation 7" at line 145).

### [Mon87] Montgomery, "Speeding the Pollard and elliptic curve methods of factorization" (1987)

- Venue: Mathematics of Computation 48(177), pages 243 to 264. DOI 10.1090/S0025-5718-1987-0866113-7.
- Status: NOT DOWNLOADED. Two forms of the AMS PDF URL returned 403 to `curl`. Third-party copies exist but were not used.
- Notes: not read. [CS17] and [BL17] restate its formulas.

### [CJ19] Cremers, Jackson, "Prime, order please! Revisiting small subgroup and invalid curve attacks on protocols using Diffie-Hellman" (2019)

- Venue: IEEE CSF 2019. IACR ePrint 2019/526 (number confirmed).
- Status: NOT DOWNLOADED. ePrint only from the authors. A copy on a third-party course site was not used.
- Notes: not read. `circl/dh/x448/doc.go` (line 17) cites it for low-order point validation in X448.

---

## 9. SIMD and embedded implementations

### [FL26] Faz-Hernandez, Lopez, "High-performance elliptic curve cryptography: a SIMD approach to modern curves (thesis distillation)" (2026)

- Venue: Journal of the Brazilian Computer Society 32(1). DOI 10.5753/jbcs.2026.5548.
- Source URL: https://journals-sol.sbc.org.br/index.php/jbcs/article/download/5548/3875/38013
- Local file: `papers/faz-lopez-2026-simd-modern-curves-jbcs.pdf`, SHA-256 `b4c23ecfb1e8fec6094491fd75150b2eabe59d7f4b125579c30aa8f740f3ec14`
- Verified: title page text matched, 11 pages. Sections 3 and 4.1 to 4.3 and Tables 1 and 2 were read.
- Notes: This is the open summary of the first author's thesis and of [FLD19]. Section 3 describes field elements stored as two-way and four-way vectors with AVX2 and eight-way with AVX-512, and a Montgomery ladder step that runs on two parallel units. Table 2 (page 5) gives timings in thousands of cycles on Haswell, Skylake and Tiger Lake. X448 key generation: 129.0, 107.7, 53.7. X448 shared secret: 428.1, 364.2, 168.1. Ed448 key generation: 126.7, 104.9, 54.8. Ed448 signing: 132.7, 110.1, 57.4. Ed448 verification: 465.8, 409.5, 193.6. The table was read from a two-column text extraction, so the row assignment should be checked against the PDF before the numbers are quoted elsewhere. The Skylake shared secret figure (364.2) is below the best scalar figure in [NS21] (434.8), which shows that AVX2 pays off for the 448-bit ladder on that generation. The paper lists AVX-512 IFMA only in a timeline figure and reports no IFMA result for the 448-bit field.
- Implemented in: `hp-ecc-vec/src/eltfp448_1w_redradix.c`, `eltfp448_2w_redradix.c`, `eltfp448_4w_redradix.c`, `eltfp448_1w_fullradix.c`, `ladder448.c`, `edwards448.c`, `sign448.c`.

### [FLD19] Faz-Hernandez, Lopez, Dahab, "High-performance implementation of elliptic curve cryptography using vector instructions" (2019)

- Venue: ACM Transactions on Mathematical Software 45(3), article 25. DOI 10.1145/3309759.
- Status: NOT DOWNLOADED, paywalled. No ePrint version exists under the number guessed in the task list: 2018/1038 is [Sco18]. The author's page links only to the DOI. The thesis PDF on the lab site returned 404. The open thesis summary in CLEI Electronic Journal 27(3), DOI 10.19153/cleiej.27.3.3, was downloaded but has no text layer, so it was dropped in favour of [FL26].
- Notes: not read. [FL26] summarizes it. `hp-ecc-vec/README.md` (line 7) cites the DOI.

### [FL15] Faz-Hernandez, Lopez, "Fast implementation of Curve25519 using AVX2" (2015)

- Venue: Latincrypt 2015, LNCS 9230, pages 329 to 345. DOI 10.1007/978-3-319-22174-8_18.
- Status: NOT DOWNLOADED, paywalled. The lab URL returned 404. A third-party copy was not used.
- Notes: not read. [FL26] Table 1 lists it among the X25519 results.

### [HEY22] Hisil, Egrice, Yassi, "Fast 4 way vectorized ladder for the complete set of Montgomery curves" (2022)

- Venue: International Journal of Information Security Science 11(2), pages 12 to 24. IACR ePrint 2020/388 (number confirmed).
- Source URL: https://dergipark.org.tr/en/download/article-file/2329574
- Local file: `papers/hisil-2022-4way-ladder.pdf`, SHA-256 `9734325d788663a351bc58a97d424b909a9400429735b9471ac4e822160e5b8b`
- Verified: title page text matched, 13 pages. The abstract and the timing table on page 11 were read.
- Notes: A ladder step arranged as four field operations in parallel. The abstract reports 98,484 Skylake cycles for Curve25519 with AVX2 and 74,368 with AVX-512, against 81,600 for [FLD19]. The paper gives no Curve448 numbers. It is the layout to study if a 4-way ladder for the 448-bit field is attempted with 16 limbs of 28 bits.
- Implemented in: none of the reference libraries.

### [NS20] Nath, Sarkar, "Efficient 4-way vectorizations of the Montgomery ladder" (2020)

- Venue: IEEE Transactions on Computers 2022 (per a repository listing, not confirmed). IACR ePrint 2020/378 (number confirmed).
- Source URL: https://eprint.iacr.org/2020/378.pdf (fetched by hand, ePrint forbids automated download)
- Local file: `papers/nath-sarkar-2020-4way-ladder.pdf`, SHA-256 `5e38f355475858aa2e4605f05d49c4ab869745030ce8412bc473aff681526acd`
- Verified: 24 pages. Sections 3 to 7 and appendix A were read on 2026-12-16 from a text extraction.
- Notes: Two 4-way ladder algorithms, one for variable base and one for fixed base, with implementations for both Curve25519 and Curve448. Section 4, equation (6), represents an element of the 448-bit field by 16 limbs of 28 bits. Appendix A gives the multiplication: one Karatsuba step with three schoolbook products of 8 limbs, 192 limb products, equation (14) for the 16 columns, and a carry chain that leaves one bit extra in limbs 1 and 9. Section 4 names the interleaved chains. Section 6 gives the ladder step as Algorithm 8: two vector multiplications, one vector squaring, one unreduced multiplication by a constant and two Hadamard steps. Its remark 3 states that two more bits in every limb overflow the multiplication for Curve448, and that three more bits in limbs 7 and 15 alone do not. The squaring of the step needs only two of four lanes and is done with 56 `vpmuludq` in place of 108. Table 2 gives X448 with a variable base at 441,715 cycles on Haswell and 357,095 on Skylake, in assembly, against 518,467 and 421,211 for the two-way code of [FLD19] and 720,698 and 536,362 for the scalar code of [OLHFR17]. Table 3 gives the fixed base at 381,417 and 317,778.
- Implemented in: none of the reference libraries. The authors' assembly was not obtained.
- Used in cx448: `src/field/avx2.rs` takes the limb form, and cites remark 3 and appendix A for its bounds. Each lane runs the multiplication of libdecaf's `arch_32`, which is the method of appendix A with the interleaved chains. A second Karatsuba step on four limbs computes a product of eight limbs from 48 limb products, so that a multiplication takes 144 `vpmuludq` where appendix A takes 192, as `mul_karat_8x8` of hp-ecc-vec does. The ladder step is Algorithm 8 with the squaring of two lanes of section 6. Its Hadamard transforms (Algorithms 5 and 6) act on one limb in a lane where the paper's act on two, the weak reduction of libdecaf takes the place of the paper's shorter chain, and the multiplication by the constant adds the products of step 13 before it carries.

### [ABMB23] Anastasova, Azarderakhsh, Mozaffari Kermani, Beshaj, "Time-efficient finite field microarchitecture design for Curve448 and Ed448 on Cortex-M4" (2023)

- Venue: ICISC 2022. IACR ePrint 2023/168 (number confirmed).
- Source URL: https://par.nsf.gov/servlets/purl/10425460
- Local file: `papers/anastasova-2023-curve448-ed448-cortex-m4.pdf`, SHA-256 `da91f400bc96927352597901c4002d02023cbc87def529538b2bbb7ad97d0dd4`
- Verified: title page text matched, 22 pages. The abstract, Section 1.2 and the section list were read. Tables 2 and 3 were located but their rows were not transcribed.
- Notes: Section 3.2 gives a 448-bit multiplication for ARMv7-M that combines product scanning with operand caching and is built on the `UMAAL` instruction. Section 3.3 gives the matching squaring. Section 4 reports X448 point multiplication at 3,221 thousand cycles and the abstract reports Ed448 signing at 6,038 and verification at 7,404 thousand cycles. The abstract contains a misprint ("3,2KCCs"). [Len25] reports a faster X448 on the same core.
- Implemented in: none of the reference libraries.

### [Len25] Lenngren, "Assembly optimised Curve25519 and Curve448 implementations for ARM Cortex-M4 and Cortex-M33" (2025)

- Venue: IACR ePrint 2025/523 (number confirmed).
- Status: NOT DOWNLOADED, ePrint only. Manual URL: https://eprint.iacr.org/2025/523.pdf
- Notes: abstract only. Constant-time X448 in 2,273,479 cycles on Cortex-M4 and 2,170,710 on Cortex-M33 with DSP. By the abstracts this is the fastest published X448 on Cortex-M4, ahead of [ABMB23] (3,221 thousand) and [SA20] (6,285,904).

### [SA20] Seo, Azarderakhsh, "Curve448 on 32-bit ARM Cortex-M4" (2020)

- Venue: ICISC 2020, DOI 10.1007/978-3-030-68890-5_7. IACR ePrint 2021/1355 (number confirmed).
- Status: NOT DOWNLOADED. The Springer PDF URL returned an HTML page and the ePrint PDF is blocked. Manual URL: https://eprint.iacr.org/2021/1355.pdf
- Notes: abstract only, plus the figure of 6,285,904 cycles at 168 MHz from a search summary. [ABMB23] page 4 describes its multiplication as two-level and three-level subtractive Karatsuba.

### [ABSAM22] Anastasova, Bisheh-Niasar, Seo, Azarderakhsh, Mozaffari Kermani, "Efficient and side-channel resistant design of high-security Ed448 on ARM Cortex-M4" (2022)

- Venue: IEEE conference paper, venue line not present on the first page of the NSF copy.
- Source URL: https://par.nsf.gov/servlets/purl/10486311
- Local file: `papers/anastasova-2022-ed448-cortex-m4-side-channel.pdf`, SHA-256 `e34273afb6a72e1b9e54dae3ae984c9458857512fcfcb7ec3752ec9fc6b72f16`
- Verified: title page text matched, 4 pages. Only the abstract was read.
- Notes: The abstract claims the first Ed448 implementation for Cortex-M4, with scalar multiplication on the isogenous curve, and protections by point randomization, scalar blinding and a repeated signature against faults. It reports 39.88 ms to sign and 51.54 ms to verify, with protection costing under 6.4%. Useful as a list of the physical countermeasures that have been applied to Ed448.
- Implemented in: none of the reference libraries.

### [AEL+23] Anastasova, El Khatib, Laclaustra, Azarderakhsh, Mozaffari Kermani, "Highly optimized Curve448 and Ed448 design in wolfSSL and side-channel evaluation on Cortex-M4" (2023)

- Venue: IEEE DSC 2023. DOI 10.1109/DSC61021.2023.10354154.
- Source URL: https://par.nsf.gov/servlets/purl/10507260
- Local file: `papers/anastasova-2023-curve448-wolfssl-side-channel.pdf`, SHA-256 `53d71109a5b7ff12de47b0912d00b278434b0dd15cc4b51cca2c10676ccf40f6`
- Verified: title page text matched, 8 pages. Only the abstract was read.
- Notes: The abstract reports a TVLA evaluation of a Montgomery ladder for Curve448 that reveals DPA leakage, and countermeasures that cost about 1.2 million cycles, or 1.36 times the unprotected time. This concerns power analysis, which is outside the constant-time goal of cx448, but it documents that a constant-time ladder still leaks through power.
- Implemented in: none of the reference libraries.

### [BAM21] Bisheh-Niasar, Azarderakhsh, Mozaffari Kermani, "Area-time efficient hardware architecture for signature based on Ed448" (2021)

- Venue: IEEE Transactions on Circuits and Systems II 68(8), pages 2942 onward.
- Source URL: https://par.nsf.gov/servlets/purl/10337512
- Local file: `papers/bisheh-niasar-2021-ed448-fpga.pdf`, SHA-256 `4821b54fc0d0d4f1396e50b5dc3565618660eb4378ee99011f83e9fd95fd5405`
- Verified: title page text matched, 5 pages. Only the abstract was read.
- Notes: An FPGA design with a refined Karatsuba multiplier. The abstract reports 327 signatures and 189 verifications per second on an Artix-7. Hardware only. It is listed because the task asked for it and it has no bearing on portable Rust.
- Implemented in: none.

### [BAM20] Bisheh-Niasar, Azarderakhsh, Mozaffari Kermani, "Optimized architectures for elliptic curve cryptography over Curve448" (2020)

- Venue: Indocrypt 2020. IACR ePrint 2020/1338 (number confirmed).
- Status: NOT DOWNLOADED, ePrint only. Hardware only, low priority.

---

## 10. Side channels and formal verification

### [ZBB16] Zinzindohoue, Bartzia, Bhargavan, "A verified extensible library of elliptic curves" (2016)

- Venue: IEEE CSF 2016. HAL hal-01425957.
- Source URL: https://inria.hal.science/hal-01425957/document
- Local file: `papers/zinzindohoue-2016-verified-ec-library.pdf`, SHA-256 `bafc3287409ff7baaee317842282ced571319ab70a53e01710fa6e3c3dea04b2`
- Verified: title page text matched (the HAL cover page precedes the paper), 15 pages. Pages 2 to 4, 7 and 8 were scanned.
- Notes: A library in F* that covers Curve25519, Curve448 and NIST P-256. The table on page 8 lists Curve448 with 56-bit limbs, the Montgomery ladder and projective coordinates. Page 7 states that the authors enforce a source-level coding discipline against timing leaks but do not prove a side-channel theorem. This is the earliest machine-checked Curve448 field and ladder that I found, and a forerunner of HACL*.
- Implemented in: none of the reference libraries.

### curve448-lean (repository, not a paper)

- Location: `curve448-lean/README.md`, `curve448-lean/VERIFICATION.md`.
- Notes: The README (line 3) describes a `no_std` Rust implementation of X448, Ed448, Ed448ph and Decaf448 that is "formally verified in Lean 4 from the Rust source" through Charon and Aeneas (line 84). `VERIFICATION.md` (line 9) lists the top-level correctness theorems in `SoundnessContract.lean`. The claims were read, not checked. No paper for this project was found.

### Other verified libraries

- fiat-crypto: see [EPGSC19]. It provides the verified field for p448. It provides no verified curve operations for Curve448 in the files I looked at.
- HACL* (Zinzindohoue, Bhargavan, Protzenko, Beurdouche, IACR ePrint 2017/536, number confirmed): NOT DOWNLOADED. A search found no evidence that HACL* contains Curve448, X448 or Ed448. This is a negative search result, not a check of the HACL* repository.
- libjade, s2n-bignum, AWS-LC: a search found no evidence of a verified X448 or Ed448 in any of them. Their repositories were not inspected.

### Constant-time analysis

No paper was found that applies a constant-time verification tool specifically to a Curve448 implementation. RFC 7748 Section 5.1, RFC 8032 Section 8.1 and RFC 9496 Section 2.2 state the requirements.

---

## 11. Standards

### [FIPS186-5] NIST, "Digital signature standard (DSS)" (2023)

- Venue: FIPS 186-5.
- Source URL: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf
- Local file: `papers/nist-2023-fips-186-5.pdf`, SHA-256 `fbb9c7c2ba442f03c57b63b43c888311903c9d0f29f89b06efdebd9b619140c5`
- Verified: title page text matched, 86 pages. Section 7 was read in part.
- Notes: Section 7 specifies EdDSA: 7.1 parameters (c = 2 for Ed448, SHAKE256 required), 7.2 encoding (57 octets), 7.3 decoding with the square root for p = 3 mod 4, 7.4 key generation (b = 456), 7.6 signing and 7.7 verification. Section 7.8 specifies HashEdDSA (Ed448ph). Step 3 of 7.7 reads: check [2^c t]G = [2^c]R + [2^c u]Q', and "it's sufficient, but not required" to check the equation without the factor. Step 1 requires 0 <= t < n. Appendix A.2.3 covers key pair generation. [CS25] analyses the wording of step 3.
- Implemented in: see [RFC8032].

### [SP800-186] NIST, "Recommendations for discrete logarithm-based cryptography: elliptic curve domain parameters" (2023)

- Venue: NIST SP 800-186.
- Source URL: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf
- Local file: `papers/nist-2023-sp-800-186.pdf`, SHA-256 `53c7cf3340528aaa0a7bbeaef947f2099568192367d4341a7d4abceb55f78432`
- Verified: title page text matched, 75 pages. Sections 3.2.2.2, 3.2.3.2, 3.2.3.3 and Appendix B were scanned.
- Notes: Section 3.2.2.2 specifies Curve448, 3.2.3.2 Edwards448 and 3.2.3.3 E448. E448 is birationally equivalent to Curve448, and Edwards448 is 4-isogenous to both. Section 3.2.1.7 gives the Weierstrass form W-448. Appendix B.1 gives the birational maps, B.2 the map to W-448 and B.4 the 4-isogeny. The document notes that Curve448 is not isomorphic to a Weierstrass curve with a = -3. The three names (Curve448, Edwards448, E448) should be used exactly as defined here to avoid confusing the two Edwards curves.
- Implemented in: not applicable.

### [RFC8410] Josefsson, Schaad, "Algorithm identifiers for Ed25519, Ed448, X25519, and X448 for use in the Internet X.509 public key infrastructure" (2018)

- Venue: RFC 8410.
- Source URL: https://www.rfc-editor.org/rfc/rfc8410.txt
- Local file: `papers/rfc8410.txt`, SHA-256 `90a0ff0b3dd661d3e26e1873f40f2ca8b41709a7bbd755a1ed3599c4746313d2`
- Verified: header matched. Only the section list was read.
- Notes: Section 3 gives the algorithm identifiers, Section 4 the public key fields, Section 6 EdDSA signatures in certificates, Section 7 the private key format and Section 9 the ASN.1 module. Needed for the PKCS#8 and SPKI encodings of cx448 keys.
- Implemented in: not checked.

---

### [HAC] Menezes, van Oorschot, Vanstone, "Handbook of Applied Cryptography", chapter 14 (1996)

- URL: https://cacr.uwaterloo.ca/hac/about/chap14.pdf
- Local file: `papers/menezes-1996-hac-chapter-14.pdf`, checksum in `papers.sha256`
- Read: section 14.6.1, Algorithms 14.82 to 14.85 and Table 14.16.
- Notes: Algorithm 14.82 is the left-to-right k-ary exponentiation, also called the window method: precompute g^i for i below 2^k, then for each k-bit digit square k times and multiply by the table entry. Table 14.16 gives its cost as 2^k - 3 multiplications and one squaring for the table and one multiplication per digit. The text states that the best k depends on the length of the exponent.
- Used in cx448: the multiplication of `EdwardsPoint` (`src/edwards.rs`, `mul_bytes`) is Algorithm 14.82 in additive notation, with a table lookup that reads every entry. For 448 bits and an addition per digit, the count 2^k - 2 + ceil(448 / k) is 156, 126, 120 and 137 for k = 3, 4, 5 and 6. The code uses k = 4, six additions above the minimum, because two digits then fill a byte. Row in `SOURCES.md`.

### [SafeCurves] Bernstein, Lange, "SafeCurves: choosing safe curves for elliptic-curve cryptography" (2013 onwards)

- URL: https://safecurves.cr.yp.to/ (pages `transfer.html`, `verify.html` and `proof/<prime>.html`)
- Local files: `papers/safecurves-transfer.html`, `papers/safecurves-verify.html`, `papers/safecurves-proof-ed448-order.html`, `papers/safecurves-proof-ed448-order-factor-248-bit.html`, `papers/safecurves-proof-ed448-order-factor-103-bit.html`, checksums in `papers.sha256`
- Read: the two pages and the three proofs, in full.
- Notes: `verify.html` states that the data of each curve holds all prime divisors of the order of the base point and, recursively, of q - 1 for each prime q in the list, with a Pocklington proof per prime. The proof of the Ed448-Goldilocks order l names the 248-bit prime 547972593843380542316719287015009101629889568888367769396279985548530313239 as a divisor of l - 1. Its own proof and that of the 103-bit prime 6730519843040614479184435237013 are published the same way. Together with the small factors this gives l - 1 = 2 * 3 * 19^2 * 97 * 227393 * 3009341 * 342682509629 * 6730519843040614479184435237013 * (the 248-bit prime). `transfer.html` gives the embedding degree of Ed448-Goldilocks as (l - 1)/2, which is the order of p modulo l and can only be computed from this factorization. The order of p computed here from the nine primes is also (l - 1)/2, which confirms that the list is complete.
- Used in cx448: `PrimeField::MULTIPLICATIVE_GENERATOR` of the scalars. With the factorization, 7 has none of the orders (l - 1)/q, so it generates the multiplicative group. 2 and 3 do as well, and 5 does not. `tests/ff.rs` checks 7 against every prime of the list.

## Techniques by layer, best known

Costs are as the cited source states them. "Abstract" marks a figure taken from an abstract page of a paper that was not downloaded.

| Layer | Technique | Source | Cost as stated | Open question |
| --- | --- | --- | --- | --- |
| Field multiplication, 64-bit | 8 limbs of 56 bits, one-level golden-ratio Karatsuba | [Ham15] 3.2 | three half-size products in place of four. No cycle count in the paper | Portable Rust: whether Karatsuba beats schoolbook with `u128` is not measured in any paper found |
| Field multiplication, 64-bit, x86 with ADX | 7 saturated limbs, mulx/adcx/adox, proven reduction | [NS21] Alg. 1 | X448 shared secret 434,831 Skylake cycles against 530,984 for [OLHFR17] | Saturated against unsaturated in portable code is open. [NS21] says saturated wins on Skylake and later in assembly |
| Field multiplication, verified | 8 limbs of 56 bits, generated | [EPGSC19] p. 4 | benchmark rows on pp. 17 and 18, not transcribed | Use as test oracle |
| Field multiplication, 32-bit | 16 limbs of 28 bits | [Ham15] 3.2 | inputs below 2^28 * 5/4 allow one lazy addition | none |
| Field multiplication, Cortex-M4 | product scanning with operand caching on `UMAAL` | [ABMB23] 3.2 | X448 3,221 thousand cycles. [Len25] abstract: 2,273,479 | [Len25] not read |
| Field multiplication, AVX2 | 2-way and 4-way reduced radix | [FL26] 3, [FLD19] | X448 shared secret 364.2 thousand Skylake cycles | [NS20] (4-way ladder for Curve448) not read |
| Field multiplication, AVX-512 IFMA | none | none | none | No IFMA implementation of the 448-bit field found in the literature |
| Field multiplication, aarch64 | none | none | none | No aarch64 NEON or SVE field implementation found in the literature. [Ham15] covers 32-bit ARM NEON only |
| Reduction of ladder constant product | 8 limbs to 7 | [NS21] 3.2 | not separated | none |
| Inversion | Fermat, x^(p-2) | folklore, [Sco18] | about 447 squarings plus a short chain (my count, not from a paper) | No published addition chain for this prime was collected |
| Inversion | safegcd divsteps | [BY19] Thm 11.2 | 1294 divsteps for d = 448 (my arithmetic). 8,543 cycles at 255 bits | No 448-bit measurement published |
| Inversion | optimized binary GCD | [Por20], [MMSV26] | 6,253 cycles at 255 bits (abstract). 895 inner iterations at 448 bits (my arithmetic) | Use the corrected iteration count of [MMSV26]. No 448-bit measurement published |
| Square root, inverse square root | one exponentiation, p = 3 mod 4 | [RFC9496] 5.2, [RFC8032] 5.2.3 | one exponentiation | none |
| Legendre symbol | divstep-based Jacobi or Kronecker symbol | [Ham21], [AHST23] | 14.7% to 48.1% savings in SwiftEC hashing (abstract) | Neither paper read. Benefit for Elligator 2 on p448 unknown |
| Scalar field multiplication | word-serial Montgomery | libdecaf and OpenSSL source | none | No paper on reduction modulo the Ed448 order found. Folding on the 2^446 shape is unexplored in print |
| Edwards addition, a = -1 | extended coordinates | [His10] 5.1.3 | 8M dedicated, 8M + 1D unified | Not complete on the twist when p = 3 mod 4. Needs the isogeny argument of [Ham14] |
| Edwards doubling | projective, then extend on demand | [His10] 5.1.4 | 3M + 4S, or 4M + 4S when T is needed | none |
| Edwards addition, a = 1 | new formulas for Edwards448 | [LYX24] | 8M full, 7M mixed (search summary, unverified) | Paper not obtained. If correct it removes the need for the isogeny |
| Edwards addition, a = 1, complete | projective | [BL07] 4 | 10M + 1S + 1D | Slower but complete on edwards448 itself |
| Isogeny to the fast curve | 4-isogeny | [Ham14] 2 | about one doubling | Makes verification cofactored: [CS25] |
| Fixed-base multiplication | signed multi-comb | [Ham12] 3.3, [Ham15] 5 | about 2.03 M per bit at 7.5 KiB for a 250-bit scalar. 5 combs of 5 teeth, 15 KiB at 448 bits | Best (t, n, s) for 448 bits in Rust not published |
| Fixed-base X448 | right-to-left ladder with table | [OLHFR17], [FL26] Table 2 | 107.7 thousand Skylake cycles (AVX2 code), 25 KB table | Paper not read |
| Variable-base, secret scalar | fixed window with regular signed odd recoding | [BCLN14] Alg. 6 | ceil(log2(r)/(w - 1)) + 1 digits, one addition per window | none |
| X448 ladder step | x-only differential addition and doubling | [BL17] 4.6, [CS17] Alg. 1 and 2 | 5M + 4S + 1 constant multiplication | none |
| Double-scalar verification | wNAF interleaving with a base table | [Ham12] 3.4 | not stated per bit | none |
| Verification speed-up | half-size scalars by lattice reduction | [ABGLSV05] 4, [Por20b] | about 40% for ECDSA. 30% to 33% on Curve9767 (abstract) | No Ed448 measurement found. Interaction with cofactored verification not analysed in what I read |
| Batch verification | random linear combination, Bos-Coster or Pippenger | [BDLO12], [dR94], [Ber02] | failure probability 2^-128 with 128-bit randomizers | No Ed448 batch measurement found |
| Subgroup check | point halving | [Por22] | about twice as fast as multiplying by the order on Curve25519 (abstract) | Not read. 448-bit cost unknown |
| Decaf encode and decode | one inverse square root each | [Ham15d] p. 10, [RFC9496] 5.3 | 1 I2 + 7M and 1 I2 + 10M | none |
| Hash to group | Elligator 2 twice and add | [RFC9496] 5.3.4, [Ham20] 6 | two maps and one addition | none |
| Verification equation | cofactored, [4][S]B = [4]R + [4][k]A | [FIPS186-5] 7.7, [RFC8032] 8.8, [CS25] | two extra doublings | Papers disagree on whether cofactorless is permitted. [BJLSY15] defines both. [CS25] argues only cofactored is sanctioned. OpenSSL and wolfSSL differ |
| Signing API | derive the public key inside the signing function | [GCBM23] p. 5 | one fixed-base multiplication, or a stored key pair | none |

---

## Obtained by hand on 2026-12-15

These twenty papers were downloaded by hand from ePrint after the first pass, and are in `papers/` with checksums in `papers.sha256`. For each, the title on the first page was checked against the entry and the page count was read. The annotations of these papers in the sections above were written from abstract pages and are not yet revised against the full text. The table "Not found or not downloaded" below still lists them as it stood before.

| Paper | Identifier | File | Pages |
| --- | --- | --- | --- |
| Hisil, Wong, Carter, Dawson, "Twisted Edwards curves revisited" | ePrint 2008/522 | `hisil-2008-twisted-edwards-revisited.pdf` | 17 |
| Oliveira et al., "How to (pre-)compute a ladder" | ePrint 2017/264 | `oliveira-2017-precompute-ladder.pdf` | 22 |
| Nath, Sarkar, "Efficient arithmetic in (pseudo-)Mersenne prime order fields" | ePrint 2018/985 | `nath-sarkar-2018-pseudo-mersenne-arithmetic.pdf` | 37 |
| Nath, Sarkar, "Security and efficiency trade-offs for elliptic curve Diffie-Hellman at the 128-bit and 224-bit security levels" | ePrint 2019/1259 | `nath-sarkar-2019-ecdh-tradeoffs.pdf` | 15 |
| Nath, Sarkar, "Efficient 4-way vectorizations of the Montgomery ladder" | ePrint 2020/378 | `nath-sarkar-2020-4way-ladder.pdf` | 24 |
| Shelton, "A note on 'Reduction modulo 2^448 - 2^224 - 1'" | ePrint 2021/804 | `shelton-2021-note-reduction-448.pdf` | 4 |
| Pornin, "Optimized binary GCD for modular inversion" | ePrint 2020/972 | `pornin-2020-binary-gcd-inversion.pdf` | 16 |
| Pornin, "Optimized lattice basis reduction in dimension 2, and fast Schnorr and EdDSA signature verification" | ePrint 2020/454 | `pornin-2020-lattice-reduction-verification.pdf` | 16 |
| Pornin, "Point-halving and subgroup membership in twisted Edwards curves" | ePrint 2022/1164 | `pornin-2022-point-halving.pdf` | 7 |
| Hamburg, "Computing the Jacobi symbol using Bernstein-Yang" | ePrint 2021/1271 | `hamburg-2021-jacobi-bernstein-yang.pdf` | 9 |
| Aranha, Hvass, Spitters, Tibouchi, "Faster constant-time evaluation of the Kronecker symbol with application to elliptic curve hashing" | ePrint 2023/1261 | `aranha-2023-kronecker-symbol.pdf` | 11 |
| Scott, "On inversion modulo pseudo-Mersenne primes" | ePrint 2018/1038 | `scott-2018-inversion-pseudo-mersenne.pdf` | 11 |
| Chalkias, Garillot, Nikolaenko, "Taming the many EdDSAs" | ePrint 2020/1244 | `chalkias-2020-taming-eddsas.pdf` | 24 |
| Brendel, Cremers, Jackson, Zhao, "The provable security of Ed25519" | ePrint 2020/823 | `brendel-2020-provable-security-ed25519.pdf` | 26 |
| Cremers, Jackson, "Prime, order please!" | ePrint 2019/526 | `cremers-jackson-2019-prime-order-please.pdf` | 23 |
| Samwel, Batina, Bertoni, Daemen, Susella, "Breaking Ed25519 in WolfSSL" | ePrint 2017/985 | `samwel-2017-breaking-ed25519-wolfssl.pdf` | 20 |
| Poddebniak et al., "Attacking deterministic signature schemes using fault attacks" | ePrint 2017/1014 | `poddebniak-2017-fault-attacks-deterministic-signatures.pdf` | 21 |
| Seo, Azarderakhsh, "Curve448 on 32-bit ARM Cortex-M4" | ePrint 2021/1355 | `seo-azarderakhsh-2021-curve448-cortex-m4.pdf` | 14 |
| Lenngren, "Assembly optimised Curve25519 and Curve448 implementations for ARM Cortex-M4 and Cortex-M33" | ePrint 2025/523 | `lenngren-2025-curve448-cortex-m4-m33.pdf` | 19 |
| Bisheh-Niasar, Azarderakhsh, Mozaffari Kermani, "Optimized architectures for elliptic curve cryptography over Curve448" | ePrint 2020/1338 | `bisheh-niasar-2020-curve448-architectures.pdf` | 19 |

## Not found or not downloaded

Every ePrint number in this list was confirmed against the title and authors on the ePrint abstract page. The PDF could not be fetched because ePrint blocks automated PDF download, and no other legitimate open copy was found.

| Item | Identifier | What was tried |
| --- | --- | --- |
| Hisil, Wong, Carter, Dawson, "Twisted Edwards curves revisited" | ePrint 2008/522, DOI 10.1007/978-3-540-89255-7_20 | ePrint PDF (403), IACR archive (403). Replaced by [His10] |
| Li, Yu, Xu, "Fast and simple point operations on Edwards448 and E448" | DOI 10.1007/978-3-031-57728-4_13 | Springer PDF URL (HTML returned), search for an ePrint version (none found). Paywalled |
| Oliveira et al., "How to (pre-)compute a ladder" | ePrint 2017/264, DOI 10.1007/978-3-319-72565-9_9 | ePrint PDF (403), lab URL (404), author page (404) |
| Nath, Sarkar, "Efficient arithmetic in (pseudo-)Mersenne prime order fields" | ePrint 2018/985, DOI 10.3934/amc.2020113 | ePrint PDF (403), search for a journal PDF (none found) |
| Nath, Sarkar, "Security and efficiency trade-offs ..." | ePrint 2019/1259 | ePrint PDF (403) |
| Nath, Sarkar, "Efficient 4-way vectorizations of the Montgomery ladder" | ePrint 2020/378 | ePrint PDF (403), institute repository (no file) |
| Shelton, "A note on 'Reduction modulo 2^448 - 2^224 - 1'" | ePrint 2021/804 | ePrint PDF (403) |
| Pornin, "Optimized binary GCD for modular inversion" | ePrint 2020/972 | ePrint PDF (403), search for another copy (none found) |
| Pornin, "Optimized lattice basis reduction in dimension 2 ..." | ePrint 2020/454 | ePrint PDF (403) |
| Pornin, "Point-halving and subgroup membership in twisted Edwards curves" | ePrint 2022/1164 | ePrint PDF (403) |
| Pornin, "Double-odd elliptic curves" and "Truncated EdDSA/ECDSA signatures" | ePrint 2020/1558, 2022/938 | Numbers confirmed. Not pursued: neither abstract mentions a 448-bit curve |
| Pornin, "Faster modular inversion and Legendre symbol, and an X25519 speed record" | NCC Group blog, 2020 | Located by search. It is a web page, not fetched |
| Hamburg, "Computing the Jacobi symbol using Bernstein-Yang" | ePrint 2021/1271 | ePrint PDF (403). The author's page links only to ePrint |
| Aranha, Hvass, Spitters, Tibouchi, "Faster constant-time evaluation of the Kronecker symbol ..." | ePrint 2023/1261, DOI 10.1145/3576915.3616597 | ePrint PDF (403), author page (links to DOI and ePrint only) |
| Scott, "On inversion modulo pseudo-Mersenne primes" | ePrint 2018/1038 | ePrint PDF (403) |
| Chalkias, Garillot, Nikolaenko, "Taming the many EdDSAs" | ePrint 2020/1244, DOI 10.1007/978-3-030-64357-7_4 | ePrint PDF (403), search for an author copy (none found) |
| Brendel, Cremers, Jackson, Zhao, "The provable security of Ed25519" | ePrint 2020/823 | CISPA repository URL (empty file), core.ac.uk (403) |
| Cremers, Jackson, "Prime, order please!" | ePrint 2019/526 | ePrint PDF (403). A third-party course site copy was not used |
| Faz-Hernandez, Lopez, Dahab, "High-performance implementation of elliptic curve cryptography using vector instructions" | DOI 10.1145/3309759 | Author page (DOI only), thesis on lab site (404), university repository page (no direct file link found). Paywalled. No ePrint version found |
| Faz-Hernandez, Lopez, "Fast implementation of Curve25519 using AVX2" | DOI 10.1007/978-3-319-22174-8_18 | Lab URL (404). Paywalled |
| Seo, Azarderakhsh, "Curve448 on 32-bit ARM Cortex-M4" | ePrint 2021/1355, DOI 10.1007/978-3-030-68890-5_7 | Springer PDF URL (HTML returned), ePrint PDF (403) |
| Lenngren, "Assembly optimised Curve25519 and Curve448 implementations for ARM Cortex-M4 and Cortex-M33" | ePrint 2025/523 | ePrint PDF (403), search for another copy (none found) |
| Bisheh-Niasar et al., "Optimized architectures for elliptic curve cryptography over Curve448" | ePrint 2020/1338 | ePrint PDF (403). Hardware, low priority |
| Montgomery, "Speeding the Pollard and elliptic curve methods of factorization" | DOI 10.1090/S0025-5718-1987-0866113-7 | Two AMS PDF URLs (403) |
| Joye, Tunstall, "Exponent recoding and regular exponentiation algorithms" | DOI 10.1007/978-3-642-02384-2_21 | Guessed author URL (404), search (no open copy). Paywalled |
| Okeya, Takagi, width-w NAF paper | DOI 10.1007/3-540-36563-X_23 | Springer PDF URL (HTML returned). Paywalled |
| Romailler, Pelissier, EdDSA fault attack | FDTC 2017 | Company URL (HTML returned) |
| Samwel et al., Poddebniak et al., fault attacks | ePrint 2017/985, 2017/1014 | ePrint PDF (403) |
| HACL* | ePrint 2017/536 | Not pursued. No evidence it covers Curve448 |
| Straus, Shamir interleaving | none | Not searched for |
| Ristretto write-up at ristretto.group | none | Not fetched. [RFC9496] is the stable document |

### Things searched for and not found

- An AVX-512 IFMA implementation of X448, Ed448 or the 448-bit field.
- An aarch64 NEON or SVE implementation of the 448-bit field in a paper.
- A paper on Barrett, Montgomery or special-form reduction modulo the Ed448 group order.
- A fault attack or timing attack paper specific to Ed448 or X448. The attacks found are stated for EdDSA in general or for Ed25519.
- A security analysis of decaf448 beyond [Ham15d] and [RFC9496].
- A formally verified X448 or Ed448 in HACL*, libjade, s2n-bignum or AWS-LC.
- A new software speed record for X448 or Ed448 on x86-64 or aarch64 from 2022 to 2026. The newest desktop figures found are those in [FL26] Table 2.

The search used a general web search tool. The ePrint site search is disallowed by its `robots.txt` and was not used, so recent ePrint-only papers may have been missed.
