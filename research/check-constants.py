#!/usr/bin/env python3
"""Checks every constant of cx448 against its source, and writes research/SOURCES.md.

Each constant is read from the Rust source and compared with the text of the document that
defines it: an RFC or a paper under research/papers, or libdecaf and OpenSSL under
research/refs. A constant that a source defines by a formula is recomputed from that formula.
The script fails if a constant has no row or a row does not hold.

Usage: research/check-constants.py [--write]
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
PAPERS = ROOT / "research" / "papers"
LIBDECAF = ROOT / "research" / "refs" / "libdecaf" / "src"
OPENSSL = ROOT / "research" / "refs" / "openssl" / "crypto" / "ec" / "curve448"

P = 2**448 - 2**224 - 1
D = -39081
L = 2**446 - 13818066809895115352007386748515426880336692474882178609894547503885
BASE_X = 224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710
BASE_Y = 298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660
# The prime factors of l - 1, from the proofs of SafeCurves.
L_MINUS_ONE_FACTORS = [
    2,
    3,
    19,
    97,
    227393,
    3009341,
    342682509629,
    6730519843040614479184435237013,
    547972593843380542316719287015009101629889568888367769396279985548530313239,
]


def read(path):
    return pathlib.Path(path).read_text(errors="replace")


def squash(text):
    """Removes the line breaks and table borders an RFC puts inside a number."""
    return re.sub(r"[\s|]+", "", text)


def rust(file):
    return read(SRC / file)


def declaration(file, name):
    """Returns the text of `const NAME ... ;` in a Rust file."""
    match = re.search(r"const %s\b[^=]*=(.*?);\n" % re.escape(name), rust(file), re.S)
    assert match, f"{file}: no constant {name}"
    return match.group(1)


def integers(text):
    return [int(n.replace("_", ""), 0) for n in re.findall(r"\b(0x[0-9a-fA-F_]+|\d[\d_]*)\b", text)]


def number(file, name):
    values = integers(re.sub(r"_u\d+ as \w+|as \w+", "", declaration(file, name)))
    assert len(values) == 1, f"{file}: {name} is not one number: {values}"
    return values[0]


def limbs(file, name, bits, index=0):
    """Returns the value of the `index`-th `literal([...])` of a constant."""
    literals = re.findall(r"literal\(\[(.*?)\]\)", declaration(file, name), re.S)
    return sum(limb << (bits * i) for i, limb in enumerate(integers(literals[index])))


def c_limbs(text, name):
    """Returns the value of a scalar constant of OpenSSL, whose limbs are SC_LIMB(...)."""
    match = re.search(r"\b%s = \{(.*?)\}\s*\}\s*\}?" % re.escape(name), text, re.S)
    assert match, f"OpenSSL has no {name}"
    words = re.findall(r"SC_LIMB\(0x([0-9a-fA-F]+)ULL\)", match.group(1))
    return sum(int(word, 16) << (64 * i) for i, word in enumerate(words))


RFC7748 = read(PAPERS / "rfc7748.txt")
RFC8032 = read(PAPERS / "rfc8032.txt")
RFC8410 = read(PAPERS / "rfc8410.txt")
RFC9496 = read(PAPERS / "rfc9496.txt")
CURVE_DATA = read(LIBDECAF / "generator" / "curve_data.py")
ED448_DATA = CURVE_DATA[CURVE_DATA.index('"ed448goldilocks"') :]
DECAF_TMPL = read(LIBDECAF / "per_curve" / "decaf.tmpl.c")
SCALAR_TMPL = read(LIBDECAF / "per_curve" / "scalar.tmpl.c")
DECAF_TABLES = read(LIBDECAF / "ed448goldilocks" / "decaf_tables.c")
OSSL_SCALAR = read(OPENSSL / "scalar.c")
OSSL_CURVE = read(OPENSSL / "curve448.c")
OSSL_POINT_H = read(OPENSSL / "point_448.h")
SAFECURVES_PROOF = read(PAPERS / "safecurves-proof-ed448-order.html")
HISIL = "Hisil, Wong, Carter, Dawson 2008 [HWCD08], section 3.1"

ROWS = []


def row(constant, where, meaning, source, holds):
    assert holds, f"{constant} ({where}) does not match its source: {source}"
    ROWS.append((constant, where, meaning, source))


def libdecaf_data(key):
    match = re.search(r'"%s"\s*:\s*([^,\n]+)' % key, ED448_DATA)
    assert match, key
    return match.group(1).strip()


# The field.
for arch, headroom, limb_bits in (("arch_ref64", 9999, 56), ("arch_32", 2, 28), ("arch_x86_64", 60, 56)):
    header = read(LIBDECAF / "p448" / arch / "f_impl.h")
    file = f"field/{arch}.rs"
    row(
        "HEADROOM",
        file,
        f"{headroom} unreduced additions before a multiplication",
        f"libdecaf `p448/{arch}/f_impl.h`, `GF_HEADROOM`",
        number(file, "HEADROOM") == headroom and f"#define GF_HEADROOM {headroom}" in header,
    )
    row(
        "LIMB_BITS",
        file,
        f"{limb_bits} bits to a limb",
        f"libdecaf `p448/{arch}/f_impl.h`, `LIMB_PLACE_VALUE`; Hamburg 2015 [Ham15], section 3.2",
        number(file, "LIMB_BITS") == limb_bits and f"#define LIMB_PLACE_VALUE(i) {limb_bits}" in header,
    )
row(
    "MODULUS",
    "field/arch_*.rs",
    "p = 2^448 - 2^224 - 1, as limbs",
    "RFC 7748, section 4.2; checked by the field tests against fiat-crypto",
    "p  2^448 - 2^224 - 1" in RFC7748
    and all(
        "[MASK, MASK, MASK, MASK, MASK - 1, MASK, MASK, MASK]" in rust(f"field/{arch}.rs")
        for arch in ("arch_ref64", "arch_x86_64")
    )
    and "limbs[8] = MASK - 1;" in rust("field/arch_32.rs"),
)
NS20 = "Nath, Sarkar 2020 [NS20]"
ARCH_32 = read(LIBDECAF / "p448" / "arch_32" / "f_impl.h")
row(
    "HEADROOM",
    "field/avx2.rs",
    "2 unreduced additions before a multiplication, as in `arch_32`, whose operations each lane runs",
    f"libdecaf `p448/arch_32/f_impl.h`, `GF_HEADROOM`; {NS20}, section 6, remark 3: two more bits in "
    "every limb overflow the multiplication",
    number("field/avx2.rs", "HEADROOM") == 2 and "#define GF_HEADROOM 2" in ARCH_32,
)
row(
    "REDUCED",
    "field/avx2.rs",
    "2^28 + 2^4, above every limb after a weak reduction",
    "libdecaf `p448/arch_32/f_impl.h`, `gf_weak_reduce`: the low 28 bits of a limb plus the top 4 bits "
    "of a limb of 32 bits",
    squash(declaration("field/avx2.rs", "REDUCED")) == "(1<<28)+(1<<4)"
    and "a->limb[i] = (a->limb[i] & mask) + (a->limb[i-1]>>28);" in ARCH_32,
)
NS20_TEXT = squash(
    __import__("subprocess").run(
        ["pdftotext", "-layout", str(PAPERS / "nath-sarkar-2020-4way-ladder.pdf"), "-"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
)
row(
    "A24",
    "field/avx2.rs",
    "(A + 2) / 4 = 39082, the constant of the ladder step with BB in place of AA",
    f"{NS20}, section 3, with A = 156326 of section 2; RFC 7748, section 4.2, gives the same A",
    squash(declaration("field/avx2.rs", "A24")) == "(156_326+2)/4"
    and (156326 + 2) // 4 == 39082
    and "A=156326andB=1" in NS20_TEXT
    and "Theladderalgorithmusestheconstant(A+2)/4" in NS20_TEXT
    and "A  156326" in RFC7748,
)
MMSV26 = "Mahboubi, Melquiond, Strub, Vallejos Parada 2026 [MMSV26]"
row(
    "INNER",
    "field/gcd.rs",
    "k - 1 = 31 inner steps to an outer iteration, for k = 32",
    f"{MMSV26}, Listing 2, line 14; crrl `backend/w64/gf448.rs` uses the same k",
    number("field/gcd.rs", "INNER") == 31,
)
row(
    "OUTER",
    "field/gcd.rs",
    "ceil((2 * 448 - 1) / 31) = 29 outer iterations",
    f"{MMSV26}, Listing 2, line 9, and page 4, which corrects the count of Pornin 2020 [Por20]",
    number("field/gcd.rs", "OUTER") == -(-(2 * 448 - 1) // 31) == 29,
)
row(
    "MODULUS",
    "field/gcd.rs",
    "p in words of 64 bits",
    "RFC 7748, section 4.2",
    squash(declaration("field/gcd.rs", "MODULUS"))
    == squash("[u64::MAX, u64::MAX, u64::MAX, 0xffff_fffe_ffff_ffff, u64::MAX, u64::MAX, u64::MAX,]")
    and P == sum((0xFFFF_FFFE_FFFF_FFFF if i == 3 else 2**64 - 1) << (64 * i) for i in range(7)),
)
row(
    "INVERSE_OF_STEPS",
    "field/gcd.rs",
    "2^-(31 * 29) modulo p",
    f"{MMSV26}, Listing 2, line 30; a test doubles it 899 times",
    limbs("field/gcd.rs", "INVERSE_OF_STEPS", 56) == pow(2, -31 * 29, P),
)
row(
    "SER_BYTES",
    "field.rs",
    "56 bytes to a field element",
    "RFC 7748, section 5 (56 bytes for X448)",
    number("field.rs", "SER_BYTES") == 56 and (P.bit_length() + 7) // 8 == 56,
)

# The scalars.
row(
    "SCALAR_BITS",
    "scalar.rs",
    "446 bits in the group order",
    "libdecaf `generator/curve_data.py`, `scalar_bits`",
    number("scalar.rs", "SCALAR_BITS") == 446 == int(libdecaf_data("scalar_bits")) == L.bit_length(),
)
row(
    "SC_P",
    "scalar.rs",
    "the group order l",
    "RFC 8032, section 5.2, table 2, row L; OpenSSL `scalar.c`, `sc_p`",
    limbs("scalar.rs", "SC_P", 64) == L == c_limbs(OSSL_SCALAR, "sc_p")
    and "2^446-13818066809895115352007386748515426880336692474882178609894547503885" in squash(RFC8032),
)
row(
    "SC_R2",
    "scalar.rs",
    "2^896 mod l, the Montgomery constant R^2",
    "OpenSSL `scalar.c`, `sc_r2`; libdecaf `per_curve/scalar.tmpl.c`, line 17",
    limbs("scalar.rs", "SC_R2", 64) == pow(2, 896, L) == c_limbs(OSSL_SCALAR, "sc_r2"),
)
row(
    "MONTGOMERY_FACTOR",
    "scalar.rs",
    "-1 / l mod 2^64",
    "OpenSSL `scalar.c`, `MONTGOMERY_FACTOR`; libdecaf `per_curve/scalar.tmpl.c`, line 14",
    number("scalar.rs", "MONTGOMERY_FACTOR") == pow(-L, -1, 2**64)
    and "MONTGOMERY_FACTOR = (c448_word_t)0x3bd440fae918bc5ULL" in OSSL_SCALAR
    and 'pow(-q,2**64-1,2**64)' in SCALAR_TMPL,
)
row(
    "SCALAR_WINDOW_BITS",
    "scalar.rs",
    "window of 3 bits in the inversion",
    "libdecaf `per_curve/scalar.tmpl.c`, `scalar_invert`",
    number("scalar.rs", "SCALAR_WINDOW_BITS") == 3 and "const int SCALAR_WINDOW_BITS = 3;" in SCALAR_TMPL,
)

# The curve and the libdecaf point arithmetic.
for file in ("point.rs", "elligator.rs", "edwards.rs"):
    row(
        "EDWARDS_D",
        file,
        "d = -39081",
        "RFC 8032, section 5.2, table 2, row d; RFC 7748, section 4.2",
        number(file, "EDWARDS_D") == 39081
        and "-39081" in declaration(file, "EDWARDS_D")
        and "d  -39081" in RFC7748
        and "(i.e., -39081)" in RFC8032,
    )
row(
    "TWISTED_D, EFF_D",
    "point.rs",
    "d - 1 = -39082 of the isogenous twisted curve with a = -1, and its absolute value",
    "libdecaf `per_curve/decaf.tmpl.c`, lines 65 and 69; Hamburg 2015 [Ham15], section 5",
    "EDWARDS_D - 1" in declaration("point.rs", "TWISTED_D")
    and "-TWISTED_D" in declaration("point.rs", "EFF_D")
    and "#define TWISTED_D ((EDWARDS_D)-1)" in DECAF_TMPL
    and "#define EFF_D (-(TWISTED_D))" in DECAF_TMPL,
)
for file in ("point.rs", "eddsa.rs"):
    row(
        "COFACTOR",
        file,
        "cofactor 4",
        "RFC 7748, section 4.2; RFC 8032, section 5.2, table 2, row c",
        number(file, "COFACTOR") == 4 == int(libdecaf_data("cofactor"))
        and RFC7748.count("cofactor  4") == 3,
    )
row(
    "COMBS_N, COMBS_T, COMBS_S",
    "point.rs",
    "5 combs of 5 teeth, 18 apart",
    "libdecaf `generator/curve_data.py`, `combs`; OpenSSL `point_448.h`; Hamburg 2015 [Ham15], section 5",
    [number("point.rs", f"COMBS_{k}") for k in "NTS"] == [5, 5, 18]
    and libdecaf_data("combs") == "comb_config(5"
    and "comb_config(5,5,18)" in ED448_DATA
    and all(f"#define COMBS_{k} {v}" in OSSL_POINT_H for k, v in zip("NTS", (5, 5, 18))),
)
POR20B = "Pornin 2020 [Por20b]"
LATTICE_PAPER = squash(
    __import__("subprocess").run(
        ["pdftotext", "-layout", str(PAPERS / "pornin-2020-lattice-reduction-verification.pdf"), "-"],
        capture_output=True,
        check=True,
        text=True,
    ).stdout
)
CRRL = ROOT / "research" / "refs" / "crrl" / "src"
CRRL_LAGRANGE = read(CRRL / "backend" / "w64" / "lagrange.rs")
CRRL_ED448 = read(CRRL / "ed448.rs")
row(
    "TARGET_BITS",
    "scalar/lattice.rs",
    "a squared norm of t = len(l) + 1 = 447 bits ends the reduction",
    f"{POR20B}, Algorithm 4, lines 2 and 9",
    squash(declaration("scalar/lattice.rs", "TARGET_BITS")) == "SCALAR_BITSasu32+1"
    and L.bit_length() + 1 == 447
    and squash("t ← len(n) + 1") in LATTICE_PAPER
    and squash("if len(Nv ) ≤ t then") in LATTICE_PAPER,
)
row(
    "MAX_STEPS",
    "scalar/lattice.rs",
    "1 + 4 * 446 = 1785 steps, after which the reduction gives up",
    f"{POR20B}, section 2.4: the iterations of Algorithm 3 are at most 1 + 4 ceil(log ||u||). "
    "Algorithm 4 has no bound of its own in the paper, so the caller falls back to the full "
    "multiplication",
    squash(declaration("scalar/lattice.rs", "MAX_STEPS")) == "1+4*SCALAR_BITSasu32"
    and squash("the number of iterations is at most 1 + 4") in LATTICE_PAPER,
)
row(
    "COORDINATE_WORDS",
    "scalar/lattice.rs",
    "4 words hold the r = floor((len(l) + 4) / 2) = 225 bits of a coordinate",
    f"{POR20B}, Algorithm 4, line 2, and footnote 2, which allows a larger r; crrl "
    "`backend/w64/lagrange.rs`, `lagrange448_vartime`, keeps 256 bits as well",
    number("scalar/lattice.rs", "COORDINATE_WORDS") == 4
    and (L.bit_length() + 4) // 2 == 225 <= 4 * 64
    and squash("r ← b(len(n) + 4)/2c") in LATTICE_PAPER
    and "define_lagrange!(lagrange448_vartime, ZInt256, ZInt448, ZInt640, ZInt896);" in CRRL_LAGRANGE,
)
row(
    "SCALAR_WORDS, NORM_WORDS",
    "scalar/lattice.rs",
    "7 words of 64 bits hold l, and 14 hold l^2 and one bit for the sign of the inner product",
    f"{POR20B}, section 2.5: the norms need no more bits than l^2, and the inner product one more",
    number("scalar/lattice.rs", "SCALAR_WORDS") == 7
    and squash(declaration("scalar/lattice.rs", "NORM_WORDS")) == "2*SCALAR_WORDS"
    and L.bit_length() <= 7 * 64
    and (L * L).bit_length() + 1 <= 14 * 64
    and squash("Since |p| ≤ Nu , only one more bit than for the representation of Nu is sufficient")
    in LATTICE_PAPER,
)
row(
    "DECAF_WINDOW_BITS",
    "point.rs",
    "window of 5 bits in the variable-base multiplication",
    "libdecaf `generator/curve_data.py`, `window_bits`",
    number("point.rs", "DECAF_WINDOW_BITS") == 5 == int(libdecaf_data("window_bits")),
)
row(
    "DECAF_WNAF_FIXED_TABLE_BITS, DECAF_WNAF_VAR_TABLE_BITS",
    "point.rs",
    "wNAF tables of 5 and 3 bits",
    "libdecaf `generator/curve_data.py`, `wnaf`; OpenSSL `curve448.c`",
    number("point.rs", "DECAF_WNAF_FIXED_TABLE_BITS") == 5
    and number("point.rs", "DECAF_WNAF_VAR_TABLE_BITS") == 3
    and "wnaf_config(5,3)" in ED448_DATA
    and "#define C448_WNAF_FIXED_TABLE_BITS 5" in OSSL_CURVE
    and "#define C448_WNAF_VAR_TABLE_BITS 3" in OSSL_CURVE,
)
row(
    "WNAF_SPLIT_BITS",
    "point.rs",
    "the scalar of the generator is split at bit 225, and the upper part multiplies 2^225 times the generator",
    "crrl `ed448.rs`, `verify_helper_vartime` and `PRECOMP_B225`; Antipa and others 2005 [ABGLSV05], "
    "section 4, equation (5), splits at half the length of the order",
    number("point.rs", "WNAF_SPLIT_BITS") == 225
    and "We can split s*c1 = s0 + s1*2^225" in CRRL_ED448
    and "PRECOMP_B225" in CRRL_ED448
    and "SPLIT = 225\n" in read(ROOT / "research" / "gen-tables.py"),
)
ADJUSTMENT = (2 ** (5 * 5 * 18) - 1) % L
row(
    "POINT_SCALARMUL_ADJUSTMENT, PRECOMPUTED_SCALARMUL_ADJUSTMENT",
    "point.rs",
    "2^450 - 1 mod l for both, since 446 - 1 + 5 - (445 mod 5) = 5 * 5 * 18 = 450",
    "libdecaf `per_curve/decaf.tmpl.c`, lines 49 to 53; OpenSSL `curve448.c`, `precomputed_scalarmul_adjustment`",
    limbs("point.rs", "POINT_SCALARMUL_ADJUSTMENT", 64)
    == ADJUSTMENT
    == (2 ** (446 - 1 + 5 - (445 % 5)) - 1) % L
    == c_limbs(OSSL_CURVE, "precomputed_scalarmul_adjustment")
    and "POINT_SCALARMUL_ADJUSTMENT" in declaration("point.rs", "PRECOMPUTED_SCALARMUL_ADJUSTMENT")
    and "(2**(combs.n*combs.t*combs.s) - 1) % q" in DECAF_TMPL
    and "(2**(scalar_bits-1+window_bits - ((scalar_bits-1)%window_bits)) - 1) % q" in DECAF_TMPL,
)
RISTRETTO_FACTOR = pow(-D % P, (P + 1) // 4, P)
RISTRETTO_FACTOR = min(RISTRETTO_FACTOR, P - RISTRETTO_FACTOR)
row(
    "RISTRETTO_FACTOR",
    "point.rs",
    "the square root of -d below p / 2",
    "libdecaf `per_curve/decaf.tmpl.c`, line 59, with `msqrt` of `generator/curve_data.py`",
    limbs("point.rs", "RISTRETTO_FACTOR", 56) == RISTRETTO_FACTOR
    and RISTRETTO_FACTOR**2 % P == -D % P
    and "msqrt(d-1 if imagine_twist else -d,modulus,hi_bit_clear=True)" in DECAF_TMPL,
)
TABLE = [
    sum(int(limb, 16) << (56 * i) for i, limb in enumerate(literal.split(",")))
    for literal in re.findall(r"FIELD_LITERAL\(([^)]*)\)", DECAF_TABLES)
]
POINT_BASE = re.search(r"pub const BASE: Self = Self \{(.*?)\n    \};", rust("point.rs")[rust("point.rs").index("impl Point {") :], re.S)
POINT_BASE = dict(
    (name, sum(limb << (56 * i) for i, limb in enumerate(integers(body))))
    for name, body in re.findall(r"(\w): FieldElement::literal\(\[(.*?)\]\)", POINT_BASE.group(1), re.S)
)
assert "z: FieldElement::ONE" in rust("point.rs")
bx, by, bz, bt = POINT_BASE["x"], POINT_BASE["y"], 1, POINT_BASE["t"]
row(
    "Point::BASE",
    "point.rs",
    "the generator on the twisted curve, in extended coordinates",
    "libdecaf `ed448goldilocks/decaf_tables.c`, `point_base`; its Decaf448 encoding is the generator of RFC 9496, section 5.1 (tests/decaf448.rs)",
    [bx, by, bz, bt] == TABLE[:4]
    and (-bx * bx + by * by - bz * bz - (D - 1) * bt * bt) % P == 0
    and (bx * by - bz * bt) % P == 0
    and libdecaf_data("rist_base").strip('"') in squash(RFC9496),
)
TABLES_RS = [
    sum(limb << (56 * i) for i, limb in enumerate(integers(body)))
    for body in re.findall(r"FieldElement::literal\(\[(.*?)\]\)", rust("point/tables.rs"), re.S)
]
row(
    "PRECOMPUTED_BASE, PRECOMPUTED_WNAF",
    "point/tables.rs",
    "80 comb entries and 32 odd multiples of the generator",
    "libdecaf `ed448goldilocks/decaf_tables.c`, through `research/gen-tables.py`; the tests recompute both",
    len(TABLE) == 4 + 3 * 80 + 3 * 32
    and len(re.findall(r"Niels \{", rust("point/tables.rs"))) == 80 + 32 + 32
    and TABLES_RS[: 3 * (80 + 32)] == TABLE[4:],
)


def twisted_add(p, q):
    (x1, y1), (x2, y2) = p, q
    t = (D - 1) * x1 * x2 * y1 * y2 % P
    return ((x1 * y2 + y1 * x2) * pow(1 + t, -1, P) % P, (y1 * y2 + x1 * x2) * pow(1 - t, -1, P) % P)


def twisted_mul(n, p):
    out = (0, 1)
    for bit in bin(n)[2:]:
        out = twisted_add(out, out)
        if bit == "1":
            out = twisted_add(out, p)
    return out


WNAF_225 = TABLES_RS[3 * (80 + 32) :]


def halved_niels(point):
    x, y = point
    return [(y - x) * pow(2, -1, P) % P, (y + x) * pow(2, -1, P) % P, (D - 1) * x * y % P]


row(
    "PRECOMPUTED_WNAF_225",
    "point/tables.rs",
    "32 odd multiples of 2^225 times the generator",
    "computed by `research/gen-tables.py` from the generator of libdecaf, as crrl computes its "
    "`PRECOMP_B225`; recomputed here by double and add, and by the tests with 225 doublings",
    halved_niels((bx, by)) == TABLE[4 + 3 * 80 :][:3]
    and WNAF_225 == [c for i in range(32) for c in halved_niels(twisted_mul((2 * i + 1) << 225, (bx, by)))],
)

# X448.
row(
    "DECAF_X448_BASE_POINT",
    "point.rs",
    "u = 5",
    "RFC 7748, section 4.2, U(P); libdecaf `generator/curve_data.py`, `mont_base`",
    "let mut base = [0; X_PUBLIC_BYTES];\n    base[0] = 5;\n    XCoordinate(base)" in rust("point.rs")
    and "U(P)  5" in RFC7748
    and int(libdecaf_data("mont_base")) == 5,
)
row(
    "X_PUBLIC_BYTES, X_PRIVATE_BYTES, X_PRIVATE_BITS",
    "point.rs",
    "56 bytes and 448 bits",
    "RFC 7748, section 5",
    "SER_BYTES" in declaration("point.rs", "X_PUBLIC_BYTES")
    and "X_PUBLIC_BYTES" in declaration("point.rs", "X_PRIVATE_BYTES")
    and number("point.rs", "X_PRIVATE_BITS") == 448 == 8 * number("field.rs", "SER_BYTES")
    and "56-byte strings" in RFC7748,
)
row(
    "DECAF_X448_ENCODE_RATIO",
    "point.rs",
    "the X448 encoding of a point is that of twice its image",
    "libdecaf `generator/curve_data.py`, `x_encode_ratio`; OpenSSL `point_448.h`",
    number("point.rs", "DECAF_X448_ENCODE_RATIO") == 2 == int(libdecaf_data("x_encode_ratio"))
    and "#define X448_ENCODE_RATIO 2" in OSSL_POINT_H,
)
row(
    "the ladder constant -EDWARDS_D",
    "point.rs",
    "a24 = (156326 - 2) / 4 = 39081",
    "RFC 7748, section 5",
    "(156326 - 2) / 4" in RFC7748 and "= 39081 for curve448/X448" in RFC7748 and (156326 - 2) // 4 == -D,
)

# Ed448.
row(
    "DOM_S",
    "eddsa.rs",
    'the prefix "SigEd448" of dom4',
    "RFC 8032, section 2",
    'b"SigEd448"' in declaration("eddsa.rs", "DOM_S") and 'The octet string "SigEd448"' in RFC8032,
)
row(
    "EDDSA_PREHASH_BYTES",
    "eddsa.rs",
    "64 bytes of SHAKE256 as the prehash",
    "RFC 8032, section 5.2",
    number("eddsa.rs", "EDDSA_PREHASH_BYTES") == 64 and "PH being SHAKE256(x, 64)" in RFC8032,
)
row(
    "DECAF_EDDSA_448_PUBLIC_BYTES, DECAF_EDDSA_448_PRIVATE_BYTES, DECAF_EDDSA_448_SIGNATURE_BYTES",
    "point.rs, eddsa.rs",
    "57 bytes for keys, 114 for signatures",
    "RFC 8032, sections 5.2.5 and 5.2.6",
    number("point.rs", "DECAF_EDDSA_448_PUBLIC_BYTES") == 57
    and "DECAF_EDDSA_448_PUBLIC_BYTES" in declaration("point.rs", "DECAF_EDDSA_448_PRIVATE_BYTES")
    and "DECAF_EDDSA_448_PUBLIC_BYTES + DECAF_EDDSA_448_PRIVATE_BYTES"
    in " ".join(declaration("eddsa.rs", "DECAF_EDDSA_448_SIGNATURE_BYTES").split())
    and "57-octet" in RFC8032
    and "114" in RFC8032,
)
row(
    "EDDSA_ENCODE_RATIO, EDDSA_DECODE_RATIO",
    "eddsa.rs",
    "an encoded point is multiplied by 4, a decoded one by 1",
    "libdecaf `generator/curve_data.py`, `eddsa_encode_ratio`; OpenSSL `ed448.h`",
    number("eddsa.rs", "EDDSA_ENCODE_RATIO") == 4 == int(libdecaf_data("eddsa_encode_ratio"))
    and "4 / EDDSA_ENCODE_RATIO" in declaration("eddsa.rs", "EDDSA_DECODE_RATIO")
    and "#define C448_EDDSA_ENCODE_RATIO 4" in read(OPENSSL / "ed448.h"),
)

# The Ed448 points.
gx = limbs("edwards.rs", "GENERATOR", 56, 0)
AFFINE = rust("edwards.rs")[rust("edwards.rs").index("impl AffinePoint {") :]
affine = [
    sum(limb << (56 * i) for i, limb in enumerate(integers(body)))
    for body in re.findall(r"FieldElement::literal\(\[(.*?)\]\)", AFFINE[: AFFINE.index("pub const IDENTITY")], re.S)
]
row(
    "AffinePoint::GENERATOR",
    "edwards.rs",
    "the base point B, as x and y",
    "RFC 8032, section 5.2, table 2, row B",
    affine == [BASE_X, BASE_Y] and str(BASE_X) in squash(RFC8032) and str(BASE_Y) in squash(RFC8032),
)
row(
    "EdwardsPoint::GENERATOR, t",
    "edwards.rs",
    "x * y of the base point",
    "defined by the extended coordinates of [HWCD08], section 3",
    gx == BASE_X * BASE_Y % P,
)
ENCODED = BASE_Y.to_bytes(56, "little") + bytes([(BASE_X & 1) << 7])
row(
    "CompressedEdwardsY::GENERATOR",
    "edwards.rs",
    "the 57 bytes of the base point",
    "RFC 8032, section 5.2.2, applied to row B",
    bytes(
        integers(
            re.search(r"pub const GENERATOR: Self = Self\(\[(.*?)\]\);", rust("edwards.rs"), re.S).group(1)
        )
    )
    == ENCODED,
)
HAC = __import__("subprocess").run(
    ["pdftotext", "-layout", str(PAPERS / "menezes-1996-hac-chapter-14.pdf"), "-"],
    capture_output=True,
    check=True,
    text=True,
).stdout
ADDITIONS = {k: 2**k - 2 + -(-448 // k) for k in (3, 4, 5, 6)}
row(
    "WINDOW_BITS",
    "edwards.rs",
    "digits of 4 bits: 126 additions, against the minimum of 120 at 5 bits, so that two digits fill a byte",
    "Handbook of Applied Cryptography [HAC], Algorithm 14.82 and Table 14.16",
    number("edwards.rs", "WINDOW_BITS") == 4
    and "14.82 Algorithm Left-to-right k-ary exponentiation" in HAC
    and "Table 14.16" in HAC
    and ADDITIONS == {3: 156, 4: 126, 5: 120, 6: 137},
)

# The traits of ff.
row(
    "TWO_INV",
    "scalars/ff.rs",
    "(l + 1) / 2",
    "definition of `ff::PrimeField::TWO_INV`, from l of RFC 8032",
    limbs("scalars/ff.rs", "TWO_INV", 64) == (L + 1) // 2 and 2 * ((L + 1) // 2) % L == 1,
)
row(
    "MINUS_ONE, ROOT_OF_UNITY, ROOT_OF_UNITY_INV, S",
    "scalars/ff.rs",
    "l - 1, the element of order 2, with S = 1 because l - 1 = 2 * odd",
    "definition of `ff::PrimeField`, from l of RFC 8032",
    limbs("scalars/ff.rs", "MINUS_ONE", 64) == L - 1 and (L - 1) % 4 == 2,
)
row(
    "SQRT_EXPONENT",
    "scalars/ff.rs",
    "(l + 1) / 4, the exponent of a square root for l = 3 mod 4",
    "the method RFC 8032, section 5.2.3, uses for p; l from RFC 8032",
    sum(w << (64 * i) for i, w in enumerate(integers(declaration("scalars/ff.rs", "SQRT_EXPONENT"))))
    == (L + 1) // 4
    and L % 4 == 3,
)
PRODUCT = 19
for factor in L_MINUS_ONE_FACTORS:
    PRODUCT *= factor
row(
    "MULTIPLICATIVE_GENERATOR, DELTA",
    "scalars/ff.rs",
    "7 generates the multiplicative group, and DELTA = 7^2",
    "SafeCurves [SafeCurves], the primality proofs of l and of the factors of l - 1",
    "literal([7, 0, 0, 0, 0, 0, 0])" in rust("scalars/ff.rs")
    and "literal([49, 0, 0, 0, 0, 0, 0])" in rust("scalars/ff.rs")
    and PRODUCT == L - 1
    and all(pow(7, (L - 1) // q, L) != 1 for q in L_MINUS_ONE_FACTORS)
    and str(L_MINUS_ONE_FACTORS[-1]) in SAFECURVES_PROOF
    and str(L) in SAFECURVES_PROOF,
)
row(
    "MODULUS, NUM_BITS, CAPACITY",
    "scalars/ff.rs",
    "l in hexadecimal, 446 and 445",
    "RFC 8032, section 5.2, table 2, row L",
    ("0x%x" % L) in rust("scalars/ff.rs") and L.bit_length() == 446,
)

# PKCS#8.
row(
    "ED448_ALGORITHM_OID",
    "sign/pkcs8.rs",
    "1.3.101.113",
    "RFC 8410, section 3",
    '"1.3.101.113"' in rust("sign/pkcs8.rs") and "id-Ed448     OBJECT IDENTIFIER ::= { 1 3 101 113 }" in RFC8410,
)
row(
    "CURVE_PRIVATE_KEY_HEADER",
    "sign/pkcs8.rs",
    "the DER header of an octet string of 57 bytes",
    "RFC 8410, section 7, `CurvePrivateKey ::= OCTET STRING`",
    "[0x04, 0x39]" in rust("sign/pkcs8.rs") and "CurvePrivateKey ::= OCTET STRING" in RFC8410 and 0x39 == 57,
)

ASSUMPTIONS = [
    (
        "The columns of the vector multiplication fit 64 bits for operands within `HEADROOM`.",
        "field/avx2.rs, `mul`, `sqr`, `sqr_second_pair`",
        "libdecaf `p448/arch_32/f_impl.h`, `GF_HEADROOM`: each lane holds the values of `gf_mul` of "
        f"`arch_32`. {NS20}, appendix A, states the bound for limbs of 28 bits. The tests compare every "
        "limb with `arch_32`, also with every limb of both operands at the bound.",
        "#define GF_HEADROOM 2" in ARCH_32,
    ),
    (
        "The sums of four limbs in the second Karatsuba step of the vector multiplication fit 32 bits.",
        "field/avx2.rs, `mul8`",
        "Not stated by a source. A limb within `HEADROOM` is below 2 * (2^28 + 2^4), and four of them "
        "add up to less than 2^31 + 2^7. hp-ecc-vec `src/eltfp448_4w_redradix.c`, `mul_karat_8x8`, "
        "adds the same limbs and states no bound. The tests compare every limb with `arch_32`, also with "
        "every limb of both operands at the bound.",
        4 * 2 * (2**28 + 2**4) == 2**31 + 2**7 < 2**32,
    ),
    (
        "In the vector ladder step, a product plus (A + 2) / 4 times a reduced limb fits 64 bits, and "
        "the carry chain after it leaves limbs of at most 2^28.",
        "field/avx2.rs, `mulw_add`",
        "Not stated by a source. The sum is below 2^29 + 2^16 * (2^28 + 2^4) < 2^45, so that a carry "
        "is at most 2^17, and the last steps of libdecaf `p448/arch_32/f_impl.c`, `gf_mulw_unsigned`, "
        "add a carry of at most 1 to limbs 1 and 9. A debug assertion checks the result, and the tests "
        "run the largest limbs.",
        2**29 + 2**16 * (2**28 + 2**4) < 2**45
        and (2**45 + 2**17) >> 28 <= 2**17
        and (2**17 + 2**17 + 2**28 - 1) >> 28 <= 1
        and 39082 < 2**16,
    ),
    (
        "A subtraction biased by 2p does not go below zero for a subtrahend with limbs up to 2^29 - 4.",
        "field/avx2.rs, `sub_nr`",
        "Not stated by a source. libdecaf `include/field.h`, `gf_sub_nr`, biases by 2p, whose smallest "
        "limb is 2^29 - 4. A debug assertion checks the subtrahend, and the tests subtract the largest "
        "limbs and a product of the largest operands from zero.",
        2 * (2**28 - 1) - 2 == 2**29 - 4 >= 2**28 + 2**4 - 1,
    ),
    (
        "The reduction ends for every scalar k below l, with c0 = c1 * k modulo l and c0^2 + c1^2 below 2^447.",
        "scalar/lattice.rs, `split_non_secret`",
        f"{POR20B}. Section 2.4 proves that Algorithm 3 ends with a shortest vector of the lattice, and "
        "section 2.2 bounds its squared norm by (2 / sqrt(3)) * l, which has at most 447 bits. Algorithm 4 "
        "takes the same steps and leaves at the first squared norm of 447 bits. The paper does not spell "
        "out this last step. The tests compare with Algorithm 4 on big integers.",
        4 * L * L < 3 * 2 ** (2 * 447)
        and squash("returns a size-reduced basis whose smaller vector is a shortest non-zero vector") in LATTICE_PAPER
        and squash("N (d) ≤ γ2 vol(L) ≈ 1.16n") in LATTICE_PAPER,
    ),
    (
        "A word of the norms and of the inner product is dropped once the larger norm leaves it and one "
        "more bit free.",
        "scalar/lattice.rs, `split_non_secret`",
        f"{POR20B}, section 3, on the representation of integers: the inner product is at most the larger "
        "norm in size and needs one bit for its sign. Section 2.4 proves that no step makes them grow.",
        squash("we know that |p| ≤ Nu , but we need an extra sign bit") in LATTICE_PAPER
        and squash("N (u), N (v) and |hu, vi| can never be greater than the initial squared norm N (u)")
        in LATTICE_PAPER,
    ),
    (
        "The step subtracts for an inner product of zero, where line 12 of Algorithm 4 adds.",
        "scalar/lattice.rs, `split_non_secret`",
        "crrl `backend/w64/lagrange.rs` tests the sign bit alone. The two differ only for an inner "
        f"product of zero, which {POR20B}, section 2.4, shows to end Algorithm 3. The tests compare with "
        "the rule of the paper.",
        "if first || !sp.is_negative() {" in CRRL_LAGRANGE
        and squash("if hu, vi = 0, then the exit test matches and the algorithm exits") in LATTICE_PAPER,
    ),
    (
        "The check with half-size scalars accepts what the comparison of libdecaf accepts.",
        "point.rs, `base_double_scalarmul_eq_non_secret`",
        "Antipa and others 2005 [ABGLSV05], section 4: the equation may be multiplied by any v that is "
        "invertible modulo the order. crrl `ed448.rs`, `verify_helper_vartime`: c1 is not zero and below "
        "l, so it is invertible. RFC 9496, section 5: decaf448 has prime order l, so its elements have "
        "no part of low order. The tests compare the two on points with such a part.",
        "c1 != 0 and |c1| < L, hence c1 is invertible modulo L" in CRRL_ED448
        and "Since decaf448 is a prime-order group" in RFC9496,
    ),
    (
        "29 outer iterations of 31 steps end the binary GCD for every input below p.",
        "field/gcd.rs, `invert`",
        f"{MMSV26}, section 2.2, Corollary 10, and Remark 11: 2 * l(m) - 1 inner steps suffice, "
        "proved in Rocq and Why3. l(p) = 448.",
        P.bit_length() == 448 and 29 * 31 >= 2 * 448 - 1,
    ),
    (
        "The inversion needs no check of the GCD, which Listing 2 of the proof has.",
        "field/gcd.rs, `invert`",
        "RFC 7748, section 4.2, gives p as a prime, so every value from 1 to p - 1 has GCD 1 with it. "
        "A test covers the one other input, zero.",
        "p  2^448 - 2^224 - 1" in RFC7748,
    ),
    (
        "The unified addition of `EdwardsPoint` has no exceptional inputs.",
        "edwards.rs, `add_point`",
        f"{HISIL}: the formulas are complete when d is not a square and a is a square. "
        "Hamburg 2015 [Ham15], section 4: d = -39081 is not a square modulo p. Here a = 1.",
        pow(D % P, (P - 1) // 2, P) == P - 1,
    ),
    (
        "The denominator d * y^2 - 1 of the decoding is never zero.",
        "edwards.rs, `decompress_unchecked`",
        "It would need d = 1 / y^2, a square. Hamburg 2015 [Ham15], section 4, states that d is not one.",
        pow(D % P, (P - 1) // 2, P) == P - 1,
    ),
    (
        "A square root modulo p or l is a power with the exponent (n + 1) / 4.",
        "field.rs, `isr`; scalars/ff.rs, `sqrt`",
        "RFC 8032, section 5.2.3, for p = 3 mod 4. The same holds for l = 3 mod 4.",
        P % 4 == 3 and L % 4 == 3,
    ),
    (
        "The field multiplication splits an element at phi = 2^224, with phi^2 = phi + 1.",
        "field/arch_*.rs, `mul`",
        "Hamburg 2015 [Ham15], section 3.2.",
        (2**448 - 2**224 - 1) % P == 0,
    ),
    (
        "The map to Curve448 is u = y^2 / x^2.",
        "edwards.rs, `to_montgomery`; point.rs",
        "RFC 7748, section 4.2, the 4-isogeny from edwards448.",
        "(u, v) = (y^2/x^2, (2 - x^2 - y^2)*y/x^3)" in RFC7748,
    ),
    (
        "The scalars act as a field only on the subgroup of order l.",
        "edwards/subgroup.rs, edwards/group.rs",
        "RFC 7748, section 4.2: the curve has cofactor 4. Cremers and Jackson 2019 [CJ19] and "
        "Hamburg 2015 [Ham15d] treat the consequences. The unit tests show a failing case.",
        True,
    ),
    (
        "Ed448 verification multiplies by the cofactor.",
        "eddsa.rs, `decaf_ed448_verify`",
        "RFC 8032, section 5.2.7; Cinal and Sobolewski 2025 [CS25], section III, on verification "
        "through the isogeny.",
        "5.2.7" in RFC8032,
    ),
]
for claim, where, source, holds in ASSUMPTIONS:
    assert holds, claim


# The test vectors: every fixed value of the tests must appear in a published source.
import base64
import subprocess


def git_show(repo, path):
    return subprocess.run(
        ["git", "-C", str(ROOT / "research" / "refs" / repo), "show", f"HEAD:{path}"],
        capture_output=True,
        check=True,
        text=True,
    ).stdout


WYCHEPROOF = ROOT / "thirdparty" / "wycheproof" / "testvectors_v1"
VECTOR_SOURCES = {
    "RFC 7748, section 5.2 and 6.2": squash(RFC7748).lower(),
    "RFC 8032, sections 7.4 and 7.5": squash(RFC8032).lower(),
    "RFC 9496, appendix B": squash(RFC9496).lower(),
    "Wycheproof `ed448_test.json` and `x448_test.json`": (
        read(WYCHEPROOF / "ed448_test.json") + read(WYCHEPROOF / "x448_test.json")
    ).lower(),
    "noble-curves `src/ed448.ts`, `ED448_TORSION_SUBGROUP`": read(
        ROOT / "research" / "refs" / "noble-curves" / "src" / "ed448.ts"
    ).lower(),
    "RustCrypto `ed448-goldilocks/src/edwards/affine.rs`, `CompressedEdwardsY::GENERATOR`": bytes(
        integers(
            re.search(
                r"pub const GENERATOR: Self = Self\(\[(.*?)\]\);",
                read(
                    ROOT / "research" / "refs" / "rustcrypto-elliptic-curves" / "ed448-goldilocks"
                    / "src" / "edwards" / "affine.rs"
                ),
                re.S,
            ).group(1)
        )
    ).hex(),
    "SafeCurves, the proofs of l and of two factors of l - 1": "".join(
        read(path) for path in sorted(PAPERS.glob("safecurves-proof-*.html"))
    ),
}
TEST_FILES = sorted(
    list((ROOT / "tests").glob("*.rs")) + list(SRC.rglob("tests.rs")) + list(SRC.rglob("tests/*.rs"))
)
VECTORS = {}
for path in TEST_FILES:
    text = path.read_text()
    name = str(path.relative_to(ROOT))
    literals = [
        re.sub(r"[^0-9a-fA-F]", "", match).lower()
        for match in re.findall(r'hex!\(\s*((?:"[^"]*"\s*)+)\)', text)
    ]
    literals += re.findall(r'"(\d{20,})"', text)
    for literal in literals:
        if not literal:
            continue
        found = [source for source, body in VECTOR_SOURCES.items() if literal in body]
        assert found, f"{name}: a value has no published source: {literal[:40]}..."
        VECTORS.setdefault((name, found[0]), 0)
        VECTORS[(name, found[0])] += 1

# The small factors of l - 1 need no source: each divides l - 1 and is prime by trial division.
for factor in L_MINUS_ONE_FACTORS[:7]:
    assert (L - 1) % factor == 0 and all(factor % n for n in range(2, int(factor**0.5) + 1))

EVPPKEY = git_show("openssl", "test/recipes/30-test_evp_data/evppkey_ecx.txt")


def openssl_pem(label, name):
    match = re.search(r"%s\s*=\s*%s\n-----BEGIN [A-Z ]+-----\n(.*?)-----END" % (label, name), EVPPKEY, re.S)
    return base64.b64decode(match.group(1))


DATA = ROOT / "tests" / "data"
FILES = [
    (
        "tests/data/ed448-pkcs8-v1.der",
        "OpenSSL `test/recipes/30-test_evp_data/evppkey_ecx.txt`, `PrivateKey=ED448-1`",
        (DATA / "ed448-pkcs8-v1.der").read_bytes() == openssl_pem("PrivateKey", "ED448-1"),
    ),
    (
        "tests/data/ed448-spki.der",
        "OpenSSL `test/recipes/30-test_evp_data/evppkey_ecx.txt`, `PublicKey=ED448-1-PUBLIC`",
        (DATA / "ed448-spki.der").read_bytes() == openssl_pem("PublicKey", "ED448-1-PUBLIC"),
    ),
    (
        "tests/data/ed448-pkcs8-v2.der",
        "generated by `research/gen-pkcs8-vectors.py` from the two files above, as a "
        "`OneAsymmetricKey` of RFC 5958 with the public key, and accepted by OpenSSL",
        (DATA / "ed448-pkcs8-v2.der").read_bytes()[-57:]
        == (DATA / "ed448-spki.der").read_bytes()[-57:],
    ),
]
for name, source, holds in FILES:
    assert holds, name
assert sorted(p.name for p in DATA.iterdir()) == sorted(pathlib.Path(n).name for n, *_ in FILES)

# The generated files: each generator must write, from its stored source, the bytes in the tree.
GENERATED = [
    (
        ["src/point/tables.rs"],
        ["research/gen-tables.py", "research/refs/libdecaf/src/ed448goldilocks/decaf_tables.c"],
        "libdecaf `ed448goldilocks/decaf_tables.c`",
    ),
    (
        ["src/eddsa/tests/vectors.rs"],
        ["research/gen-rfc8032-vectors.py", "research/papers/rfc8032.txt"],
        "RFC 8032, sections 7.4 and 7.5",
    ),
    (
        [f"tests/data/{name}" for name in ("ed448-pkcs8-v1.der", "ed448-spki.der", "ed448-pkcs8-v2.der")],
        ["research/gen-pkcs8-vectors.py"],
        "OpenSSL `test/recipes/30-test_evp_data/evppkey_ecx.txt`; the third file adds the public "
        "key of the second to the first, as RFC 5958 allows, and OpenSSL must accept it",
    ),
]
for outputs, command, _ in GENERATED:
    before = [(ROOT / output).read_bytes() for output in outputs]
    subprocess.run(["python3", *command], cwd=ROOT, capture_output=True, check=True)
    after = [(ROOT / output).read_bytes() for output in outputs]
    for output, old in zip(outputs, before):
        (ROOT / output).write_bytes(old)
    assert before == after, f"{command[0]} does not reproduce {outputs}"

def declared_constants():
    names = set()
    for path in SRC.rglob("*.rs"):
        if "tests" in path.parts or path.name in ("tests.rs", "tables.rs"):
            continue
        for name in re.findall(r"^\s*(?:pub(?:\([a-z]+\))? )?const ([A-Z][A-Z_0-9]*)\b", path.read_text(), re.M):
            names.add(name)
    return names


# Constants that are sizes, masks or values derived in place, with no outside source.
DERIVED = {
    "ALL": "the eight values of `Hint`",
    "BASE": "see `Point::BASE`; `Precomputed::BASE` wraps `PRECOMPUTED_BASE`",
    "BYTE_SIZE": "`DECAF_EDDSA_448_SIGNATURE_BYTES`",
    "B_OVER_16": "half the bytes of a word, as in libdecaf `prepare_wnaf_table`",
    "GENERATOR": "see the rows of the generators",
    "IDENTITY": "the neutral element, (0, 1)",
    "LAST": "the top limb index",
    "LIMB_MASK": "`2^LIMB_BITS - 1`",
    "LOOSE": "test bound, from `HEADROOM`",
    "MASK": "`2^LIMB_BITS - 1`",
    "N": "local copy of a constant above",
    "NPRE": "table size from the table bits",
    "NTABLE": "table size from the window",
    "NVAR": "table size from the table bits",
    "ONE": "the number 1",
    "S": "local copy of `COMBS_S`, or `ff::PrimeField::S`",
    "SCALAR_LIMBS": "`SCALAR_BITS` over the word size",
    "SCALAR_SER_BYTES": "`SCALAR_BITS` over 8",
    "T": "local copy of `COMBS_T`",
    "TABLE_BITS_PRE": "local copy of `DECAF_WNAF_FIXED_TABLE_BITS`",
    "TABLE_BITS_VAR": "local copy of `DECAF_WNAF_VAR_TABLE_BITS`",
    "WBITS": "the bits of a word",
    "WINDOW": "local copy of `DECAF_WINDOW_BITS`",
    "WINDOW_MASK": "mask of the window",
    "WINDOW_T_MASK": "mask of the window's top bit",
    "X448_BASEPOINT_BYTES": "`DECAF_X448_BASE_POINT`",
    "ZERO": "the number 0",
    "ED448_ALGORITHM_ID": "`ED448_ALGORITHM_OID` without parameters, RFC 8410, section 3",
}

covered = set()
for constant, *_ in ROWS:
    covered.update(re.findall(r"[A-Z][A-Z_0-9]+", constant))
missing = declared_constants() - covered - set(DERIVED)
assert not missing, f"constants without a source: {sorted(missing)}"

lines = [
    "# Sources of the constants and assumptions of cx448",
    "",
    "Written by `research/check-constants.py --write`, which checks every row against the stored",
    "text of its source. Do not edit by hand. Keys in brackets refer to `REFERENCES.md`.",
    "",
    "## Constants with an outside source",
    "",
    "| Constant | File | Meaning | Source |",
    "|---|---|---|---|",
]
lines += [f"| `{c}` | `src/{w}` | {m} | {s} |" for c, w, m, s in ROWS]
lines += ["", "## Assumptions", "", "| Assumption | Where | Source |", "|---|---|---|"]
lines += [f"| {c} | `src/{w}` | {s} |" for c, w, s, _ in ASSUMPTIONS]
lines += [
    "",
    "## Test vectors",
    "",
    "Every hexadecimal value and every long decimal number in the tests appears verbatim in the",
    "source named here. Values such as `[0x42; 56]` are arbitrary inputs with no expected output",
    "attached. Property tests compare with fiat-crypto and num-bigint, not with fixed values.",
    "",
    "| Test file | Source | Values |",
    "|---|---|---:|",
]
lines += [f"| `{name}` | {source} | {count} |" for (name, source), count in sorted(VECTORS.items())]
lines += [
    "| `tests/*.rs`, `src/*/tests/wycheproof.rs` | Wycheproof, submodule `thirdparty/wycheproof`, read at run time | all |",
    "",
    "| Data file | Source |",
    "|---|---|",
]
lines += [f"| `{name}` | {source} |" for name, source, _ in FILES]
lines += [
    "",
    "## Generated files",
    "",
    "The checker runs each generator and compares its output with the file in the tree.",
    "",
    "| File | Generator | Input |",
    "|---|---|---|",
]
lines += [
    f"| {', '.join('`%s`' % o for o in outputs)} | `{command[0]}` | {source} |"
    for outputs, command, source in GENERATED
]
lines += [
    "",
    "## Constants derived in place",
    "",
    "| Constant | What it is |",
    "|---|---|",
]
lines += [f"| `{name}` | {what} |" for name, what in sorted(DERIVED.items())]
text = "\n".join(lines) + "\n"

if "--write" in sys.argv:
    (ROOT / "research" / "SOURCES.md").write_text(text)
else:
    assert (ROOT / "research" / "SOURCES.md").read_text() == text, "research/SOURCES.md is stale"
print(
    f"{len(ROWS)} constants, {len(ASSUMPTIONS)} assumptions and {sum(VECTORS.values())} test values"
    " match their sources"
)
