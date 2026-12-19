#!/usr/bin/env python3
"""Writes src/point/tables.rs from libdecaf's generated src/ed448goldilocks/decaf_tables.c.

The multiples of 2^225 times the generator are not in libdecaf. They are computed here from
libdecaf's generator, by a routine that must first reproduce libdecaf's own odd multiples.

Usage: research/gen-tables.py research/refs/libdecaf/src/ed448goldilocks/decaf_tables.c
The tests of the crate recompute the three tables and compare them with this file.
"""
import re
import sys

text = open(sys.argv[1]).read()
literals = re.findall(r"FIELD_LITERAL\(([^)]*)\)", text)
elements = [[int(limb, 16) for limb in literal.split(",")] for literal in literals]
assert len(elements) == 4 + 240 + 96, len(elements)
assert all(len(element) == 8 and max(element) < 2**56 for element in elements)
comb, wnaf = elements[4:244], elements[244:]

P = 2**448 - 2**224 - 1
TWISTED_D = -39082
LIMBS = 8
# The bit the scalar of the generator is split at in the verification with half-size scalars.
SPLIT = 225


def value(limbs):
    return sum(limb << (56 * i) for i, limb in enumerate(limbs))


def add(p, q):
    """Adds two affine points of the curve -x^2 + y^2 = 1 + d * x^2 * y^2."""
    (x1, y1), (x2, y2) = p, q
    t = TWISTED_D * x1 * x2 * y1 * y2 % P
    return ((x1 * y2 + y1 * x2) * pow(1 + t, -1, P) % P, (y1 * y2 + x1 * x2) * pow(1 - t, -1, P) % P)


def odd_multiples(p, count):
    """Returns p, 3p, 5p, ... as libdecaf stores them: (y - x) / 2, (y + x) / 2, d * x * y."""
    half = pow(2, -1, P)
    two, out, q = add(p, p), [], p
    for _ in range(count):
        x, y = q
        for coordinate in ((y - x) * half % P, (y + x) * half % P, TWISTED_D * x * y % P):
            out.append([(coordinate >> (56 * i)) & (2**56 - 1) for i in range(LIMBS)])
        q = add(q, two)
    return out


assert value(elements[2]) == 1, "the generator of libdecaf has z = 1"
base = (value(elements[0]), value(elements[1]))
assert odd_multiples(base, 32) == wnaf, "the routine does not reproduce libdecaf's odd multiples"
shifted = base
for _ in range(SPLIT):
    shifted = add(shifted, shifted)
wnaf_split = odd_multiples(shifted, 32)


def element(limbs, indent):
    pad = " " * indent
    out = pad + "FieldElement::literal([\n"
    for limb in limbs:
        digits = "%016x" % limb
        out += pad + "    0x" + "_".join(digits[i : i + 4] for i in range(0, 16, 4)) + ",\n"
    return out + pad + "]),\n"


def table(name, doc, entries):
    count = len(entries) // 3
    out = f"/// {doc}\npub(super) const {name}: [Niels; {count}] = [\n"
    for i in range(count):
        a, b, c = entries[3 * i : 3 * i + 3]
        out += "    Niels {\n"
        for field, limbs in (("a", a), ("b", b), ("c", c)):
            out += f"        {field}: " + element(limbs, 8).lstrip()
        out += "    },\n"
    return out + "];\n"


out = "//! Multiples of the generator, written by `research/gen-tables.py` from libdecaf.\n\n"
out += "use super::Niels;\nuse crate::field::FieldElement;\n\n"
out += table("PRECOMPUTED_BASE", "The comb tables of the generator: 5 combs of 5 teeth, 18 apart.", comb)
out += "\n"
out += table("PRECOMPUTED_WNAF", "The odd multiples 1 to 63 of the generator.", wnaf)
out += "\n"
out += table(
    f"PRECOMPUTED_WNAF_{SPLIT}",
    f"The odd multiples 1 to 63 of `2^{SPLIT}` times the generator, computed by `research/gen-tables.py`.",
    wnaf_split,
)
open("src/point/tables.rs", "w").write(out)
