#!/usr/bin/env python3
"""Writes src/point/tables.rs from libdecaf's generated src/ed448goldilocks/decaf_tables.c.

Usage: research/gen-tables.py research/refs/libdecaf/src/ed448goldilocks/decaf_tables.c
The tests of the crate recompute both tables and compare them with this file.
"""
import re
import sys

text = open(sys.argv[1]).read()
literals = re.findall(r"FIELD_LITERAL\(([^)]*)\)", text)
elements = [[int(limb, 16) for limb in literal.split(",")] for literal in literals]
assert len(elements) == 4 + 240 + 96, len(elements)
assert all(len(element) == 8 and max(element) < 2**56 for element in elements)
comb, wnaf = elements[4:244], elements[244:]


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
open("src/point/tables.rs", "w").write(out)
