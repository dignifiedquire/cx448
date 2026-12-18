#!/usr/bin/env python3
"""Writes LIBDECAF-MAP.md: for each ported function, the libdecaf definition to read it against.

It first fills libdecaf's templates for Curve448 with libdecaf's own `template.py`, into
`research/refs/libdecaf-filled/`. Functions are then matched by name. NOTES covers the
functions whose libdecaf counterpart has another name or is inline code.
Usage: gen-libdecaf-map.py
"""
import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
REF = ROOT / "research/refs/libdecaf"
FILLED = ROOT / "research/refs/libdecaf-filled"
SKIP = "25519|ristretto|arch_arm_32|arch_neon|sha512|spongerng|shake|keccak|portable_endian|public_include|tmpl|generator"
# output below FILLED -> (template below libdecaf's src, kind, item)
TEMPLATES = {
    "ed448goldilocks/decaf.c": ("per_curve/decaf.tmpl.c", "curve", "ed448goldilocks"),
    "ed448goldilocks/scalar.c": ("per_curve/scalar.tmpl.c", "curve", "ed448goldilocks"),
    "ed448goldilocks/elligator.c": ("per_curve/elligator.tmpl.c", "curve", "ed448goldilocks"),
    "ed448goldilocks/eddsa.c": ("per_curve/eddsa.tmpl.c", "curve", "ed448goldilocks"),
    "p448/f_generic.c": ("per_field/f_generic.tmpl.c", "field", "p448"),
    "p448/f_field.h": ("per_field/f_field.tmpl.h", "field", "p448"),
}

# file -> (prefixes tried in order, libdecaf files the module doc names)
PORTED = {
    "src/field.rs": ("gf_",),
    "src/field/arch_ref64.rs": ("gf_",),
    "src/field/arch_32.rs": ("gf_",),
    "src/field/arch_x86_64.rs": ("gf_",),
    "src/scalar.rs": ("scalar_", "sc_"),
    "src/point.rs": ("", "point_"),
    "src/elligator.rs": ("",),
    "src/eddsa.rs": ("",),
}
RAW = "`gf_add_RAW` and `gf_sub_RAW` in `src/p448/{arch}/f_impl.h`"
# `{@name}` becomes the place `name` is defined at, `{@file@text}` the first line with `text`.
NOTES = {
    "invert_fermat": "`gf_invert`, {@gf_invert}. `invert` itself is a binary GCD on 64-bit targets, "
                     "see `src/field/gcd.rs`",
    "base_double_scalarmul_eq_non_secret": "none. It replaces `base_double_scalarmul_non_secret`, "
                                           "{@base_double_scalarmul_non_secret}, and `point_eq` in the "
                                           "verification, with the scalars of `src/scalar/lattice.rs`",
    "decaf_x448_portable": "`decaf_x448`, {@decaf_x448}",
    "decaf_x448_avx2": "none. On processors with AVX2 it replaces `decaf_x448`, {@decaf_x448}, with "
                       "the four-way ladder of Nath and Sarkar on `src/field/avx2.rs`",
    "add_nr": "`gf_add_nr`, a macro for `gf_add_RAW`, {@src/include/field.h@define gf_add_nr}",
    "add_raw": RAW,
    "sub_raw": RAW,
    "deserialize_with_flag": "`gf_deserialize`, {@gf_deserialize}",
    "deserialize_reduce": "`gf_deserialize` with its result ignored, {@gf_deserialize}",
    "conditional_swap": "`constant_time_cond_swap`, {@constant_time_cond_swap}",
    "or_masked": "the loop body of `constant_time_lookup`, {@constant_time_lookup}",
    "widen": "`widemul`, `src/include/{arch}/arch_intrinsics.h`",
    "recode": "`scalar_add` then `scalar_halve` at the head of each multiplication, "
              "{@filled/ed448goldilocks/decaf.c@(scalar1x, scalar, point_scalarmul_adjustment)}",
    "reduce_and_check_range": "the second half of `scalar_decode`, {@scalar_decode}",
    "decode_reduce": "`scalar_decode` with its result ignored, {@scalar_decode}",
    "fixed_window": "the code under `Fetch another block of bits`, "
                    "{@filled/ed448goldilocks/decaf.c@Fetch another block of bits}",
    "double_in_place": "`point_double_internal` called with `p == q`, {@point_double_internal}",
    "add_scaled_niels": "the body of `add_niels_to_pt`, {@add_niels_to_pt}",
    "sub_scaled_niels": "the body of `sub_niels_from_pt`, {@sub_niels_from_pt}",
    "skip_if": "the `before_double` argument",
    "hash_hash": "the macro `hash_hash`, {@filled/ed448goldilocks/eddsa.c@define hash_hash}",
    "hash_final": "the macro `hash_final`, {@filled/ed448goldilocks/eddsa.c@define hash_final}",
}
RUST_ONLY = "none, Rust only"


def fill_templates():
    """Fills the templates as libdecaf's build does, and fails if `template.py` does."""
    for output, (template, kind, item) in TEMPLATES.items():
        (FILLED / output).parent.mkdir(parents=True, exist_ok=True)
        command = ["python3", "-B", str(REF / "src/generator/template.py"), "--per", kind, "--item", item]
        if output.endswith(".h"):
            command += ["--guard", output]
        # The output path goes into the file's header, so it is relative, as in libdecaf's build.
        subprocess.run(command + ["-o", output, str(REF / "src" / template)], cwd=FILLED, check=True)


def sources():
    """Returns [(label, path)] for the files a function is looked up in."""
    plain = sorted(p for p in (REF / "src").rglob("*") if p.suffix in (".c", ".h") and not re.search(SKIP, str(p)))
    return ([(f"filled/{name}", FILLED / name) for name in TEMPLATES]
            + [(f"src/{p.relative_to(REF / 'src')}", p) for p in plain])


def definitions():
    """Returns {name: [(file, line)]} for the function definitions and function macros."""
    out = {}
    for rel, path in sources():
        for number, line in enumerate(path.read_text(errors="replace").split("\n"), 1):
            macro = re.match(r"^#define\s+(\w+)\(", line)
            if macro:
                out.setdefault(macro.group(1), []).append((rel, number))
                continue
            if not line or line[0] in " \t/*}#" or line.rstrip().endswith(";"):
                continue
            match = re.match(r"^(?:[\w\*]+\s+)*(?:API_NS\((\w+)\)|(\w+))\s*\(", line)
            name = match and (match.group(1) or match.group(2))
            if name and name not in ("if", "for", "while", "return", "sizeof", "switch", "__attribute__"):
                out.setdefault(name, []).append((rel, number))
    return out


def resolve(defs, note):
    """Fills the `{@...}` places of a note, and fails on one that is not found."""
    def place(match):
        parts = match.group(1).split("@")
        if len(parts) == 1:
            file, number = [h for h in defs[parts[0]] if h[0].endswith(".c")][0] if any(
                h[0].endswith(".c") for h in defs[parts[0]]) else defs[parts[0]][0]
            return f"`{file}:{number}`"
        path = dict(sources())[parts[0]]
        number = next(n for n, l in enumerate(path.read_text().split("\n"), 1) if parts[1] in l)
        return f"`{parts[0]}:{number}`"
    return re.sub(r"\{@([^}]*)\}", place, note)


def counterpart(defs, file, name):
    arch = re.search(r"arch_\w+", file)
    for prefix in (*PORTED[file], ""):
        for candidate in dict.fromkeys((prefix + name, prefix + re.sub(r"^decaf_", "", name))):
            hits = [(f, n) for f, n in defs.get(candidate, [])
                    if (f"{arch.group(0)}/" in f if arch and "arch_" in f else not re.search(r"arch_(32|x86_64)/", f))]
            # A header only declares what a C file defines.
            hits = [h for h in hits if h[0].endswith(".c")] or hits
            if hits:
                return f"`{candidate}`, " + ", ".join(f"`{f}:{n}`" for f, n in hits)
    note = NOTES.get(name)
    if note:
        return resolve(defs, note.replace("{arch}", arch.group(0) if arch else "arch_ref64"))
    return RUST_ONLY


def module_doc(path):
    lines = [l[3:].strip() for l in path.read_text().split("\n") if l.startswith("//!")]
    return " ".join(lines)


fill_templates()
defs = definitions()
commit = subprocess.run(["git", "-C", str(REF), "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
out = ["# cx448 against libdecaf", "",
       "Written by `research/gen-libdecaf-map.py`. Do not edit.", "",
       f"libdecaf is `research/refs/libdecaf` at commit `{commit}`. A path that starts with `src/`",
       "is below it. A path that starts with `filled/` is below `research/refs/libdecaf-filled/`,",
       "where this script fills libdecaf's templates for Curve448 with libdecaf's own",
       "`src/generator/template.py`, as libdecaf's build does.", "",
       "Each function is matched by name, so a row is where to read, and no claim that the code",
       "agrees.", "",
       "| Filled file | Template |", "|---|---|",
       *[f"| `filled/{o}` | `src/{t}` |" for o, (t, _, _) in TEMPLATES.items()], "",
       "## Files ported from libdecaf", ""]
total = unmatched = 0
for file in PORTED:
    out += [f"### `{file}`", "", module_doc(ROOT / file), "",
            "| Line | Function | libdecaf |", "|---:|---|---|"]
    for number, line in enumerate((ROOT / file).read_text().split("\n"), 1):
        match = re.match(r"\s*(?:pub(?:\([a-z]+\))? )?(?:const )?fn (\w+)", line)
        if not match:
            continue
        target = counterpart(defs, file, match.group(1))
        total += 1
        unmatched += target == RUST_ONLY
        out.append(f"| {number} | `{match.group(1)}` | {target} |")
    out.append("")
out += ["### `src/point/tables.rs`", "", module_doc(ROOT / "src/point/tables.rs"),
        "The source is `src/ed448goldilocks/decaf_tables.c`.", "",
        "## Files with no libdecaf source", ""]
others = sorted(p for p in (ROOT / "src").rglob("*.rs")
                if str(p.relative_to(ROOT)) not in PORTED and "tests" not in p.parts
                and p.name not in ("tests.rs", "tables.rs"))
out += ["| File | Lines | Module doc |", "|---|---:|---|"]
for path in others:
    out.append(f"| `{path.relative_to(ROOT)}` | {len(path.read_text().splitlines())} | {module_doc(path)} |")
out.append("")
(ROOT / "research/LIBDECAF-MAP.md").write_text("\n".join(out))
print(f"{total} functions, {unmatched} without a libdecaf counterpart")
