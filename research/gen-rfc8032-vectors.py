#!/usr/bin/env python3
"""Writes src/eddsa/tests/vectors.rs from sections 7.4 and 7.5 of RFC 8032.

Usage: research/gen-rfc8032-vectors.py research/papers/rfc8032.txt
"""
import re
import subprocess
import sys

lines = open(sys.argv[1]).read().split("\n")
start = max(i for i, line in enumerate(lines) if line.startswith("7.4.  Test Vectors for Ed448"))
end = max(i for i, line in enumerate(lines) if line.startswith("8.  Security Considerations"))
body = [
    line
    for line in lines[start:end]
    if not line.startswith("Josefsson") and not line.startswith("RFC 8032") and line.strip() != "\f"
]

vectors, current, field = [], None, None
for line in body:
    text = line.strip()
    if text.startswith("-----"):
        if current and "SIGNATURE" in current:
            vectors.append(current)
        current, field = {"name": text[5:]}, None
    elif current is None:
        continue
    elif re.fullmatch(r"(ALGORITHM|SECRET KEY|PUBLIC KEY|CONTEXT|SIGNATURE):", text):
        field = text[:-1]
        current[field] = ""
    elif text.startswith("MESSAGE (length"):
        field = "MESSAGE"
        current[field] = ""
        current["length"] = int(text.split()[2])
    elif field == "ALGORITHM" and text:
        current[field] = text
    elif field and re.fullmatch(r"[0-9a-f]+", text):
        current[field] += text

assert len(vectors) == 11, len(vectors)
out = "//! Test vectors of RFC 8032, sections 7.4 and 7.5, written by\n"
out += "//! `research/gen-rfc8032-vectors.py`.\n\nuse hex_literal::hex;\n\n"
out += "pub(super) struct Vector {\n    pub(super) name: &'static str,\n    pub(super) prehashed: bool,\n"
out += "    pub(super) secret_key: [u8; 57],\n    pub(super) public_key: [u8; 57],\n"
out += "    pub(super) message: &'static [u8],\n    pub(super) context: &'static [u8],\n"
out += "    pub(super) signature: [u8; 114],\n}\n\n"
out += f"pub(super) const VECTORS: [Vector; {len(vectors)}] = [\n"


def literal(value, indent):
    pad = " " * indent
    if not value:
        return 'hex!("")'
    chunks = [value[i : i + 64] for i in range(0, len(value), 64)]
    return "hex!(\n" + "".join(f'{pad}    "{chunk}"\n' for chunk in chunks) + pad + ")"


for v in vectors:
    assert v["ALGORITHM"] in ("Ed448", "Ed448ph"), v
    assert len(v["SECRET KEY"]) == 114 and len(v["PUBLIC KEY"]) == 114 and len(v["SIGNATURE"]) == 228
    assert len(v["MESSAGE"]) == 2 * v["length"], (v["name"], len(v["MESSAGE"]), v["length"])
    out += "    Vector {\n"
    out += f'        name: "{v["name"]}",\n'
    out += f'        prehashed: {"true" if v["ALGORITHM"] == "Ed448ph" else "false"},\n'
    out += f'        secret_key: {literal(v["SECRET KEY"], 8)},\n'
    out += f'        public_key: {literal(v["PUBLIC KEY"], 8)},\n'
    out += f'        message: &{literal(v["MESSAGE"], 8)},\n'
    out += f'        context: &{literal(v.get("CONTEXT", ""), 8)},\n'
    out += f'        signature: {literal(v["SIGNATURE"], 8)},\n'
    out += "    },\n"
out += "];\n"
open("src/eddsa/tests/vectors.rs", "w").write(out)
subprocess.run(["rustfmt", "--edition", "2024", "src/eddsa/tests/vectors.rs"], check=True)
print([(v["name"], v["ALGORITHM"], v["length"], len(v.get("CONTEXT", "")) // 2) for v in vectors])
