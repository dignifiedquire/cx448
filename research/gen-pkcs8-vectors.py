#!/usr/bin/env python3
"""Writes the PKCS#8 and SPKI test files of Ed448 under tests/data, checked with OpenSSL.

The key is test 1 of RFC 8032, section 7.4. The script builds the DER by hand, as RFC 8410
describes it, and accepts a file only if OpenSSL parses it and derives the public key of the
RFC from it.

Usage: research/gen-pkcs8-vectors.py [path to openssl]
"""

import pathlib
import subprocess
import sys

OPENSSL = sys.argv[1] if len(sys.argv) > 1 else "openssl"
SECRET = bytes.fromhex(
    "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3"
    "528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b"
)
PUBLIC = bytes.fromhex(
    "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778"
    "edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180"
)
# id-Ed448, 1.3.101.113, without parameters.
ALGORITHM = bytes.fromhex("3005" "0603" "2b6571")


def tlv(tag, value):
    assert len(value) < 256
    length = bytes([len(value)]) if len(value) < 128 else bytes([0x81, len(value)])
    return bytes([tag]) + length + value


def openssl(*args, data):
    return subprocess.run([OPENSSL, *args], input=data, capture_output=True, check=True).stdout


curve_private_key = tlv(0x04, SECRET)
spki = tlv(0x30, ALGORITHM + tlv(0x03, b"\x00" + PUBLIC))
v1 = tlv(0x30, tlv(0x02, b"\x00") + ALGORITHM + tlv(0x04, curve_private_key))
# OneAsymmetricKey of RFC 5958, version 2, with the public key in the context tag 1.
v2 = tlv(0x30, tlv(0x02, b"\x01") + ALGORITHM + tlv(0x04, curve_private_key) + tlv(0x81, b"\x00" + PUBLIC))

for name, der in (("v1", v1), ("v2", v2)):
    derived = openssl("pkey", "-inform", "DER", "-pubout", "-outform", "DER", data=der)
    assert derived == spki, f"OpenSSL derives another public key from {name}"
assert openssl("pkey", "-inform", "DER", "-outform", "DER", data=v1) == v1
assert openssl("pkey", "-pubin", "-inform", "DER", "-outform", "DER", data=spki) == spki

out = pathlib.Path(__file__).resolve().parent.parent / "tests" / "data"
out.mkdir(exist_ok=True)
(out / "ed448-pkcs8-v1.der").write_bytes(v1)
(out / "ed448-pkcs8-v2.der").write_bytes(v2)
(out / "ed448-spki.der").write_bytes(spki)
print(subprocess.run([OPENSSL, "version"], capture_output=True, text=True).stdout.strip())
print("wrote", ", ".join(sorted(p.name for p in out.iterdir())))
