#!/usr/bin/env python3
"""Writes the PKCS#8 and SPKI test files of Ed448 under tests/data.

Two files are OpenSSL's own: the keys `ED448-1` and `ED448-1-PUBLIC` of its test data
`test/recipes/30-test_evp_data/evppkey_ecx.txt`, the first key of RFC 8032, section 7.4.

The third file has no published source. It is the same key as a `OneAsymmetricKey` of
RFC 5958 with its public key, built here, and kept only if OpenSSL parses it and derives the
same public key.

Usage: research/gen-pkcs8-vectors.py [path to openssl]
"""

import base64
import pathlib
import re
import subprocess
import sys

OPENSSL = sys.argv[1] if len(sys.argv) > 1 else "openssl"
ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = subprocess.run(
    ["git", "-C", str(ROOT / "research" / "refs" / "openssl"), "show",
     "HEAD:test/recipes/30-test_evp_data/evppkey_ecx.txt"],
    capture_output=True, check=True, text=True,
).stdout


def pem(label, name):
    match = re.search(r"%s\s*=\s*%s\n-----BEGIN [A-Z ]+-----\n(.*?)-----END" % (label, name), DATA, re.S)
    return base64.b64decode(match.group(1))


def tlv(tag, value):
    assert len(value) < 256
    length = bytes([len(value)]) if len(value) < 128 else bytes([0x81, len(value)])
    return bytes([tag]) + length + value


def openssl(*args, data):
    return subprocess.run([OPENSSL, *args], input=data, capture_output=True, check=True).stdout


v1 = pem("PrivateKey", "ED448-1")
spki = pem("PublicKey", "ED448-1-PUBLIC")
assert "PrivPubKeyPair = ED448-1:ED448-1-PUBLIC" in DATA

# id-Ed448 without parameters, the octet string of the key, and the public key in the context
# tag 1.
algorithm, private_key = v1[5:12], v1[12:]
assert v1 == tlv(0x30, tlv(0x02, b"\x00") + algorithm + private_key)
public_key = spki[-57:]
v2 = tlv(0x30, tlv(0x02, b"\x01") + algorithm + private_key + tlv(0x81, b"\x00" + public_key))
assert openssl("pkey", "-inform", "DER", "-pubout", "-outform", "DER", data=v2) == spki

out = ROOT / "tests" / "data"
out.mkdir(exist_ok=True)
(out / "ed448-pkcs8-v1.der").write_bytes(v1)
(out / "ed448-spki.der").write_bytes(spki)
(out / "ed448-pkcs8-v2-constructed.der").write_bytes(v2)
print("wrote", ", ".join(sorted(p.name for p in out.iterdir())))
