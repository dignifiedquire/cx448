#!/usr/bin/env python3
"""Writes the seed corpus of the fuzz targets, fuzz/seeds/<target>/<name>.

Each seed selects edge values through the selector bytes that fuzz/src/input.rs and the target
read: values around 0, p, 2^448, the group order l and its multiples, limb boundaries, and the
points of low order.

Usage: python3 tools/gen-fuzz-seeds.py
"""

import pathlib
import shutil

ROOT = pathlib.Path(__file__).resolve().parent.parent / "fuzz" / "seeds"

# Selector values of Input::field_bytes and Input::scalar_bytes.
FIELD_EDGES = {"0": 12, "p": 13, "ones": 14, "half-p": 15, "2^224": 16, "2^56": 17, "2^392": 23}
SCALAR_EDGES = {"0": 10, "l": 11, "2l": 12, "3l": 13, "4l": 14, "ones": 15, "2^446": 16,
                "half-l": 17, "2^64": 18, "2^384": 23}
OFFSETS = {"": 0, "+1": 1, "-1": 0xFF}


def field(edge, offset=""):
    return bytes([FIELD_EDGES[edge], OFFSETS[offset]])


def scalar(edge, offset=""):
    return bytes([SCALAR_EDGES[edge], OFFSETS[offset]])


def raw(value, length=56):
    return b"\x00" + value.to_bytes(length, "little")


def low_order(index, change=0):
    return bytes([1, index, change])


def multiple(edge, offset="", change=0):
    return bytes([3]) + scalar(edge, offset) + bytes([change])


def write(target, seeds):
    directory = ROOT / target
    directory.mkdir(parents=True)
    for name, seed in seeds.items():
        (directory / name).write_bytes(seed)


def x448():
    seeds = {}
    for name in SCALAR_EDGES:
        for offset in OFFSETS:
            seeds[f"scalar-{name}{offset}_u-5"] = scalar(name, offset) + raw(5)
    for name in FIELD_EDGES:
        for offset in OFFSETS:
            seeds[f"scalar-rfc_u-{name}{offset}"] = raw(0x3D262FDDF9EC8E88) + field(name, offset)
    return seeds


def ed448_sign():
    seeds = {}
    for name, seed in {"zero": bytes(57), "ones": b"\xff" * 57, "count": bytes(range(57))}.items():
        for mode in (0, 1):
            for length in (0, 1, 255):
                context = bytes(range(length))
                seeds[f"{name}_mode-{mode}_context-{length}"] = seed + bytes([mode, length]) + context + b"abc"
    return seeds


def ed448_verify():
    seeds = {}
    for key in range(4):
        for r in range(4):
            seeds[f"raw_key-low{key}_r-low{r}"] = (
                b"\x00" + low_order(key) + low_order(r) + scalar("0") + b"\x00\x00\x00\x00"
            )
    for name in ("l", "2l", "ones"):
        seeds[f"raw_s-{name}"] = b"\x00" + multiple("half-l") + multiple("2^64") + scalar(name, "-1") + bytes(4)
    signed = b"\x01" + scalar("half-l", "+1") + scalar("2^384", "-1")
    for key in (0, 1, 2, 3, 0x80):
        for r in (0, 1, 2, 3, 0x80):
            seeds[f"signed_key-{key}_r-{r}"] = signed + bytes([key, r, 0, 3, 3]) + b"ctxabc"
    for kind in range(8):
        seeds[f"signed_change-{kind}"] = signed + bytes([0, 0, 1, 3, 3]) + b"ctxabc" + bytes([kind, 9, 2, 1])
    # The top bit of the last byte of the key, of R and of S.
    for last in range(3):
        seeds[f"signed_last-byte-{last}"] = signed + bytes([0, 0, 0, 3, 3]) + b"ctxabc" + bytes([5, last, 0, 7])
    return seeds


def point_decode():
    seeds = {}
    for name in FIELD_EDGES:
        for offset in OFFSETS:
            seeds[f"decaf-{name}{offset}"] = field(name, offset) + low_order(0) + scalar("l", "-1")
    for index in range(4):
        for change in (0, 1, 2, 3, 0x80, 0x40):
            seeds[f"eddsa-low{index}_change-{change}"] = field("0") + low_order(index, change) + scalar("half-l")
    for name in FIELD_EDGES:
        for last in (0, 0x80, 0x01):
            seeds[f"eddsa-y-{name}_last-{last}"] = field("0") + b"\x02" + field(name) + bytes([last, 0]) + scalar("0")
    seeds["eddsa-multiple"] = field("0") + multiple("2^64", "+1", 2) + scalar("4l")
    return seeds


def points():
    """Returns the inputs of PointPair::arbitrary, by name."""
    sources = {
        "base": b"\x00",
        "identity": b"\x01",
        "decoded": b"\x02" + raw(8),
        "eddsa-low2": b"\x03" + low_order(2),
        "hash-p": b"\x04" + field("p", "-1"),
        "uniform": b"\x05" + field("half-p") + field("2^224"),
        "multiple-l-1": b"\x06" + scalar("l", "-1"),
    }
    out = dict(sources)
    for name, source in sources.items():
        out[f"{name}_torque"] = bytes([source[0] | 0x40]) + source[1:]
        out[f"{name}_pscale"] = bytes([source[0] | 0x80]) + source[1:] + field("2^56", "-1")
    return out


def elligator():
    seeds = {}
    for name in FIELD_EDGES:
        for offset in OFFSETS:
            seeds[f"hash-{name}{offset}"] = field(name, offset) + field("2^224", "+1") + b"\x00"
    for name, point in points().items():
        seeds[f"point-{name}"] = field("0", "+1") + field("p", "-1") + point
    return seeds


def scalar_ops():
    seeds = {}
    load = lambda register, edge, offset="": bytes([0, register << 4]) + scalar(edge, offset)
    for name in SCALAR_EDGES:
        for offset in OFFSETS:
            seeds[f"decode-{name}{offset}"] = load(0, name, offset)
    pair = load(0, "l", "-1") + load(1, "half-l", "+1")
    for operation, name in ((2, "add"), (3, "sub"), (4, "mul"), (5, "invert"), (6, "halve"), (9, "eq")):
        seeds[name] = pair + bytes([operation, 0b100100])
    seeds["set-unsigned"] = bytes([7, 0]) + b"\xff" * 8
    seeds["cond-sel"] = pair + bytes([8, 0b100100, 1])
    seeds["invert-zero"] = bytes([5, 0])
    for length in (0, 1, 55, 56, 57, 112, 113, 114, 255):
        seeds[f"decode-long-{length}"] = bytes([1, 0, length]) + scalar("4l", "-1") * 5
    for name in ("l", "4l", "ones"):
        seeds[f"limbs-{name}"] = bytes([10, 0]) + scalar(name) + bytes([2, 0, 4, 0, 5, 0, 6, 0])
    return seeds


def point_ops():
    seeds = {}
    for name, point in points().items():
        seeds[f"point-{name}"] = bytes([0, 0, 0]) + point + bytes([4, 0, 0])
    setup = (
        bytes([0, 0x40, 0]) + points()["multiple-l-1"]
        + bytes([0, 0x80, 0]) + points()["hash-p"]
        + bytes([1, 0x40, 0]) + scalar("l", "-1")
        + bytes([1, 0x80, 0]) + scalar("half-l")
    )
    names = ("add", "sub", "double", "negate", "scalarmul", "double-scalarmul", "dual-scalarmul",
             "precompute", "precomputed-base", "base-double-scalarmul", "eq", "torque")
    for operation, name in enumerate(names, start=2):
        seeds[name] = setup + bytes([operation, 0b11001001, 0b00011001])
    seeds["pscale"] = setup + bytes([14, 0b11001001, 0]) + field("p", "-1")
    seeds["cond-sel"] = setup + bytes([15, 0b11001001, 0x40])
    # libdecaf returns the identity for a zero second scalar.
    seeds["base-double-scalarmul-zero"] = (
        setup + bytes([1, 0xC0, 0]) + scalar("0") + bytes([11, 0b11001001, 0b00011101])
    )
    return seeds


def field_ops():
    seeds = {}
    load = lambda register, edge, offset="": bytes([0, register << 4, 0]) + field(edge, offset)
    for name in FIELD_EDGES:
        for offset in OFFSETS:
            seeds[f"deserialize-{name}{offset}"] = load(0, name, offset)
    pair = load(0, "p", "-1") + load(1, "ones")
    names = ("add", "sub", "mul", "sqr", "sqrn", "mulw-unsigned", "mulw", "isr", "invert", "eq",
             "lobit", "mul-qnr", "div-qnr", "cond-neg", "cond-sel", "cond-swap", "strong-reduce",
             "weak-reduce", "add-nr", "sub-nr", "subx-nr")
    for operation, name in enumerate(names, start=1):
        seeds[name] = pair + bytes([operation, 0b100100, 0xFF, 0xFF, 0xFF])
    # An unreduced sum, squared.
    seeds["add-nr-then-sqr"] = pair + bytes([19, 0b100100, 0, 4, 0b100010, 0])
    return seeds


def main():
    if ROOT.exists():
        shutil.rmtree(ROOT)
    write("x448", x448())
    write("ed448_sign", ed448_sign())
    write("ed448_verify", ed448_verify())
    write("point_decode", point_decode())
    write("elligator", elligator())
    write("scalar", scalar_ops())
    write("point_ops", point_ops())
    write("field", field_ops())


if __name__ == "__main__":
    main()
