"""Generate valid musl BSD-style binary catalogs and a direct lookup oracle."""

import struct
from collections import Counter
from hashlib import sha256

IDS = (
    1,
    2,
    3,
    7,
    8,
    15,
    16,
    31,
    63,
    127,
    128,
    254,
    255,
    256,
    257,
    511,
    512,
    1023,
    1024,
    2047,
    2048,
    4095,
    4096,
    8191,
    16384,
    32766,
    32767,
)


def suites():
    yield {1: {1: b"fallback"}}
    catalog = {}
    for i, key in enumerate((1, 2, 7, 63, 127, 128, 254, 255)):
        subset = IDS[: (1 << min(4, i))] if i < 5 else (IDS[-1],) if i == 5 else IDS
        catalog[key] = {msg: f"set {key} id {msg}".encode() for msg in subset}
    catalog[1][1] = b""
    catalog[254][32766] = b"x" * 2047
    catalog[255][32767] = "こんにちは 🌐".encode()
    yield catalog
    yield {
        key: {msg: f"{key}/{msg}".encode() for j, msg in enumerate(IDS) if (j + key) % 3}
        for key in range(3, 256, 8)
    }


def encode(catalog):
    sets, msgs, strings = bytearray(), bytearray(), bytearray()
    positions = {}
    for key in sorted(catalog):
        table = catalog[key]
        if not table or not 1 <= key <= 255:
            raise ValueError("invalid catalog set")
        sets += struct.pack(">3I", key, len(table), len(msgs) // 12)
        for msg in sorted(table):
            value = table[msg]
            if b"\0" in value or len(value) >= 2048 or not 1 <= msg <= 32767:
                raise ValueError("invalid catalog message")
            positions[key, msg] = len(strings)
            msgs += struct.pack(">3I", msg, len(value) + 1, len(strings))
            strings += value + b"\0"
    offset = len(sets) + len(msgs)
    header = struct.pack(">5I", 0xFF88FF89, len(catalog), offset + len(strings), len(sets), offset)
    return header + sets + msgs + strings, {k: 20 + offset + v for k, v in positions.items()}


def fixtures(out):
    counts = Counter()
    data = bytearray()
    files = []
    for i, catalog in enumerate(suites()):
        payload, offsets = encode(catalog)
        path = out / f"messages-{i}.cat"
        path.write_bytes(payload)
        files.append(path)
        for key in range(1, 256):
            for ident in IDS:
                text = catalog.get(key, {}).get(ident)
                kind = "hit" if text is not None else "missing_message" if key in catalog else "missing_set"
                for trial, seed in enumerate([0, 7]):
                    counts[kind] += 1
                    result = text if text is not None else b"fallback"
                    err = seed if text is not None else 42
                    data += struct.pack(
                        "<7I", i, key, ident, trial, err, offsets.get((key, ident), 0), len(result)
                    )
                    data += result + b"\0"
    (out / "expected.bin").write_bytes(data)
    return (
        bytes(data),
        files,
        dict(
            counts=counts,
            calls=sum(counts.values()),
            expected_bytes=len(data),
            expected_sha256=sha256(data).hexdigest(),
            catalogs={p.name: sha256(p.read_bytes()).hexdigest() for p in files},
        ),
    )
