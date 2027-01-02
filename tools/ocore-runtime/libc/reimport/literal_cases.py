"""Independent path text and list-edge oracle for the six freestanding images."""

import hashlib
import struct


def fixtures(out):
    cases = {0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF}
    for base, limit in [(2, 32), (10, 10)]:
        for p in range(limit):
            for n in range(max(0, base**p - 2), base**p + 3):
                cases.add(n)
    fds = sorted(cases)
    (out / "fds.inc").write_text(",".join(str(x) + "u" for x in fds) + "\n")
    data = bytearray()
    for i, fd in enumerate(fds):
        path = b"/proc/self/fd/" + str(fd).encode("ascii") + b"\x00"
        for off in range(32):
            buf = bytearray(0x81 + (i * 7 + off * 13 + j * 23) % 127 for j in range(64))
            buf[off : off + len(path)] = path
            if len(buf) != 64:
                raise ValueError("path overrun")
            data += struct.pack("<II", fd, off) + buf
    nrows = 0
    # Reconstruct each active chain from its index order. Preserve the removed
    # node's own links, observable behavior of this musl revision.
    for layout in range(2):
        for n in range(8):
            for k in range(max(n, 1)):
                initial = list(range(n))
                inserted = list(range(n))
                inserted.insert(k + 1, 7)
                edges = [[idx, idx] for idx in range(8)]
                states = [inserted, initial]
                if n:
                    states.append([i for i in initial if i != k])
                for phase, state in enumerate(states):
                    for index, node in enumerate(state):
                        edges[node] = [
                            state[index + 1] if index + 1 < len(state) else 8,
                            state[index - 1] if index else 8,
                        ]
                    data += struct.pack(
                        "<20I", layout, n, k, phase, *(v for edge in edges for v in edge)
                    )
                    nrows += 1
    (out / "expected.bin").write_bytes(data)
    return dict(
        corpus_sha256=hashlib.sha256((out / "fds.inc").read_bytes()).hexdigest(),
        expected_sha256=hashlib.sha256(data).hexdigest(),
        fd_count=len(fds),
        path_records=len(fds) * 32,
        link_records=nrows,
        bytes=len(data),
    )
