#!/usr/bin/env python3
"""Make deliberately unsafe copies of a verified compartment image.

Each mutation replaces one sandboxing sequence in the linked ELF with
same-length unsafe bytes. sfi_verify.py must reject every copy.
Usage: mutate.py VERIFIED.elf OUT_DIR   (prints one path per mutation)
"""
import pathlib
import sys

MUTATIONS = {
    # mov rax,[r15+r14] -> mov rax,[rdi] ; nop
    "unmasked-load": (bytes.fromhex("4b8b0437"), bytes.fromhex("488b0790")),
    # and r14d,-32 before an indirect jump -> 4 nops
    "unaligned-indirect-branch": (bytes.fromhex("4183e6e04f8d1c3741ffe3"),
                                  bytes.fromhex("909090904f8d1c3741ffe3")),
    # lea r11,[r15+r14] ; jmp r11 -> jmp to the unmasked 64-bit r14 (via r11 = r14)
    "unmasked-indirect-branch": (bytes.fromhex("4f8d1c3741ffe3"), bytes.fromhex("4d89f39041ffe3")),
    # mov r14d,r11d (return path) -> mov r14,r11 would keep the upper half: use a 64-bit write
    "r14-64-bit-write": (bytes.fromhex("4589de"), bytes.fromhex("4d89de")),
    # and r14d,-32 -> syscall ; nop ; nop
    "system-call": (bytes.fromhex("4183e6e0"), bytes.fromhex("0f059090")),
    # lea r11,[r15+r14] -> mov r15,r11 ; nop  (overwrite the base register)
    "base-register-write": (bytes.fromhex("4f8d1c37"), bytes.fromhex("4d89df90")),
}


def main(argv):
    source = pathlib.Path(argv[1]).read_bytes()
    out = pathlib.Path(argv[2])
    out.mkdir(parents=True, exist_ok=True)
    for name, (old, new) in MUTATIONS.items():
        assert len(old) == len(new), name
        index = source.find(old)
        if index < 0:
            print(f"mutate: pattern for {name} not found", file=sys.stderr)
            return 1
        path = out / f"{name}.elf"
        path.write_bytes(source[:index] + new + source[index + len(old):])
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
