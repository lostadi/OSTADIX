"""Regression checks for sfi_rewrite.py on compiler output forms.
Usage: python3 test_rewrite.py   (exits non-zero on failure)"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import sfi_rewrite  # noqa: E402


def entry_aligned(source, name):
    lines = sfi_rewrite.rewrite(source).splitlines()
    for i, line in enumerate(lines):
        if line.strip() in (f"{name}:", f'"{name}":'):
            return lines[i - 1].strip() == ".p2align 5"
    raise AssertionError(f"label {name} missing")


def main():
    failures = 0
    cases = {
        # GCC 15 style
        "plain": '\t.intel_syntax noprefix\n\t.text\n\t.globl f\n\t.type f, @function\nf:\n\tret\n',
        # GCC 16 style: every symbol quoted
        "quoted": '\t.intel_syntax noprefix\n\t.text\n\t.globl "f"\n\t.type "f", @function\n"f":\n\tret\n',
    }
    for name, source in cases.items():
        ok = entry_aligned(source, "f")
        print(f"{'ok  ' if ok else 'FAIL'} function entry bundle-aligned ({name} symbols)")
        failures += not ok
    out = sfi_rewrite.rewrite('\t.intel_syntax noprefix\n\t.text\n\tcall\t"g"@PLT\n\tcall\t[QWORD PTR 8[rax]]\n')
    ok = '\tcall\t"g"' in out and "\tcall\tr11" in out
    print(f"{'ok  ' if ok else 'FAIL'} quoted direct call stays direct; memory call is masked")
    failures += not ok
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
