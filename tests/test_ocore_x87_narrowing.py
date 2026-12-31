"""Native x86-64 differential test. Requires the CI LLVM profile and a built ocorec."""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import unittest


SOURCE = """
float single(long double x) { return (float)x; }
double twice(long double x) { return (double)x; }
"""

# Construct exact 80-bit inputs without doing arithmetic in the host language.
# The two values around 1 + 2^-24 would tie if first narrowed to binary64.
DRIVER = r"""
#include <fenv.h>
#include <float.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
_Static_assert(LDBL_MANT_DIG == 64 && sizeof(long double) == 16, "need SysV extended");
extern float single(long double);
extern double twice(long double);
struct sample { uint64_t significand; uint16_t exponent; };
static const struct sample inputs[] = {
    {0,0}, {1,0}, {0x7fffffffffffffff,0}, {0x8000000000000000,1},
    {0x8000000000000000,16383}, {0x80000000000003ff,16383},
    {0x8000000000000400,16383}, {0x8000000000000401,16383},
    {0x8000007fffffffff,16383}, {0x8000008000000000,16383},
    {0x8000008000000001,16383}, {0x8000018000000000,16383},
    {0x8000000000000000,16383-150}, {0x8000000000000001,16383-150},
    {0x8000000000000000,16383-1075}, {0x8000000000000001,16383-1075},
    {0xffffffffffffffff,32766}, {0x8000000000000000,32767},
    {0xc123456789abcdef,32767}, {0x8123456789abcdef,32767}
};
int main(void) {
    const int modes[] = {FE_TONEAREST,FE_DOWNWARD,FE_UPWARD,FE_TOWARDZERO};
    for (int m=0; m<4; ++m) {
        if (fesetround(modes[m])) return 1;
        for (int sign=0; sign<2; ++sign) {
            for (unsigned i=0; i<sizeof(inputs)/sizeof(*inputs); ++i) {
                struct sample s=inputs[i];
                s.exponent |= sign << 15;
                long double x;
                memcpy(&x,&s,sizeof x);
                if (feclearexcept(FE_ALL_EXCEPT)) return 2;
                float f=single(x);
                int ff=fetestexcept(FE_ALL_EXCEPT);
                if (feclearexcept(FE_ALL_EXCEPT)) return 3;
                double d=twice(x);
                int df=fetestexcept(FE_ALL_EXCEPT);
                if (fegetround()!=modes[m]) return 4;
                uint32_t a; uint64_t b;
                memcpy(&a,&f,sizeof a); memcpy(&b,&d,sizeof b);
                printf("%d %d %u %08x %x %016lx %x\n",m,sign,i,a,ff,b,df);
            }
        }
    }
}
"""


class X87Narrowing(unittest.TestCase):
    def test_native_narrowing_matches_clang(self):
        self.assertEqual((platform.system(), platform.machine()), ("Linux", "x86_64"))
        clang = os.environ["OCORE_TEST_CLANG"]
        parser = Path(os.environ["OCORE_TEST_LLVM_LIBRARY"])
        compiler = Path(os.environ["OCOREC_BIN"]).resolve(strict=True)
        profile = json.loads((Path(__file__).resolve().parents[1] / "ci/llvm-22.1.6-linux-x64.json").read_bytes())
        def digest(path):
            with Path(path).open("rb") as stream:
                return hashlib.file_digest(stream, "sha256").hexdigest()

        self.assertEqual(digest(clang), profile["members"]["bin/clang"]["sha256"])
        self.assertEqual(digest(parser), profile["parser"]["sha256"])
        self.assertEqual(digest(compiler), os.environ["OCOREC_BIN_SHA256"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "input.c").write_text(SOURCE)
            (root / "driver.c").write_text(DRIVER)

            def run(*argv):
                return subprocess.check_output(argv, cwd=root, timeout=60)

            run(clang, "-O0", "-S", "-emit-llvm", "input.c", "-o", "input.ll")
            self.assertEqual((root / "input.ll").read_text().count("fptrunc x86_fp80"), 2)
            run(clang, "-c", "input.ll", "-o", "reference.o")
            run(compiler, "input.ll", "--input-kind", "llvm-ir", "--emit", "mir",
                "--target", "x86_64-unknown-none", "--llvm-library", parser,
                "--llvm-sha256", profile["parser"]["sha256"], "-o", "input.json")
            run(compiler, "input.json", "--input-kind", "native-ir", "--emit", "obj",
                "--target", "x86_64-unknown-none", "-o", "owned.o")
            results = []
            for name in ("reference", "owned"):
                run("cc", "driver.c", name + ".o", "-lm", "-o", name)
                results.append(run("./" + name).splitlines())
            self.assertEqual(len(results[0]), 160)
            self.assertEqual(results[0][10].split()[3], b"3f800001")
            self.assertEqual(results[0][20].split()[3], b"80000000")
            # Positive sNaN and qNaN exercise both x87 invalid-flag paths.
            self.assertEqual(results[0][18].split()[4::2], [b"0", b"0"])
            self.assertEqual(results[0][19].split()[4::2], [b"1", b"1"])
            self.assertEqual(*results)
            self.assertEqual(digest(compiler), os.environ["OCOREC_BIN_SHA256"])
