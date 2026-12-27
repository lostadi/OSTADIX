#!/usr/bin/env python3
"""Execute the actual O-core framebuffer renderer against guarded host memory."""
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
WRAPPER = r"""
module tests::framebuffer;
use runtime::framebuffer::init as initialize;
use runtime::framebuffer::write_byte as put;
use runtime::framebuffer::is_ready as ready;

@export
@no_mangle
pub unsafe fn fb_init(base: usize, span: usize, pitch: usize, width: usize, height: usize, bpp: u32, rp: u32, rs: u32, gp: u32, gs: u32, bp: u32, bs: u32) -> u64 {
    return initialize(base, span, pitch, width, height, bpp, rp, rs, gp, gs, bp, bs);
}
@export
@no_mangle
pub unsafe fn fb_put(value: u8) -> void { put(value); }
@export
@no_mangle
pub unsafe fn fb_ready() -> u64 { if ready() { return 1; } return 0; }
"""

DRIVER = r"""
#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern uint64_t fb_init(uintptr_t,size_t,size_t,size_t,size_t,uint32_t,uint32_t,uint32_t,uint32_t,uint32_t,uint32_t,uint32_t);
extern void fb_put(uint8_t);
extern uint64_t fb_ready(void);

/* Hosted pixel tests substitute the privileged IRQ-save/trylock boundary. */
uint64_t ocore_framebuffer_enter(void) { return 2; }
void ocore_framebuffer_leave(uint64_t flags) { (void)flags; }

static void guard(const uint8_t *memory,size_t span) {
    for(size_t i=0;i<64;i++) {
        assert(memory[i]==0xa5);
        assert(memory[64+span+i]==0xa5);
    }
}
static void exercise(uint32_t bpp, uint32_t rp, uint32_t gp, uint32_t bp) {
    const size_t w=24,h=35,pitch=w*(bpp/8)+13,span=pitch*h;
    uint8_t *memory=malloc(span+128);
    assert(memory);
    memset(memory,0xa5,span+128);
    uint8_t *pixels=memory+64;
    assert(fb_init((uintptr_t)pixels,span-1,pitch,w,h,bpp,rp,8,gp,8,bp,8)==0);
    assert(!fb_ready());
    for(size_t i=0;i<span+128;i++) assert(memory[i]==0xa5);
    assert(fb_init((uintptr_t)pixels,span,pitch,w,h,bpp,rp,8,gp,8,bp,8)==1);
    assert(fb_ready());
    for(size_t y=0;y<h;y++) {
        for(size_t x=0;x<w*(bpp/8);x++) assert(pixels[y*pitch+x]==0);
        for(size_t x=w*(bpp/8);x<pitch;x++) assert(pixels[y*pitch+x]==0xa5);
    }
    fb_put('A');
    size_t lit=0;
    const uint32_t color=(255u<<rp)|(255u<<gp)|(255u<<bp);
    for(size_t y=0;y<h;y++) for(size_t x=0;x<w;x++) {
        uint32_t actual=0;
        for(size_t k=0;k<bpp/8;k++) actual|=(uint32_t)pixels[y*pitch+x*(bpp/8)+k]<<(k*8);
        assert(actual==0 || actual==color);
        if(actual) { assert(x<8 && y<16); lit++; }
    }
    assert(lit>0);
    uint8_t *copy=malloc(span);
    assert(copy);
    memcpy(copy,pixels,span);
    fb_put(0);
    assert(memcmp(copy,pixels,span)==0);
    for(size_t i=0;i<250;i++) { fb_put((uint8_t)('A'+i%26)); if(i%9==0)fb_put('\n'); }
    fb_put('\r'); fb_put('B'); fb_put('\b'); fb_put('\t'); fb_put(255);
    guard(memory,span);
    for(size_t y=0;y<h;y++)
        for(size_t x=w*(bpp/8);x<pitch;x++) assert(pixels[y*pitch+x]==0xa5);
    assert(fb_init((uintptr_t)pixels,span,pitch,w,h,bpp,0,8,0,8,16,8)==0);
    memcpy(copy,pixels,span);
    fb_put('Z');
    assert(memcmp(copy,pixels,span)==0);
    assert(fb_init((uintptr_t)pixels,span,pitch,0,h,bpp,rp,8,gp,8,bp,8)==0);
    assert(fb_init((uintptr_t)pixels,span,1,w,h,bpp,rp,8,gp,8,bp,8)==0);
    assert(fb_init((uintptr_t)pixels,span,pitch,w,h,16,rp,8,gp,8,bp,8)==0);
    assert(fb_init((uintptr_t)pixels,span,pitch,w,h,bpp,31,8,gp,8,bp,8)==0);
    assert(fb_init(UINTPTR_MAX-4,span,pitch,w,h,bpp,rp,8,gp,8,bp,8)==0);
    guard(memory,span);
    free(copy); free(memory);
}
int main(void) {
    exercise(32,16,8,0);
    exercise(32,0,8,16);
    exercise(24,16,8,0);
    exercise(24,0,8,16);
    exercise(32,21,13,5);
    puts("framebuffer renderer: bounds, pitch, masks, controls and scroll PASS");
    return 0;
}
"""

class FramebufferTests(unittest.TestCase):
    @unittest.skipUnless(platform.machine() in ("x86_64", "amd64"), "native x86_64 execution")
    def test_renderer_memory_and_format_contract(self):
        compiler = Path(os.environ.get("OCOREC_BIN", str(ROOT / "target/debug/ocorec")))
        clang = shutil.which("clang")
        if not compiler.is_file() or not clang:
            self.skipTest("set OCOREC_BIN and install clang for the native renderer test")
        with tempfile.TemporaryDirectory(prefix="ocore-framebuffer-test-") as directory:
            tmp = Path(directory)
            wrapper = tmp / "wrapper.oc"
            driver = tmp / "driver.c"
            obj = tmp / "framebuffer.o"
            binary = tmp / "framebuffer-test"
            wrapper.write_text(WRAPPER)
            driver.write_text(DRIVER)
            commands = [
                [str(compiler), str(ROOT / "ocore/runtime/x86_64/framebuffer.oc"), str(wrapper),
                 "--target", "x86_64-unknown-none", "--emit", "obj", "-o", str(obj)],
                [clang, "-std=c11", "-O2", "-no-pie", str(driver), str(obj), "-o", str(binary)],
                [str(binary)],
            ]
            for command in commands:
                result = subprocess.run(command, capture_output=True, text=True, timeout=60)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("controls and scroll PASS", result.stdout)

if __name__ == "__main__":
    unittest.main()
