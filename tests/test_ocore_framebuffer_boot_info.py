#!/usr/bin/env python3
"""Execute framebuffer handoff admission in the actual O-core BootInfo parser."""

import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

SERIAL_STUB = r"""
module runtime::serial;
pub unsafe fn write(data: *const u8, length: usize) -> void { return; }
"""

WRAPPER = r"""
module tests::framebuffer_boot_info;
use kernel::boot_info::normalize;
use kernel::boot_info::is_valid;
use kernel::boot_info::initialize_framebuffer_console;

@export
@no_mangle
pub unsafe fn boot_normalize() -> u64 {
    return normalize(0x36d7_6289, 0x0200_0000, false);
}
@export
@no_mangle
pub unsafe fn boot_valid() -> u64 {
    if is_valid() { return 1; }
    return 0;
}
@export
@no_mangle
pub unsafe fn boot_initialize_framebuffer() -> u64 {
    return initialize_framebuffer_console();
}
"""

DRIVER = r"""
#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

extern uint64_t boot_normalize(void);
extern uint64_t boot_valid(void);
extern uint64_t boot_initialize_framebuffer(void);

static uint8_t *record;
static size_t map_calls;
static uint64_t mapped_address;
static size_t mapped_length;
static const char *case_name = "setup";
static size_t case_count;
static const uint64_t framebuffer_address = UINT64_C(0xe0000000);

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s: line %d: %s\n", case_name, __LINE__, #condition); \
        exit(1); \
    } \
} while (0)

/* No hardware mapping occurs: reaching this stub proves metadata admission. */
uintptr_t ocore_framebuffer_map(uint64_t address, size_t length) {
    map_calls++;
    mapped_address = address;
    mapped_length = length;
    return 0;
}
uint64_t ocore_framebuffer_enter(void) { return 2; }
void ocore_framebuffer_leave(uint64_t flags) { (void)flags; }

static void put32(size_t offset, uint32_t value) {
    for (size_t i = 0; i < 4; i++) record[offset + i] = (uint8_t)(value >> (8*i));
}
static void put64(size_t offset, uint64_t value) {
    for (size_t i = 0; i < 8; i++) record[offset + i] = (uint8_t)(value >> (8*i));
}
static void end_at(size_t offset) {
    put32(0, (uint32_t)(offset + 8));
    put32(offset, 0);
    put32(offset + 4, 8);
}
static void fresh(void) {
    memset(record, 0, 4096);
    /* One usable physical memory region from 4 MiB through 16 MiB. */
    put32(8, 6);
    put32(12, 40);
    put32(16, 24);
    put64(24, UINT64_C(0x00400000));
    put64(32, UINT64_C(0x00c00000));
    put32(40, 1);
    /* A 38-byte RGB tag occupies 40 bytes after alignment. */
    put32(48, 8);
    put32(52, 38);
    put64(56, framebuffer_address);
    put32(64, 64);
    put32(68, 16);
    put32(72, 32);
    record[76] = 32;
    record[77] = 1;
    record[80] = 16; record[81] = 8;
    record[82] = 8;  record[83] = 8;
    record[84] = 0;  record[85] = 8;
    end_at(88);
}
static void reset_mapping(void) {
    map_calls = 0;
    mapped_address = 0;
    mapped_length = 0;
}
static void expect(const char *name, uint64_t admitted, size_t mappings,
                   uint64_t address, size_t length) {
    case_name = name;
    reset_mapping();
    CHECK(boot_normalize() == admitted);
    CHECK(boot_valid() == admitted);
    CHECK(boot_initialize_framebuffer() == 0);
    CHECK(map_calls == mappings);
    if (mappings) {
        CHECK(mapped_address == address);
        CHECK(mapped_length == length);
    }
    case_count++;
}
static void rejected(const char *name) { expect(name, 0, 0, 0, 0); }
static void optional(const char *name) { expect(name, 1, 0, 0, 0); }

int main(void) {
    void *alias = (void *)(uintptr_t)UINT64_C(0x0a000000);
    record = mmap(alias, 4096, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (record == MAP_FAILED) { perror("fixed BootInfo inspection alias"); return 1; }
    CHECK(record == alias);

    fresh();
    expect("RGB32 and padded tag advance", 1, 1, framebuffer_address, 2048);
    fresh(); record[76] = 24; put32(64, 48); record[80] = 0; record[84] = 16;
    expect("BGR24", 1, 1, framebuffer_address, 1536);
    fresh(); put64(56, UINT64_C(0x100000000) + 123);
    expect("physical address above 4 GiB and unaligned", 1, 1,
           UINT64_C(0x100000000) + 123, 2048);
    fresh(); put64(56, UINT64_C(0x08000000));
    expect("first physical byte outside inspection aperture", 1, 1,
           UINT64_C(0x08000000), 2048);
    fresh(); put32(68, 8192); put32(72, 1024); put32(64, 32768);
    expect("exact 32 MiB span", 1, 1, framebuffer_address, 33554432);

    fresh(); end_at(48);
    optional("absent framebuffer");
    fresh(); record[77] = 2; put32(52, 32); end_at(80);
    optional("text framebuffer");
    fresh(); record[76] = 16;
    optional("unsupported RGB depth");
    fresh(); put64(56, UINT64_C(0x04000000));
    optional("framebuffer overlaps boot inspection range");

    fresh(); memcpy(record + 88, record + 48, 40); end_at(128);
    rejected("duplicate framebuffer");
    fresh(); put32(52, 37);
    rejected("truncated RGB tag");
    fresh(); put32(52, 31); end_at(80);
    rejected("truncated common tag");
    fresh(); record[78] = 1;
    rejected("nonzero reserved field");
    fresh(); put64(56, 0);
    rejected("zero framebuffer address");
    fresh(); put32(64, 63);
    rejected("pitch smaller than visible row");
    fresh(); put32(64, 65537);
    rejected("pitch exceeds cap");
    fresh(); put32(68, 7);
    rejected("width smaller than glyph");
    fresh(); put32(72, 15);
    rejected("height smaller than glyph");
    fresh(); put32(68, 8193); put32(64, 32772);
    rejected("width exceeds cap");
    fresh(); put32(72, 8193);
    rejected("height exceeds cap");
    fresh(); put32(68, 8192); put32(72, 1025); put32(64, 32768);
    rejected("span above 32 MiB");
    fresh(); put64(56, UINT64_C(0x000fffffffffffff) - 2048 + 1);
    rejected("span exceeds physical address ceiling");
    fresh(); put64(56, UINT64_MAX);
    rejected("physical address wraparound");
    fresh(); record[80] = 31;
    rejected("channel extends beyond pixel");
    fresh(); record[81] = 0;
    rejected("empty channel");
    fresh(); record[81] = 9;
    rejected("channel width exceeds eight bits");
    fresh(); record[82] = 16;
    rejected("overlapping RGB channels");

    /* Discarding the source bytes cannot change copied framebuffer metadata. */
    fresh();
    case_name = "normalized metadata outlives source record";
    CHECK(boot_normalize() == 1);
    memset(record, 0xff, 4096);
    reset_mapping();
    CHECK(boot_initialize_framebuffer() == 0);
    CHECK(map_calls == 1);
    CHECK(mapped_address == framebuffer_address);
    CHECK(mapped_length == 2048);
    case_count++;

    /* A later failure after parsing RGB must clear both old and new metadata. */
    fresh(); put32(92, 7);
    rejected("late rejection clears admitted framebuffer");
    CHECK(boot_initialize_framebuffer() == 0);
    CHECK(map_calls == 0);
    fresh();
    expect("admission recovers after rejection", 1, 1, framebuffer_address, 2048);

    CHECK(munmap(record, 4096) == 0);
    printf("framebuffer BootInfo: %zu admission, bounds and metadata lifetime cases PASS\n",
           case_count);
    return 0;
}
"""


class FramebufferBootInfoTests(unittest.TestCase):
    @unittest.skipUnless(
        platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
        "native Linux x86_64 fixed-address execution",
    )
    def test_framebuffer_metadata_admission_and_lifetime(self):
        compiler = Path(os.environ.get("OCOREC_BIN", str(ROOT / "target/debug/ocorec")))
        clang = shutil.which("clang")
        if not compiler.is_file() or not clang:
            self.skipTest("set OCOREC_BIN and install clang for the native BootInfo test")
        with tempfile.TemporaryDirectory(prefix="ocore-framebuffer-boot-info-test-") as directory:
            tmp = Path(directory)
            serial = tmp / "serial.oc"
            wrapper = tmp / "wrapper.oc"
            driver = tmp / "driver.c"
            obj = tmp / "boot-info.o"
            binary = tmp / "boot-info-test"
            serial.write_text(SERIAL_STUB)
            wrapper.write_text(WRAPPER)
            driver.write_text(DRIVER)
            commands = [
                [
                    str(compiler),
                    str(ROOT / "ocore/kernel/x86_64/boot_info.oc"),
                    str(ROOT / "ocore/runtime/x86_64/framebuffer.oc"),
                    str(serial),
                    str(wrapper),
                    "--target", "x86_64-unknown-none",
                    "--emit", "obj",
                    "-o", str(obj),
                ],
                [
                    clang, "-std=c11", "-O2", "-no-pie",
                    str(driver), str(obj), "-o", str(binary),
                ],
                [str(binary)],
            ]
            for command in commands:
                result = subprocess.run(command, capture_output=True, text=True, timeout=60)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("admission, bounds and metadata lifetime cases PASS", result.stdout)


if __name__ == "__main__":
    unittest.main()
