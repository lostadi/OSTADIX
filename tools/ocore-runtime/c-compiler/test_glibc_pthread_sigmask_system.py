"""Hosted checks of the guest archive, kernel identity and raw result verifier."""

import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock


spec = importlib.util.spec_from_file_location("guest", Path(__file__).with_name("check_glibc_pthread_sigmask_system.py"))
guest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guest)


def raw_disk(count=6):
    disk = bytearray(guest.SIZE)
    baseline = (b"".join(struct.pack("<Q", guest.mask.bits(n) if n not in (9, 19) else 0)
                         for n in guest.mask.PROBES), guest.mask.expected())
    for slot in range(2 * count):
        start = guest.SLOT * slot
        payload = baseline[slot % 2]
        struct.pack_into("<6Q", disk, start, guest.MAGIC, slot // 2, 1 - slot % 2, 0, len(payload), 0)
        disk[start + 48:start + 48 + len(payload)] = payload
    return disk, baseline


class SystemTests(unittest.TestCase):
    def test_archive_preserves_exact_programs(self):
        blob = guest.archive(b"first", [b"\0arm", b"\xff\1"])
        self.assertEqual(blob, guest.archive(b"first", [b"\0arm", b"\xff\1"]))
        offset = 0
        for file, expected in (("dev", b""), ("dev/console", b""), ("init", b"first"),
                               ("p00", b"\0arm"), ("p01", b"\xff\1"), ("TRAILER!!!", b"")):
            header = blob[offset:offset+110]
            self.assertEqual(header[:6], b"070701")
            size, namesize = int(header[54:62], 16), int(header[94:102], 16)
            offset += len(header)
            self.assertEqual(blob[offset:offset+namesize], file.encode() + b"\0")
            offset = (offset + namesize + 3) & ~3
            self.assertEqual(blob[offset:offset+size], expected)
            offset = (offset + size + 3) & ~3
        self.assertEqual(len(blob) % 512, 0)
        self.assertFalse(any(blob[offset:]))

    def test_results_require_all_children(self):
        for count in (6, 12):
            disk, expected = raw_disk(count)
            self.assertEqual(guest.raw_results(disk, count), [expected] * count)
            # Magic, child index, mode, exit status, length, stderr, padding and unused space.
            for pos in (0, 8, 16, 24, 32, 40, guest.SLOT - 1, guest.SLOT * (2 * count - 1), len(disk) - 1):
                disk[pos] ^= 1
                with self.subTest(pos=pos), self.assertRaises(ValueError):
                    guest.raw_results(disk, count)
                disk[pos] ^= 1
            with self.assertRaises(ValueError):
                guest.raw_results(disk, 18 - count)
            with self.assertRaises(ValueError):
                guest.raw_results(disk[:-1], count)

    def test_absolute_and_native_oracles(self):
        disk, baseline = raw_disk()
        labels = list(guest.mask.hold.matrix("aarch64"))
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)

            def check(original, names=labels):
                return guest.compare_guest("aarch64-aapcs64", names, disk, original, root, {})

            self.assertEqual(check(baseline), baseline)
            with self.assertRaises(ValueError):
                check((bytes(len(baseline[0])), baseline[1]))
            with self.assertRaises(ValueError):
                check(baseline, list(reversed(labels)))
            # Even a consistent conflict across all producers and the supplied
            # reference must remain visible against the absolute Linux oracle.
            for slot in range(0, 12, 2):
                disk[slot * guest.SLOT + 48 + len(baseline[0]) - 1] = 0
            altered = guest.raw_results(disk, 6)[0]
            self.assertNotEqual(altered, baseline)
            with self.assertRaises(ValueError):
                check(altered)

    def test_init_abi(self):
        image = bytearray(64)
        image[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HH", image, 16, 2, 183)
        guest.init_abi("arm64", image, "")
        tag = "Value: rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0"
        with self.assertRaises(ValueError):
            guest.init_abi("riscv", image, tag)
        struct.pack_into("<HH", image, 16, 2, 243)
        struct.pack_into("<I", image, 48, 5)
        guest.init_abi("riscv", image, tag)
        for attrs in ("", tag + "_v1p0", tag + "_b1p0_v1p0", tag + "\n" + tag, tag.replace("_d2p2", "")):
            with self.subTest(attrs=attrs), self.assertRaises(ValueError):
                guest.init_abi("riscv", image, attrs)
        image[48] = 1
        with self.assertRaises(ValueError):
            guest.init_abi("riscv", image, tag)

    def test_kernel_journal(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            archive = root / "linux.tar.gz"
            pin = guest.build.pin
            source = dict(bytes=254937830, sha256=guest.build.ARCHIVE_SHA256)
            commands = []
            for label, argv in guest.kernel_commands(root, archive):
                log = root / (label + ".log")
                log.write_text(label)
                commands.append(dict(status=0, name=label, argv=list(map(str, argv)), log=log.name, output=pin(log)))
            kernels = {}
            for arch, (key, features) in guest.build.LANES.items():
                image = root / arch / "arch" / arch / "boot/Image"
                image.parent.mkdir(parents=True)
                image.write_text(arch)
                config = root / arch / ".config"
                config.write_text("".join(f"CONFIG_{key}=y\n" for key in guest.build.BASE + features.split()))
                kernels[key] = dict(image=pin(image), config=pin(config))
            manifest = dict(schema="ostadix.glibc-sigmask-kernels/v1", status="BUILT", failures=[],
                            builder=pin(Path(guest.build.__file__)), commands=commands, source=source,
                            tools={}, kernels=kernels)

            def verify(**updates):
                guest.kernel_files({**manifest, **updates}, root, "arm64", archive)

            # Only the Linux archive and host dependencies are synthetic.
            with mock.patch.object(guest.build, "TOOLS", ()), mock.patch.object(
                    guest.build, "pin", side_effect=lambda p: source if p == archive else pin(p)):
                verify()
                for changed in (commands[1:], commands[::-1], commands * 2,
                                [dict(commands[0], status=False), *commands[1:]],
                                [dict(commands[0], argv=["false"]), *commands[1:]]):
                    with self.assertRaises(ValueError):
                        verify(commands=changed)
                with self.assertRaises(ValueError):
                    verify(tools={"other": source})
                with self.assertRaises(ValueError):
                    verify(source=dict(source, sha256="0" * 64))
                (root / "arm64-build.log").write_text("changed")
                with self.assertRaises(ValueError):
                    verify()

    def test_kernel_configuration(self):
        with tempfile.TemporaryDirectory() as name:
            config = Path(name) / ".config"
            for arch, (_, features) in guest.build.LANES.items():
                enabled = guest.build.BASE + features.split()
                text = "".join(f"CONFIG_{key}=y\n" for key in enabled)
                config.write_text(text)
                guest.build.configuration(config, arch)
                for changed in (text + "CONFIG_NET=y\n", text + "CONFIG_MODULES=y\n",
                                text.replace("CONFIG_BINFMT_ELF=y", "# CONFIG_BINFMT_ELF is not set"),
                                text.replace("CONFIG_VIRTIO_BLK=y", "CONFIG_VIRTIO_BLK=m")):
                    config.write_text(changed)
                    with self.assertRaises(ValueError):
                        guest.build.configuration(config, arch)


if __name__ == "__main__":
    unittest.main()
