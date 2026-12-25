#!/usr/bin/env python3
"""Run the executables of `ocorec --emit exe` on kernels that the test hosts do not have.

Boots kernels of Linux distributions in QEMU, each with an initial file system
that holds the executables of the acceptance suite's bundle, and compares what
every program prints and how it ends with the suite's own expectations. It
also prints the memory map that each kernel gives a program.

  boot.py --ocorec OCOREC --bundle BUNDLE --work DIR --accel kvm|hvf|tcg --report FILE KERNEL...

The bundle comes from `tests/ocorec_native_exe_acceptance.py build`. Kernels
and busybox are downloaded from the distributions' mirrors into DIR and have
to match the SHA-256 sums below. With kvm or hvf the programs execute on the
host's processor; with tcg everything is emulated.
"""
import argparse, hashlib, io, json, lzma, os, platform, re, struct, subprocess, sys, tarfile, threading, time, urllib.request, zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
import ocorec_native_exe_acceptance as suite  # noqa: E402

UBUNTU, PORTS = "http://archive.ubuntu.com/ubuntu/pool/main/l", "http://ports.ubuntu.com/ubuntu-ports/pool/main/l"
DEBIAN = "https://deb.debian.org/debian/pool/main"
# name: ISA, page size in KiB, emulated CPU, package, its SHA-256 sum
KERNELS = {
    "x86_64-3.13": ("x86_64", 4, "qemu64", f"{UBUNTU}/linux-signed/linux-image-3.13.0-170-generic_3.13.0-170.220_amd64.deb",
                    "503ff5bef31d7080101aad32df2fdb183481312b1380f8ba014a77541ec4e3f1"),
    "x86_64-4.4": ("x86_64", 4, "qemu64", f"{UBUNTU}/linux-signed/linux-image-4.4.0-210-generic_4.4.0-210.242_amd64.deb",
                   "3678e300c682d64eb2b9f69eccfb55d39643cf7e96fad043a50757713a1ed549"),
    "x86_64-4.15": ("x86_64", 4, "qemu64", f"{UBUNTU}/linux-signed/linux-image-4.15.0-99-generic_4.15.0-99.100_amd64.deb",
                    "e17bb925a2266e2b709835e08fcc73aab57a1d29261a3dd0156ed7ced6fc9ccc"),
    "x86_64-5.4": ("x86_64", 4, "qemu64", f"{UBUNTU}/linux-signed/linux-image-5.4.0-99-generic_5.4.0-99.112_amd64.deb",
                   "dca55f916c06ef230e6123ebed642db3c5adc20504ede16279864cda60813d71"),
    "aarch64-4.4": ("aarch64", 4, "cortex-a57", f"{PORTS}/linux/linux-image-4.4.0-210-generic_4.4.0-210.242_arm64.deb",
                    "6a379a0d4d1d329a839c15c1656bb498301707d00dd35a227b58cb42b41392df"),
    "aarch64-4.15": ("aarch64", 4, "cortex-a57", f"{PORTS}/linux/linux-image-4.15.0-99-generic_4.15.0-99.100_arm64.deb",
                     "84d171367bbd62763b08cd9abda24e04385e7e3e2e204a8193f1986e302eaeab"),
    "aarch64-5.4": ("aarch64", 4, "cortex-a57", f"{PORTS}/linux-signed/linux-image-5.4.0-99-generic_5.4.0-99.112_arm64.deb",
                    "b12869c7f088a162288d77a1c4e5f00d870bb3fd10d58fbbddb68602921651a2"),
    "aarch64-6.8-64k": ("aarch64", 64, "cortex-a57", f"{PORTS}/linux-signed/linux-image-6.8.0-71-generic-64k_6.8.0-71.71_arm64.deb",
                        "80ab6331962837eda84631f9b5f1a089fbe172361b3e59dda6263e83518b7a2d"),
    "aarch64-6.12-16k": ("aarch64", 16, "max", f"{DEBIAN}/l/linux/linux-image-6.12.117+deb13-arm64-16k-unsigned_6.12.117-1_arm64.deb",
                         "3126c5f52761d25cf6e34bf89a79780f55a86f9e37613dd39ff21a8cf73926d6"),
    "aarch64-6.12": ("aarch64", 4, "max", f"{DEBIAN}/l/linux/linux-image-6.12.117+deb13-arm64-unsigned_6.12.117-1_arm64.deb",
                     "cc5be026b4113d670d4355f719b7a0103297a36e59717e45a89d0fbd985af041"),
    "riscv64-5.4": ("riscv64", 4, "rv64", f"{PORTS}/linux-riscv/linux-image-5.4.0-40-generic_5.4.0-40.45_riscv64.deb",
                    "6b9a9d377ec78cd3d3f5e7c487b18d8a7c28f8e430b90f899a2b11068ee35efe"),
}
BUSYBOX = {"x86_64": "amd64", "aarch64": "arm64", "riscv64": "riscv64"}  # Debian's names; its index has the SHA-256 sums
CATALOG = {"x86_64": "x86_64", "aarch64": "aarch64", "riscv64": "rv64gc"}
NUMBERS = {"x86_64": (257, 0, 1, 60), "aarch64": (56, 63, 64, 93), "riscv64": (56, 63, 64, 93)}
INIT = """#!/bin/busybox sh
/bin/busybox mount -t proc proc /proc
b=/bin/busybox
echo "@@ kernel $($b uname -srm)"
echo "@@ page $($b grep -m1 KernelPageSize /proc/self/smaps)"
echo "@@ cpu $($b grep -m1 -E 'model name|CPU part|isa' /proc/cpuinfo)"
for p in /t/*; do
  $p > /out 2> /err; code=$?
  echo "@@ run ${p##*/} $code $($b sha256sum < /out | $b cut -c1-64) $($b wc -c < /err)"
done
/maps | $b sed 's/^/@@ map /'
echo "@@ end"
$b sleep 5
$b poweroff -f
"""


def fetch(url, sha, work):
    path = work / url.rsplit("/", 1)[1]
    if not path.exists() or hashlib.sha256(path.read_bytes()).hexdigest() != sha:
        with urllib.request.urlopen(url, timeout=300) as answer:
            path.write_bytes(answer.read())
    got = hashlib.sha256(path.read_bytes()).hexdigest()
    if got != sha:
        path.unlink()
        raise SystemExit(f"{url}: SHA-256 {got}, expected {sha}")
    return path


def package(path):
    """The file tree of a .deb: an ar archive whose data member is a compressed tar."""
    data, at = path.read_bytes(), 8
    while at < len(data):
        name, size = data[at:at + 16].decode().strip().rstrip("/"), int(data[at + 48:at + 58])
        if name.startswith("data.tar"):
            member = data[at + 60:at + 60 + size]
            if name.endswith(".zst"):
                member = subprocess.run(["zstd", "-dc"], input=member, capture_output=True, check=True).stdout
            return tarfile.open(fileobj=io.BytesIO(member), mode="r:*")
        at += 60 + size + size % 2
    raise SystemExit(f"{path}: no data member")


def kernel_image(path):
    tree = package(path)
    member = next(m for m in tree if m.isfile() and re.search(r"/boot/vmlinu[xz]-", m.name))
    image = tree.extractfile(member).read()
    return zlib.decompress(image, 31) if image[:2] == b"\x1f\x8b" else image


def busybox(isa, work):
    arch = BUSYBOX[isa]
    with urllib.request.urlopen(f"https://deb.debian.org/debian/dists/trixie/main/binary-{arch}/Packages.xz", timeout=300) as answer:
        index = lzma.decompress(answer.read()).decode()
    entry = next(p for p in index.split("\n\n") if p.startswith("Package: busybox-static\n"))
    fields = dict(re.findall(r"^(\S+): (.*)$", entry, re.M))
    tree = package(fetch(f"https://deb.debian.org/debian/{fields['Filename']}", fields["SHA256"], work))
    return tree.extractfile(next(m for m in tree if m.isfile() and m.name.endswith("/bin/busybox"))).read()


def cpio(entries):
    """A `newc` archive of (name, mode, content, device) entries."""
    out = bytearray()
    for inode, (name, mode, content, device) in enumerate([*entries, ("TRAILER!!!", 0, b"", (0, 0))], 1):
        fields = (inode, mode, 0, 0, 1, 0, len(content), 0, 0, *device, len(name) + 1, 0)
        out += b"070701" + "".join(f"{f:08x}" for f in fields).encode() + name.encode() + b"\0"
        out += bytes(-len(out) % 4) + content
        out += bytes(-len(out) % 4)
    return bytes(out)


def boot(name, accel, image, initrd, work):
    isa, _, cpu, _, _ = KERNELS[name]
    (work / f"{name}.kernel").write_bytes(image)
    (work / f"{name}.initrd").write_bytes(initrd)
    console = {"x86_64": "ttyS0", "aarch64": "ttyAMA0", "riscv64": "ttyS0"}[isa]
    command = [f"qemu-system-{isa}", "-M", "pc" if isa == "x86_64" else "virt", "-accel", accel,
               "-cpu", cpu if accel == "tcg" else "host", "-m", "1024", "-smp", "1", "-display", "none", "-serial", "stdio",
               "-monitor", "none", "-nic", "none", "-no-reboot", "-kernel", str(work / f"{name}.kernel"),
               "-initrd", str(work / f"{name}.initrd"), "-append", f"console={console} rdinit=/init panic=-1"]
    if isa == "riscv64":
        command += ["-bios", "default"]
    guest = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    timer = threading.Timer(900, guest.kill)
    timer.start()
    started, lines = time.monotonic(), []
    for line in guest.stdout:
        lines.append(line.decode("utf-8", "replace").rstrip("\r\n"))
        if "@@ end" in lines[-1]:
            break
    guest.kill()
    guest.wait()
    timer.cancel()
    return lines, time.monotonic() - started


def unexpected(isa, version, page, facts, maps):
    """What differs from the kernel that was meant to run, and from the memory it should give a process."""
    problems = []
    if not re.match(rf"Linux {re.escape(version)}\.", facts["kernel"]):
        problems.append(f"kernel: {facts['kernel']!r}, expected {version}")
    if facts["page"].split()[1:] != [str(page), "kB"]:
        problems.append(f"page size: {facts['page']!r}, expected {page} kB")
    # Without PT_GNU_STACK, x86-64 and AArch64 kernels before 5.8 make all readable memory executable.
    old = isa != "riscv64" and [int(n) for n in version.split(".")] < [5, 8]
    data = "rwxp" if old else "rw-p"
    given = [line.split()[1] for line in maps if line.endswith("/maps") or line.endswith("[stack]")]
    if given != ["r-xp", data, data]:
        problems.append(f"code, data and stack are {given}, expected ['r-xp', '{data}', '{data}']")
    return problems


def main():
    arguments = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for option in ("--ocorec", "--bundle", "--work", "--report"):
        arguments.add_argument(option, required=True)
    arguments.add_argument("--accel", required=True, choices=("kvm", "hvf", "tcg"))
    arguments.add_argument("kernels", nargs="+", choices=sorted(KERNELS), metavar="KERNEL")
    args = arguments.parse_args()
    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    expected, reports, shells, failures = suite.oracle(), [], {}, 0
    for name in args.kernels:
        isa, page, _, url, sha = KERNELS[name]
        target = CATALOG[isa]
        if isa not in shells:
            shells[isa] = busybox(isa, work)
            numbers = "module probe::numbers;\n" + "".join(f"pub const {n}: u64 = {v};\n" for n, v in zip(("OPENAT", "READ", "WRITE", "EXIT"), NUMBERS[isa]))
            (work / f"numbers.{isa}.oc").write_text(numbers)
            subprocess.run([args.ocorec, str(Path(__file__).with_name("maps.oc")), str(work / f"numbers.{isa}.oc"), "--target", f"{isa}-unknown-none",
                            "--emit", "exe", "-o", str(work / f"maps.{isa}")], check=True, capture_output=True)
        programs = {fixture: (Path(args.bundle) / target / fixture).read_bytes() for fixture in suite.POSITIVE}
        folder = [(d, 0o40755, b"", (0, 0)) for d in ("bin", "dev", "proc", "t")]
        files = [("bin/busybox", shells[isa]), ("init", INIT.encode()), ("maps", (work / f"maps.{isa}").read_bytes()),
                 *((f"t/{fixture}", content) for fixture, content in programs.items())]
        initrd = cpio([*folder, ("dev/console", 0o20600, b"", (5, 1)), *((n, 0o100755, c, (0, 0)) for n, c in files)])
        lines, seconds = boot(name, args.accel, kernel_image(fetch(url, sha, work)), initrd, work)
        said = [line.split("@@ ", 1)[1] for line in lines if "@@ " in line]
        runs, facts = {}, {key: next((s[len(key) + 1:] for s in said if s.startswith(key + " ")), "") for key in ("kernel", "page", "cpu")}
        for line in said:
            # A message of the kernel can end up in the middle of a line.
            if found := re.fullmatch(r"run (\w+) (\d+) ([0-9a-f]{64}) (\d+)", line):
                runs[found[1]] = int(found[2]), found[3], int(found[4])
        failed = []
        for fixture in suite.POSITIVE:
            want = expected[fixture]
            codes = [128 + int(s) for s in suite.TARGETS[target]["trap"]] if want.get("trap") else [want["exit"]]
            code, digest, errors = runs.get(fixture, (-1, "", 0))
            if want.get("trap"):
                errors = 0  # the shell says there which signal ended the program
            if code not in codes or digest != hashlib.sha256(want["stdout"]).hexdigest() or errors:
                failed.append(f"{fixture}: status {code}, output {digest[:12] or 'missing'}, {errors} bytes on stderr")
        maps = [s[4:] for s in said if s.startswith("map ")]
        version = name.split("-")[1]
        problems = failed + unexpected(isa, version, page, facts, maps)
        failures += bool(problems)
        reports.append({"kernel": name, **facts, "package": url, "package_sha256": sha, "accelerator": args.accel, "seconds": round(seconds, 1),
                        "programs": {f: {"sha256": hashlib.sha256(c).hexdigest(), "status": runs[f][0] if f in runs else None} for f, c in programs.items()},
                        "maps": maps, "problems": problems})
        print(f"{'FAIL' if problems else 'PASS'} {name}: {facts['kernel']}, {' '.join(facts['page'].split()[1:])} pages, {args.accel}, "
              f"{len(suite.POSITIVE) - len(failed)} of {len(suite.POSITIVE)} programs, {seconds:.0f} s", *problems, sep="\n  ", flush=True)
        for line in maps:
            print("    " + line, flush=True)
        if problems and not runs:
            print("\n".join(lines[-25:]), flush=True)
    Path(args.report).write_text(json.dumps({"host": {"machine": platform.machine(), "system": platform.system(), "release": platform.release()},
                                             "qemu": subprocess.run([f"qemu-system-{KERNELS[args.kernels[0]][0]}", "--version"], capture_output=True, text=True).stdout.splitlines()[0],
                                             "boots": reports}, indent=1) + "\n")
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())
