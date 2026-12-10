#!/usr/bin/env python3
"""omerge: Ostadix's package manager, run in userspace.

omerge is a thin wrapper around Gentoo's real, unmodified Portage. It keeps a
verified Gentoo root (stage3 plus a dated Portage tree snapshot, both checked
against pinned Gentoo signing keys) and runs ``emerge`` inside it through an
unprivileged bubblewrap user namespace, or native PRoot on Termux. Source
builds refuse real root; PRoot is a path translator, not a security sandbox.

On amd64 the root's GCC expands -march=native and cpuid2cpuflags supplies
CPU_FLAGS_X86. On the Orange Pi RV2 the native RV64 LP64D stage uses the
board's explicit C and Rust profile. Each profile has a separate binpkg cache.

Usage:
  omerge setup                 fetch, verify and unpack the Gentoo root
  omerge profile               (re)generate this machine's build profile
  omerge shell                 interactive shell inside the root
  omerge exec COMMAND [ARGS]   run an explicit command in the Gentoo root
  omerge doctor                report local prerequisites without downloading
  omerge import-deb [options]  stage signed Debian packages in a new directory
  omerge [emerge arguments]    run emerge, e.g. ``omerge --oneshot app-misc/hello``

The root lives in $OMERGE_HOME (default ~/.local/share/omerge).
Gentoo's ebuilds and eclasses are fetched, never stored in this repository.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shlex
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

RELEASES = "https://distfiles.gentoo.org/releases"
STAGE_TARGETS = {
    "x86_64": ("amd64", "amd64-openrc"),
    "riscv64": ("riscv", "rv64_lp64d-openrc"),
    "aarch64": ("arm64", "arm64-openrc"),
}
RV2_PROFILE = Path(__file__).with_name("orangepi-rv2.make.conf")
SNAPSHOT = "https://distfiles.gentoo.org/snapshots/portage-latest.tar.xz"
SERVICE_KEYS = "https://qa-reports.gentoo.org/output/service-keys.gpg"
# Primary keys that may sign what omerge trusts.
RELEASE_KEY = "13EBBDBEDE7A12775DFDB1BABB572E0E2D182910"  # Gentoo Linux Release Engineering (Automated Weekly Release Key)
SNAPSHOT_KEY = "DCD05B71EAB94199527F44ACDB6B8C1F96D8BF6D"  # Gentoo ebuild repository signing key

UNPRIVILEGED_CONF = """
# omerge: one-uid bubblewrap or PRoot environment. Portage runs as the only user it
# has; its own privilege-dropping sandboxes need more uids than exist here.
PORTAGE_USERNAME="root"
PORTAGE_GRPNAME="root"
# GNU tar as uid 0 restores archive owners by default; there is only one uid.
TAR_OPTIONS="--no-same-owner"
FEATURES="${FEATURES} -sandbox -usersandbox -userpriv -usersync -userfetch -pid-sandbox -network-sandbox -ipc-sandbox -mount-sandbox"
source /etc/portage/omerge-machine.conf
"""


OVERLAY = Path(__file__).resolve().parent / "overlay"
OVERLAY_MOUNT = "/var/db/repos/ostadix"


def home() -> Path:
    return Path(os.environ.get("OMERGE_HOME", Path.home() / ".local/share/omerge")).resolve()


def root() -> Path:
    return home() / "root"


def log(message: str) -> None:
    print(f"omerge: {message}", file=sys.stderr)


def fetch(url: str, target: Path) -> Path:
    log(f"fetching {url}")
    with urllib.request.urlopen(url, timeout=120) as response, target.open("wb") as out:
        for block in iter(lambda: response.read(1 << 20), b""):
            if shutil.disk_usage(target.parent).free < len(block) + minimum_free():
                raise SystemExit("omerge: download stopped to preserve the free-space reserve")
            out.write(block)
    return target


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def gpg_verify(gnupg: Path, signature: Path, data: Path | None, key: str) -> str:
    """Verify with the pinned primary key; return the signed text for inline signatures."""
    # Signed plaintext can contain status-looking lines. Never parse it as GPG
    # status: keep the actual verifier channel on its own inherited descriptor.
    with tempfile.TemporaryFile() as status:
        cmd = ["gpg", "--homedir", str(gnupg), "--batch", "--status-fd", str(status.fileno())]
        if data is None:
            cmd += ["--decrypt", str(signature)]
        else:
            cmd += ["--verify", str(signature), str(data)]
        result = subprocess.run(cmd, capture_output=True, text=True, pass_fds=(status.fileno(),))
        status.seek(0)
        signers = [line.split()[-1] for line in status.read().decode().splitlines()
                   if line.startswith("[GNUPG:] VALIDSIG ")]
    if result.returncode or key not in signers:
        raise SystemExit(f"omerge: signature check failed for {signature.name} (want {key}, got {signers})")
    return result.stdout


def execution_backend() -> str:
    selected = os.environ.get("OMERGE_BACKEND", "auto")
    if selected == "auto":
        selected = "proot" if sys.prefix.startswith("/data/data/com.termux/") else "bubblewrap"
    if selected not in {"bubblewrap", "proot"}:
        raise SystemExit("omerge: OMERGE_BACKEND must be auto, bubblewrap or proot")
    return selected


def host_is_root() -> bool:
    ids = os.getresuid() if hasattr(os, "getresuid") else (os.getuid(), os.geteuid())
    return 0 in ids


def guest_command(args: list[str], readonly: bool = False) -> list[str]:
    if host_is_root():
        raise SystemExit("omerge: source builds and guest commands must run as an ordinary user")
    prefix = Path(sys.prefix)
    resolv = (prefix / "etc/resolv.conf" if sys.prefix.startswith("/data/data/com.termux/")
              else Path("/etc/resolv.conf")).resolve()
    if execution_backend() == "proot":
        if shutil.which("proot") is None:
            raise SystemExit("omerge: rootless proot is not installed")
        # PRoot translates paths/syscalls; it does not emulate instructions and
        # is not a security sandbox. The guest's apparent uid 0 is not host root.
        preserved = [name + "=" + value for name, value in os.environ.items()
                     if name == "FEATURES" or name.startswith("EGIT_OVERRIDE_")]
        return ["proot", "--kill-on-exit", "-0", "-r", str(root()),
                "-b", "/dev", "-b", "/proc", "-b", "/sys", "-b", str(resolv) + ":/etc/resolv.conf",
                "-b", str(OVERLAY) + ":" + OVERLAY_MOUNT, "-w", "/",
                "/usr/bin/env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root",
                "LC_ALL=C.UTF-8", "TAR_OPTIONS=--no-same-owner", "TMPDIR=/tmp",
                "TERM=" + os.environ.get("TERM", "dumb"), *preserved, *args]
    # --new-session: a build cannot reach the user's terminal (TIOCSTI).
    cmd = ["bwrap", "--unshare-user", "--uid", "0", "--gid", "0", "--die-with-parent",
           "--new-session", "--unshare-ipc",
           "--ro-bind" if readonly else "--bind", str(root()), "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
           "--ro-bind", str(resolv), "/etc/resolv.conf",
           "--ro-bind", str(OVERLAY), OVERLAY_MOUNT,
           "--setenv", "PATH", "/usr/sbin:/usr/bin:/sbin:/bin", "--setenv", "HOME", "/root",
           "--setenv", "LC_ALL", "C.UTF-8", "--setenv", "TAR_OPTIONS", "--no-same-owner", "--setenv", "TERM", os.environ.get("TERM", "dumb"),
           "--chdir", "/", "--", *args]
    return cmd


def guest_environment() -> dict:
    environment = os.environ.copy()
    if execution_backend() == "proot":
        # Android linker variables must not leak into the guest's glibc loader.
        environment.pop("LD_PRELOAD", None)
        environment.pop("LD_LIBRARY_PATH", None)
    return environment


def bwrap(args: list[str]) -> int:
    """Run the selected unprivileged backend (legacy helper name retained)."""
    return subprocess.run(guest_command(args), env=guest_environment(), start_new_session=True).returncode


def host_arch() -> str:
    arch = platform.machine()
    if arch not in STAGE_TARGETS:
        raise SystemExit(f"omerge: unsupported native Gentoo architecture {arch}")
    if arch == "riscv64":
        compatible = Path("/proc/device-tree/compatible")
        if not compatible.exists() or b"ky,orangepi-rv2" not in compatible.read_bytes().split(b"\0"):
            raise SystemExit("omerge: the available RV64 machine profile requires an Orange Pi RV2")
    return arch


def matches_stage(path: str, arch: str) -> bool:
    variant = STAGE_TARGETS[arch][1]
    return re.fullmatch(r"(\d{8}T\d{6}Z)/stage3-" + variant + r"-\1\.tar\.xz", path) is not None


def validate_root(directory: Path, arch: str) -> None:
    # Older omerge roots already record the dated stage name. Also check the
    # native shell itself before executing anything from a reused root.
    receipt = directory / "etc/portage/omerge-root.json"
    if receipt.is_file() and not matches_stage(json.loads(receipt.read_text()).get("stage3", ""), arch):
        raise SystemExit(f"omerge: root stage3 does not match {arch}: {directory}")
    shell = directory / "bin/bash"
    with shell.open("rb") as executable:
        header = executable.read(64)
    machine = {"riscv64": 243, "x86_64": 62, "aarch64": 183}[arch]
    if (len(header) < 64 or header[:6] != b"\x7fELF\x02\x01"
            or int.from_bytes(header[18:20], "little") != machine
            or (arch == "riscv64" and int.from_bytes(header[48:52], "little") & 6 != 4)):
        raise SystemExit(f"omerge: root shell has the wrong ELF architecture or ABI for {arch}: {shell}")


def setup() -> None:
    arch = host_arch()
    if host_is_root():
        raise SystemExit("omerge: setup must run as an ordinary user; no root ebuild execution")
    directory, variant = STAGE_TARGETS[arch]
    autobuilds = f"{RELEASES}/{directory}/autobuilds"
    base = home()
    if (root() / "usr/bin/emerge").exists():
        validate_root(root(), arch)
        log(f"Gentoo root already present at {root()}")
        ensure_overlay(arch)
        profile(arch)
        return
    dl = base / "dl"
    gnupg = base / "gnupg"
    dl.mkdir(parents=True, exist_ok=True)
    gnupg.mkdir(mode=0o700, exist_ok=True)
    keys = fetch(SERVICE_KEYS, dl / "service-keys.gpg")
    subprocess.run(["gpg", "--homedir", str(gnupg), "--batch", "--quiet", "--import", str(keys)],
                   check=True, capture_output=True)
    latest = fetch(f"{autobuilds}/latest-stage3-{variant}.txt", dl / "latest-stage3.txt")
    signed = gpg_verify(gnupg, latest, None, RELEASE_KEY)
    rel = next(line.split()[0] for line in signed.splitlines()
               if line.strip() and not line.startswith(("#", "[GNUPG:]")))
    if not matches_stage(rel, arch):
        raise SystemExit("omerge: unexpected stage3 listing entry " + rel)
    stage3 = fetch(f"{autobuilds}/{rel}", dl / Path(rel).name)
    gpg_verify(gnupg, fetch(f"{autobuilds}/{rel}.asc", dl / (Path(rel).name + ".asc")), stage3, RELEASE_KEY)
    snapshot = fetch(SNAPSHOT, dl / "portage-latest.tar.xz")
    gpg_verify(gnupg, fetch(SNAPSHOT + ".gpgsig", dl / "portage-latest.tar.xz.gpgsig"), snapshot, SNAPSHOT_KEY)
    storage_preflight(base, [stage3, snapshot])
    staging = Path(tempfile.mkdtemp(prefix="root.", dir=base))
    log("unpacking stage3")
    subprocess.run(["tar", "-xpf", str(stage3), "-C", str(staging), "--no-same-owner", "--exclude=dev/*"], check=True)
    repo = staging / "var/db/repos/gentoo"
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["tar", "-xf", str(snapshot), "-C", str(repo), "--strip-components=1", "--no-same-owner"], check=True)
    with (staging / "etc/portage/make.conf").open("a") as conf:
        conf.write(UNPRIVILEGED_CONF)
    (staging / "etc/portage/omerge-machine.conf").write_text("# generated by omerge profile\n")
    record = {"schema": "ostadix.omerge-root/v1", "architecture": arch, "stage_variant": variant,
              "stage3": rel, "stage3_sha256": sha256(stage3),
              "stage3_signer": RELEASE_KEY, "snapshot_sha256": sha256(snapshot), "snapshot_signer": SNAPSHOT_KEY}
    (staging / "etc/portage/omerge-root.json").write_text(json.dumps(record, indent=2) + "\n")
    validate_root(staging, arch)
    staging.rename(root())
    log(f"Gentoo root ready at {root()}")
    ensure_overlay(arch)
    profile(arch)


def ensure_overlay(arch: str) -> None:
    """Register the in-repository Ostadix overlay (read-only with bubblewrap)."""
    etc = root() / "etc/portage"
    (etc / "repos.conf").mkdir(exist_ok=True)
    (etc / "repos.conf/ostadix.conf").write_text(
        f"[ostadix]\nlocation = {OVERLAY_MOUNT}\nmasters = gentoo\nauto-sync = no\n")
    keywords = etc / "package.accept_keywords"
    if keywords.is_file():
        raise SystemExit(f"omerge: {keywords} is a file; omerge expects a directory")
    keywords.mkdir(exist_ok=True)
    # Ostadix's own packages track the repository head and are unkeyworded.
    keyword = {"x86_64": "** ~amd64", "riscv64": "~riscv", "aarch64": "~arm64"}[arch]
    (keywords / "ostadix").write_text("dev-ostadix/* " + keyword + "\n")
    (root() / OVERLAY_MOUNT.lstrip("/")).mkdir(parents=True, exist_ok=True)


def resolve_native_flags() -> list[str]:
    """Expand -march=native with the Gentoo root's GCC into explicit flags."""
    probe = subprocess.run(guest_command(
        ["/usr/bin/gcc", "-###", "-march=native", "-E", "-x", "c", "/dev/null"], readonly=True),
        env=guest_environment(), capture_output=True, text=True, start_new_session=True)
    line = next((l for l in probe.stderr.splitlines() if "cc1" in l), None)
    if line is None:
        raise SystemExit("omerge: could not resolve -march=native")
    return parse_cc1_flags(line)


def parse_cc1_flags(line: str) -> list[str]:
    """Pick the target flags out of one ``gcc -###`` cc1 command line."""
    tokens = [t.strip('"') for t in line.split()]
    flags: list[str] = []
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if token == "--param" and i + 1 < len(tokens):
            flags += ["--param", tokens[i + 1]]
            i += 2
            continue
        if token.startswith(("-march=", "-mtune=")) or (token.startswith("-m") and not token.startswith("-mtls")):
            flags.append(token)
        i += 1
    if not any(f.startswith("-march=") for f in flags) or any("native" in f for f in flags):
        raise SystemExit("omerge: unresolved -march in " + " ".join(flags))
    return flags


def cpu_flags_x86() -> str:
    tool = root() / "usr/bin/cpuid2cpuflags"
    if not tool.exists():
        log("building app-portage/cpuid2cpuflags first")
        if bwrap(["emerge", "--quiet", "--quiet-build", "--oneshot", "app-portage/cpuid2cpuflags"]):
            raise SystemExit("omerge: could not build cpuid2cpuflags")
    out = subprocess.run(guest_command(["/usr/bin/cpuid2cpuflags"], readonly=True),
                         env=guest_environment(), capture_output=True, text=True, start_new_session=True)
    return parse_cpuid2cpuflags(out.stdout, out.stderr)


def parse_cpuid2cpuflags(stdout: str, stderr: str = "") -> str:
    """Parse cpuid2cpuflags output, a package.use line: "*/* CPU_FLAGS_X86: aes avx ..."."""
    text = stdout.strip()
    if "CPU_FLAGS_X86:" not in text:
        raise SystemExit("omerge: cpuid2cpuflags failed: " + (stderr or text))
    flags = text.split("CPU_FLAGS_X86:", 1)[1].split()
    if not flags:
        raise SystemExit("omerge: cpuid2cpuflags reported no flags")
    return " ".join(flags)


def profile(arch: str) -> None:
    if arch == "aarch64":
        flags = resolve_native_flags()
        cflags = ["-O2", "-pipe", *flags]
        if bwrap(["gcc", *cflags, "-c", "-x", "c", "/dev/null", "-o", "/dev/null"]):
            raise SystemExit("omerge: Gentoo GCC does not accept the explicit ARM64 profile")
        # Keep Rust at the explicit portable AArch64 CPU until its tuned build
        # gate is qualified; GCC's -march spelling is not a Rust target-cpu name.
        machine = {"architecture": arch, "chost": "aarch64-unknown-linux-gnu",
                   "march_flags": flags, "cflags": cflags, "rustflags": ["-C", "target-cpu=generic"],
                   "execution_backend": execution_backend()}
        compiler_settings = ['CHOST="aarch64-unknown-linux-gnu"',
            'COMMON_FLAGS="' + " ".join(cflags) + '"', 'CFLAGS="${COMMON_FLAGS}"',
            'CXXFLAGS="${COMMON_FLAGS}"', 'FCFLAGS="${COMMON_FLAGS}"', 'FFLAGS="${COMMON_FLAGS}"',
            'RUSTFLAGS="-C target-cpu=generic"']
    elif arch == "riscv64":
        fragment = RV2_PROFILE.read_text().strip()
        # The tracked fragment contains literal quoted assignments and comments.
        settings = dict(word.split("=", 1) for word in shlex.split(fragment, comments=True))
        cflags = shlex.split(settings["CFLAGS"])
        # Test the actual Gentoo toolchain, including its assembler, before
        # recording the board profile or using its binary package cache.
        if bwrap(["gcc", *cflags, "-c", "-x", "c", "/dev/null", "-o", "/dev/null"]):
            raise SystemExit("omerge: Gentoo GCC does not accept the RV2 machine profile")
        machine = {"architecture": arch, "board": "ky,orangepi-rv2",
                   "chost": settings["CHOST"], "march_flags": [f for f in cflags if f.startswith("-m")],
                   "cflags": cflags, "rustflags": shlex.split(settings["RUSTFLAGS"])}
        compiler_settings = [fragment, 'COMMON_FLAGS="${CFLAGS}"', 'FCFLAGS="${CFLAGS}"',
                             'FFLAGS="${CFLAGS}"']
    else:
        flags = resolve_native_flags()
        march = next(f.split("=", 1)[1] for f in flags if f.startswith("-march="))
        cpu = cpu_flags_x86()
        machine = {"march_flags": flags, "cpu_flags_x86": cpu, "rust_target_cpu": march}
        cflags = " ".join(["-O2", "-pipe", *flags])
        compiler_settings = [f'COMMON_FLAGS="{cflags}"', 'CFLAGS="${COMMON_FLAGS}"',
                             'CXXFLAGS="${COMMON_FLAGS}"', 'FCFLAGS="${COMMON_FLAGS}"',
                             'FFLAGS="${COMMON_FLAGS}"', f'CPU_FLAGS_X86="{cpu}"',
                             f'RUSTFLAGS="-C target-cpu={march}"']
    digest = hashlib.sha256(json.dumps(machine, sort_keys=True).encode()).hexdigest()[:16]
    jobs = os.environ.get("OMERGE_JOBS", str(min(2, os.cpu_count() or 1) if arch == "aarch64" else os.cpu_count() or 1))
    if not jobs.isdigit() or not 1 <= int(jobs) <= (os.cpu_count() or 1):
        raise SystemExit("omerge: OMERGE_JOBS must be between one and the host CPU count")
    text = "\n".join([
        "# Generated by `omerge profile` for this machine only. Do not copy to another machine.",
        f"# Machine profile hash: {digest}",
        *compiler_settings,
        f'MAKEOPTS="-j{jobs}"',
        f'PKGDIR="/var/cache/binpkgs/{digest}"',
        'PORTAGE_LOGDIR="/var/log/portage"',
        '# Log every rustc command so build logs show the flags that reached the compiler.',
        'CARGO_TERM_VERBOSE="true"',
        "",
    ])
    if "native" in text:
        raise SystemExit("omerge: refusing to write a profile containing 'native'")
    (root() / "var/log/portage").mkdir(parents=True, exist_ok=True)
    (root() / "etc/portage/omerge-machine.conf").write_text(text)
    (root() / "etc/portage/omerge-machine.json").write_text(
        json.dumps({"schema": "ostadix.omerge-machine/v1", "hash": digest, **machine}, indent=2) + "\n")
    log(f"machine profile {digest} for {arch}: {' '.join(machine['march_flags'])}")


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    if argv[0] == "import-deb":
        importer = Path(__file__).resolve().parents[2] / "scripts/omerge_import_deb.py"
        return subprocess.call([sys.executable, str(importer), *argv[1:]])
    if argv[0] == "doctor":
        print(json.dumps(doctor(), indent=2))
        return 0
    if host_is_root():
        raise SystemExit("omerge: source builds and guest commands must run as an ordinary user")
    if argv[0] == "setup":
        setup()
        return 0
    if not (root() / "usr/bin/emerge").exists():
        raise SystemExit(f"omerge: no Gentoo root at {root()}; run `omerge setup` first")
    arch = host_arch()
    validate_root(root(), arch)
    ensure_overlay(arch)
    if argv[0] == "profile":
        profile(arch)
        return 0
    if arch in {"riscv64", "aarch64"} and not (root() / "etc/portage/omerge-machine.json").is_file():
        raise SystemExit("omerge: missing native machine profile; run `omerge profile` first")
    if argv[0] == "shell":
        return bwrap(["/bin/bash", "-l"])
    if argv[0] == "exec":
        if len(argv) < 2:
            raise SystemExit("omerge: exec requires an explicit guest command")
        return bwrap(argv[1:])
    return bwrap(["emerge", *argv])


def minimum_free() -> int:
    # The reserve also leaves room for the phone and a later package build.
    value = os.environ.get("OMERGE_MIN_FREE_BYTES", str(1 << 30))
    if not value.isdecimal() or int(value) < 1 << 30:
        raise SystemExit("omerge: OMERGE_MIN_FREE_BYTES must be at least 1073741824")
    return int(value)


def storage_preflight(base: Path, archives: list[Path]) -> dict:
    """Estimate allocated extraction blocks from already verified archives."""
    required = 0
    members = 0
    for archive in archives:
        with tarfile.open(archive, "r|xz") as source:
            for member in source:
                members += 1
                # Include directory/inode overhead; round each file separately.
                required += 4096 + (((member.size + 4095) // 4096) * 4096 if member.isfile() else 0)
    required += 128 << 20
    available = shutil.disk_usage(base).free
    reserve = minimum_free()
    record = {"schema": "ostadix.omerge-storage/v1", "verified_archives": [
        {"name": path.name, "sha256": sha256(path), "bytes": path.stat().st_size} for path in archives],
        "members": members, "estimated_extraction_bytes": required,
        "available_bytes": available, "reserve_bytes": reserve,
        "ok": available >= required + reserve}
    (base / "setup-preflight.json").write_text(json.dumps(record, indent=2) + "\n")
    if not record["ok"]:
        raise SystemExit(f"omerge: insufficient space: extraction estimate {required} + reserve {reserve} > free {available}; verified archives retained")
    return record


def doctor() -> dict:
    backend = execution_backend()
    location = home()
    existing = location
    while not existing.exists():
        existing = existing.parent
    return {"schema": "ostadix.omerge-doctor/v1", "architecture": platform.machine(),
            "uid": os.geteuid(), "source_execution_allowed": not host_is_root(),
            "backend": backend, "backend_executable": shutil.which("proot" if backend == "proot" else "bwrap"),
            "root": str(root()), "gentoo_installed": (root() / "usr/bin/emerge").is_file(),
            "free_bytes": shutil.disk_usage(existing).free, "minimum_free_bytes": minimum_free(),
            "tools": {name: shutil.which(name) for name in ("python3", "gpg", "tar", "apt-get", "gpgv", "dpkg-deb", "curl")}}


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
