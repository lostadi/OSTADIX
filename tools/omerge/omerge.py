#!/usr/bin/env python3
"""omerge: Ostadix's package manager, run in userspace.

omerge is a thin wrapper around Gentoo's real, unmodified Portage. It keeps a
verified Gentoo root (stage3 plus a dated Portage tree snapshot, both checked
against pinned Gentoo signing keys) and runs ``emerge`` inside it through an
unprivileged bubblewrap user namespace, so no root access is needed.

Every machine gets its own fully written-out build profile: the compiler's
``-march=native`` is resolved, with the Gentoo root's own GCC, into the exact
``-march``/``-mtune``/``-m<feature>``/``--param`` list for this CPU, together
with CPU_FLAGS_X86 from cpuid2cpuflags and a Rust ``target-cpu``. The literal
``native`` never appears in the profile. Binary packages are keyed by the
profile hash so builds for one machine never land on another.

Usage:
  omerge setup                 fetch, verify and unpack the Gentoo root
  omerge profile               (re)generate this machine's build profile
  omerge shell                 interactive shell inside the root
  omerge import-deb [options]  stage signed Debian packages in a new directory
  omerge [emerge arguments]    run emerge, e.g. ``omerge --oneshot app-misc/hello``

The root lives in $OMERGE_HOME (default ~/.local/share/omerge).
Gentoo's ebuilds and eclasses are fetched, never stored in this repository.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import urllib.request

AUTOBUILDS = "https://distfiles.gentoo.org/releases/amd64/autobuilds"
LATEST = AUTOBUILDS + "/latest-stage3-amd64-openrc.txt"
SNAPSHOT = "https://distfiles.gentoo.org/snapshots/portage-latest.tar.xz"
SERVICE_KEYS = "https://qa-reports.gentoo.org/output/service-keys.gpg"
# Primary keys that may sign what omerge trusts.
RELEASE_KEY = "13EBBDBEDE7A12775DFDB1BABB572E0E2D182910"  # Gentoo Linux Release Engineering (Automated Weekly Release Key)
SNAPSHOT_KEY = "DCD05B71EAB94199527F44ACDB6B8C1F96D8BF6D"  # Gentoo ebuild repository signing key

UNPRIVILEGED_CONF = """
# omerge: one-uid bubblewrap user namespace. Portage runs as the only user it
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
        shutil.copyfileobj(response, out, 1 << 20)
    return target


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def gpg_verify(gnupg: Path, signature: Path, data: Path | None, key: str) -> str:
    """Verify with the pinned primary key; return the signed text for inline signatures."""
    cmd = ["gpg", "--homedir", str(gnupg), "--batch", "--status-fd", "1"]
    if data is None:
        cmd += ["--decrypt", str(signature)]
    else:
        cmd += ["--verify", str(signature), str(data)]
    result = subprocess.run(cmd, capture_output=True, text=True)
    signers = [line.split()[-1] for line in result.stdout.splitlines() if line.startswith("[GNUPG:] VALIDSIG")]
    if result.returncode or key not in signers:
        raise SystemExit(f"omerge: signature check failed for {signature.name} (want {key}, got {signers})")
    return result.stdout


def bwrap(args: list[str]) -> int:
    resolv = Path("/etc/resolv.conf").resolve()
    # --new-session: a build cannot reach the user's terminal (TIOCSTI).
    cmd = ["bwrap", "--unshare-user", "--uid", "0", "--gid", "0", "--die-with-parent",
           "--new-session", "--unshare-ipc",
           "--bind", str(root()), "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
           "--ro-bind", str(resolv), "/etc/resolv.conf",
           "--ro-bind", str(OVERLAY), OVERLAY_MOUNT,
           "--setenv", "PATH", "/usr/sbin:/usr/bin:/sbin:/bin", "--setenv", "HOME", "/root",
           "--setenv", "LC_ALL", "C.UTF-8", "--setenv", "TAR_OPTIONS", "--no-same-owner", "--setenv", "TERM", os.environ.get("TERM", "dumb"),
           "--chdir", "/", "--", *args]
    return subprocess.run(cmd).returncode


def setup() -> None:
    base = home()
    if (root() / "usr/bin/emerge").exists():
        log(f"Gentoo root already present at {root()}")
        profile()
        return
    dl = base / "dl"
    gnupg = base / "gnupg"
    dl.mkdir(parents=True, exist_ok=True)
    gnupg.mkdir(mode=0o700, exist_ok=True)
    keys = fetch(SERVICE_KEYS, dl / "service-keys.gpg")
    subprocess.run(["gpg", "--homedir", str(gnupg), "--batch", "--quiet", "--import", str(keys)],
                   check=True, capture_output=True)
    latest = fetch(LATEST, dl / "latest-stage3.txt")
    signed = gpg_verify(gnupg, latest, None, RELEASE_KEY)
    rel = next(line.split()[0] for line in signed.splitlines()
               if line.strip() and not line.startswith(("#", "[GNUPG:]")))
    if not rel.endswith(".tar.xz") or "/" not in rel or ".." in rel:
        raise SystemExit("omerge: unexpected stage3 listing entry " + rel)
    stage3 = fetch(f"{AUTOBUILDS}/{rel}", dl / Path(rel).name)
    gpg_verify(gnupg, fetch(f"{AUTOBUILDS}/{rel}.asc", dl / (Path(rel).name + ".asc")), stage3, RELEASE_KEY)
    snapshot = fetch(SNAPSHOT, dl / "portage-latest.tar.xz")
    gpg_verify(gnupg, fetch(SNAPSHOT + ".gpgsig", dl / "portage-latest.tar.xz.gpgsig"), snapshot, SNAPSHOT_KEY)
    staging = Path(tempfile.mkdtemp(prefix="root.", dir=base))
    log("unpacking stage3")
    subprocess.run(["tar", "-xpf", str(stage3), "-C", str(staging), "--no-same-owner", "--exclude=dev/*"], check=True)
    repo = staging / "var/db/repos/gentoo"
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["tar", "-xf", str(snapshot), "-C", str(repo), "--strip-components=1", "--no-same-owner"], check=True)
    with (staging / "etc/portage/make.conf").open("a") as conf:
        conf.write(UNPRIVILEGED_CONF)
    (staging / "etc/portage/omerge-machine.conf").write_text("# generated by omerge profile\n")
    record = {"schema": "ostadix.omerge-root/v1", "stage3": rel, "stage3_sha256": sha256(stage3),
              "stage3_signer": RELEASE_KEY, "snapshot_sha256": sha256(snapshot), "snapshot_signer": SNAPSHOT_KEY}
    (staging / "etc/portage/omerge-root.json").write_text(json.dumps(record, indent=2) + "\n")
    staging.rename(root())
    log(f"Gentoo root ready at {root()}")
    profile()


def ensure_overlay() -> None:
    """Register the in-repository Ostadix overlay (bind-mounted read-only)."""
    etc = root() / "etc/portage"
    (etc / "repos.conf").mkdir(exist_ok=True)
    (etc / "repos.conf/ostadix.conf").write_text(
        f"[ostadix]\nlocation = {OVERLAY_MOUNT}\nmasters = gentoo\nauto-sync = no\n")
    keywords = etc / "package.accept_keywords"
    if keywords.is_file():
        raise SystemExit(f"omerge: {keywords} is a file; omerge expects a directory")
    keywords.mkdir(exist_ok=True)
    # Ostadix's own packages track the repository head and are unkeyworded.
    (keywords / "ostadix").write_text("dev-ostadix/* ** ~amd64\n")
    (root() / OVERLAY_MOUNT.lstrip("/")).mkdir(parents=True, exist_ok=True)


def resolve_native_flags() -> list[str]:
    """Expand -march=native with the Gentoo root's GCC into explicit flags."""
    probe = subprocess.run(
        ["bwrap", "--unshare-user", "--uid", "0", "--gid", "0", "--ro-bind", str(root()), "/",
         "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
         "--", "/usr/bin/gcc", "-###", "-march=native", "-E", "-x", "c", "/dev/null"],
        capture_output=True, text=True)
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
    out = subprocess.run(["bwrap", "--unshare-user", "--ro-bind", str(root()), "/", "--dev", "/dev",
                          "--proc", "/proc", "--", "/usr/bin/cpuid2cpuflags"], capture_output=True, text=True)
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


def profile() -> None:
    flags = resolve_native_flags()
    march = next(f.split("=", 1)[1] for f in flags if f.startswith("-march="))
    cpu = cpu_flags_x86()
    machine = {"march_flags": flags, "cpu_flags_x86": cpu, "rust_target_cpu": march}
    digest = hashlib.sha256(json.dumps(machine, sort_keys=True).encode()).hexdigest()[:16]
    cflags = " ".join(["-O2", "-pipe", *flags])
    text = "\n".join([
        "# Generated by `omerge profile` for this machine only. Do not copy to another machine.",
        f"# Machine profile hash: {digest}",
        f'COMMON_FLAGS="{cflags}"',
        'CFLAGS="${COMMON_FLAGS}"',
        'CXXFLAGS="${COMMON_FLAGS}"',
        'FCFLAGS="${COMMON_FLAGS}"',
        'FFLAGS="${COMMON_FLAGS}"',
        f'CPU_FLAGS_X86="{cpu}"',
        f'RUSTFLAGS="-C target-cpu={march}"',
        f'MAKEOPTS="-j{os.cpu_count() or 1}"',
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
    log(f"machine profile {digest}: -march={march}, {len(flags)} explicit flags, CPU_FLAGS_X86 has {len(cpu.split())}")


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    if argv[0] == "import-deb":
        importer = Path(__file__).resolve().parents[2] / "scripts/omerge_import_deb.py"
        return subprocess.call([sys.executable, str(importer), *argv[1:]])
    if argv[0] == "setup":
        setup()
        return 0
    if not (root() / "usr/bin/emerge").exists():
        raise SystemExit(f"omerge: no Gentoo root at {root()}; run `omerge setup` first")
    ensure_overlay()
    if argv[0] == "profile":
        profile()
        return 0
    if argv[0] == "shell":
        return bwrap(["/bin/bash", "-l"])
    return bwrap(["emerge", *argv])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
