#!/usr/bin/env bash
# omerge gates O0-O4 on this machine:
#   O0 a verified Gentoo root runs real emerge unprivileged
#   O1 a fully written-out machine profile (no "native") is generated
#   O2 a C package builds and every compile command carries that profile
#   O3 a Rust package builds and every crate compile carries target-cpu
#   O4 ocorec builds in the root and an O-core package builds through the eclass
# Usage: run-gate.sh [--through-o2] OMERGE_HOME
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
through_o2=false
if [[ ${1:-} == --through-o2 ]]; then through_o2=true; shift; fi
if [[ $# == 2 && $2 == --through-o2 ]]; then through_o2=true; set -- "$1"; fi
if [[ $# != 1 || $1 == -* ]]; then
  echo "Usage: $0 [--through-o2] OMERGE_HOME" >&2
  exit 2
fi
export OMERGE_HOME="$1"
arch=$(uname -m)
case "$arch" in
  x86_64) gcc_pattern='(x86_64-pc-linux-gnu-)?gcc';;
  aarch64)
    if [[ $through_o2 != true ]]; then
      echo "Select --through-o2 for the ARM64 C package gate; Rust/overlay gates are unqualified." >&2; exit 2
    fi
    gcc_pattern='(aarch64-unknown-linux-gnu-)?gcc';;
  riscv64)
    if [[ $through_o2 != true ]]; then
      echo "Select --through-o2 for the supported RV64 C package gate." >&2; exit 2
    fi
    gcc_pattern='(riscv64-unknown-linux-gnu-)?gcc';;
  *) echo "Unsupported omerge gate architecture: $arch" >&2; exit 2;;
esac
OMERGE=(python3 "$HERE/omerge.py")
ROOT="$OMERGE_HOME/root"

"${OMERGE[@]}" setup
"${OMERGE[@]}" profile
portage=$("${OMERGE[@]}" --version)
[[ $portage == *"Portage "* ]] || { echo "O0 FAIL: emerge version unavailable" >&2; exit 1; }
echo "O0 PASS: $portage"
CONF="$ROOT/etc/portage/omerge-machine.conf"
if grep -q native "$CONF"; then echo "O1 FAIL: profile mentions native" >&2; exit 1; fi
MARCH="$(grep -o -- '-march=[A-Za-z0-9_+.-]*' "$CONF" | head -1)"
[[ -n "$MARCH" ]] || { echo "O1 FAIL: no -march in profile" >&2; exit 1; }
if [[ $arch == x86_64 ]]; then
  grep -q '^CPU_FLAGS_X86="[a-z0-9_ ]\+"$' "$CONF" || { echo "O1 FAIL: no CPU_FLAGS_X86" >&2; exit 1; }
elif [[ $arch == aarch64 ]]; then
  grep -q '^CHOST="aarch64-unknown-linux-gnu"$' "$CONF" || { echo "O1 FAIL: expected ARM64 target profile" >&2; exit 1; }
else
  grep -q '^CHOST="riscv64-unknown-linux-gnu"$' "$CONF" && grep -q -- ' -mabi=lp64d' "$CONF" \
    || { echo "O1 FAIL: expected RV64 LP64D target profile" >&2; exit 1; }
fi
echo "O1 PASS: $MARCH, profile $(sed -n 's/^# Machine profile hash: //p' "$CONF")"

# Match the source build from this invocation, including when reusing an existing root.
started=$(mktemp)
trap 'rm -f "$started"' EXIT
"${OMERGE[@]}" --usepkg=n --quiet-build --oneshot app-misc/hello
mapfile -t logs < <(find "$ROOT/var/log/portage" -maxdepth 1 -type f -name 'app-misc:hello-*.log' -newer "$started")
if [[ ${#logs[@]} != 1 ]]; then echo "O2 FAIL: expected one fresh hello build log" >&2; exit 1; fi
LOG=${logs[0]}
compiles=$(python3 - "$LOG" "$ROOT/etc/portage/omerge-machine.json" "$gcc_pattern" <<'PYCOUNT'
import json, re, shlex, sys
from pathlib import Path

flags = json.loads(Path(sys.argv[2]).read_bytes())["march_flags"]
compiler = re.compile(r"(?:^|[ /])" + sys.argv[3] + r"\s")
count = 0
for line in Path(sys.argv[1]).read_text(errors="replace").splitlines():
    if not compiler.search(line) or " -c " not in line or ".c" not in line:
        continue
    argv = shlex.split(line)
    if any(flag not in argv for flag in flags):
        sys.exit("O2 FAIL: missing machine profile flags in " + line)
    count += 1
if not count:
    sys.exit("O2 FAIL: no target C compiler invocations in " + sys.argv[1])
print(count)
PYCOUNT
)
OUT="$("${OMERGE[@]}" exec /usr/bin/hello)"
[[ "$OUT" == "Hello, world!" ]] || { echo "O2 FAIL: hello printed: $OUT" >&2; exit 1; }
echo "O2 PASS: $compiles compile commands carry the machine profile; hello runs"
if [[ $through_o2 == true ]]; then
  echo "omerge gates O0-O2: PASS"
  exit 0
fi

# O3: a Rust package; every non-build-script rustc command carries target-cpu.
CPU="${MARCH#-march=}"
"${OMERGE[@]}" --quiet-build --oneshot sys-apps/ripgrep
RLOG="$(ls -t "$ROOT"/var/log/portage/sys-apps:ripgrep-*.log | head -1)"
crates="$(sed 's/\x1b\[[0-9;]*m//g' "$RLOG" | grep 'rustc --crate-name' | grep -v 'crate-name build_script' || true)"
total="$(grep -c . <<<"$crates" || true)"
tuned="$(grep -c -- "target-cpu=$CPU" <<<"$crates" || true)"
if [[ "$total" -lt 1 || "$total" != "$tuned" ]]; then
  echo "O3 FAIL: $tuned of $total crate compiles carry target-cpu=$CPU ($RLOG)" >&2; exit 1
fi
"${OMERGE[@]}" exec /usr/bin/rg --version >/dev/null
echo "O3 PASS: $total of $total crate compiles carry target-cpu=$CPU; rg runs"

# O4: ocorec is built inside the root from the Ostadix repository, then an
# O-core package is built through the ocore eclass, tested and run.
FEATURES=test "${OMERGE[@]}" --quiet-build --oneshot dev-ostadix/hello-ocore
status=0
"${OMERGE[@]}" exec /usr/bin/hello-ocore || status=$?
[[ $status -eq 42 ]] || { echo "O4 FAIL: hello-ocore exited $status, expected 42" >&2; exit 1; }
[[ -x "$ROOT/usr/bin/ocorec" ]] || { echo "O4 FAIL: no ocorec in the root" >&2; exit 1; }
echo "O4 PASS: ocorec built in the root; O-core package built, tested and run (exit 42)"

# OC1: the compartment toolchain and the compartmented Linux slot are built
# by omerge: Linux 6.18 through sfi-cc with the machine profile's -march,
# verified by sfi_verify.py, booted confined in src_test, and run again
# from the installed package.
FEATURES=test "${OMERGE[@]}" --quiet-build --oneshot dev-ostadix/compartment-tools dev-ostadix/lkl-compartment
CLOG="$(ls -t "$ROOT"/var/log/portage/dev-ostadix:lkl-compartment-*.log | head -1)"
grep -q "KCFLAGS=.* $MARCH" "$CLOG" || { echo "OC1 FAIL: Linux not built with $MARCH ($CLOG)" >&2; exit 1; }
VERIFY="$(grep -a '^SFI VERIFY: PASS' "$CLOG" | tail -1)"
[[ -n "$VERIFY" ]] || { echo "OC1 FAIL: no verifier pass in $CLOG" >&2; exit 1; }
RUN="$("${OMERGE[@]}" exec /usr/bin/lkl-compartment 2>&1)"
for marker in 'forwarded uname -> Linux 6.18.0' 'forwarded getpid -> 1' \
  'refused console write outside the compartment' 'OKSLOT compartment: PASS'; do
  grep -qF "$marker" <<<"$RUN" || { echo "OC1 FAIL: installed run lacks: $marker" >&2; exit 1; }
done
echo "OC1 PASS: Linux built by omerge into a compartment with $MARCH; $VERIFY; boots confined"
echo "omerge gates O0-O4, OC1: PASS"
