#!/usr/bin/env bash
# omerge gates O0-O4 on this machine:
#   O0 a verified Gentoo root runs real emerge unprivileged
#   O1 a fully written-out machine profile (no "native") is generated
#   O2 a C package builds and every compile command carries that profile
#   O3 a Rust package builds and every crate compile carries target-cpu
#   O4 ocorec builds in the root and an O-core package builds through the eclass
# Usage: run-gate.sh OMERGE_HOME
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export OMERGE_HOME="${1:?omerge home directory}"
OMERGE=(python3 "$HERE/omerge.py")
ROOT="$OMERGE_HOME/root"

"${OMERGE[@]}" setup
"${OMERGE[@]}" profile
CONF="$ROOT/etc/portage/omerge-machine.conf"
if grep -q native "$CONF"; then echo "O1 FAIL: profile mentions native" >&2; exit 1; fi
MARCH="$(grep -o -- '-march=[A-Za-z0-9_.-]*' "$CONF" | head -1)"
[[ -n "$MARCH" ]] || { echo "O1 FAIL: no -march in profile" >&2; exit 1; }
grep -q '^CPU_FLAGS_X86="[a-z0-9_ ]\+"$' "$CONF" || { echo "O1 FAIL: no CPU_FLAGS_X86" >&2; exit 1; }
echo "O1 PASS: $MARCH, profile $(sed -n 's/^# Machine profile hash: //p' "$CONF")"

"${OMERGE[@]}" --quiet-build --oneshot app-misc/hello
LOG="$(ls -t "$ROOT"/var/log/portage/app-misc:hello-*.log | head -1)"
compiles="$(grep -cE '(^|[ /])(x86_64-pc-linux-gnu-)?gcc .* -c .*\.c' "$LOG" || true)"
tuned="$(grep -E '(^|[ /])(x86_64-pc-linux-gnu-)?gcc .* -c .*\.c' "$LOG" | grep -c -- " $MARCH " || true)"
if [[ "$compiles" -lt 1 || "$compiles" != "$tuned" ]]; then
  echo "O2 FAIL: $tuned of $compiles compile commands carry $MARCH ($LOG)" >&2; exit 1
fi
OUT="$(bwrap --unshare-user --ro-bind "$ROOT" / --dev /dev --proc /proc -- /usr/bin/hello)"
[[ "$OUT" == "Hello, world!" ]] || { echo "O2 FAIL: hello printed: $OUT" >&2; exit 1; }
echo "O2 PASS: $compiles of $compiles compile commands carry $MARCH; hello runs"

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
bwrap --unshare-user --ro-bind "$ROOT" / --dev /dev --proc /proc -- /usr/bin/rg --version >/dev/null
echo "O3 PASS: $total of $total crate compiles carry target-cpu=$CPU; rg runs"

# O4: ocorec is built inside the root from the Ostadix repository, then an
# O-core package is built through the ocore eclass, tested and run.
FEATURES=test "${OMERGE[@]}" --quiet-build --oneshot dev-ostadix/hello-ocore
status=0
bwrap --unshare-user --ro-bind "$ROOT" / --dev /dev --proc /proc -- /usr/bin/hello-ocore || status=$?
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
RUN="$(bwrap --unshare-user --ro-bind "$ROOT" / --dev /dev --proc /proc -- /usr/bin/lkl-compartment 2>&1)"
for marker in 'forwarded uname -> Linux 6.18.0' 'forwarded getpid -> 1' \
  'refused console write outside the compartment' 'OKSLOT compartment: PASS'; do
  grep -qF "$marker" <<<"$RUN" || { echo "OC1 FAIL: installed run lacks: $marker" >&2; exit 1; }
done
echo "OC1 PASS: Linux built by omerge into a compartment with $MARCH; $VERIFY; boots confined"
echo "omerge gates O0-O4, OC1: PASS"
