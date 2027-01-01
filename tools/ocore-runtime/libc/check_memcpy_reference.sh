#!/usr/bin/env bash
# Observe only the original musl object. Run from any directory.
set -euo pipefail
if [[ $(uname -s) != Linux || $(uname -m) != x86_64 || $(getconf LONG_BIT) != 64 ]]; then
    echo 'This reference needs x86-64 Linux with a 64-bit userland.' >&2
    exit 1
fi
: "${OCORE_MUSL_MEMCPY_OBJECT:?set to the original x86_64 memcpy.lo}"
unset CDPATH
kit=$(cd "$(dirname "$0")" && pwd -P)
work=$(mktemp -d)
[[ $work == /* ]] || work=$PWD/$work
trap 'rm -rf -- "$work"' EXIT
cp -- "$OCORE_MUSL_MEMCPY_OBJECT" "$work/memcpy.lo"
cp -- "$kit/memcpy_entry.s" "$kit/memcpy_probe.c" "$work/"
cd "$work"
echo '4524681fac9d6f73046ee991b0cb39e5d1384c2302ce97ebd61a39164df33a22  memcpy.lo' | sha256sum --check
clang -c memcpy_entry.s -o entry.o
for bad in 0 1 2 3 4; do
    clang -Wall -Wextra -Werror -DBAD="$bad" -O2 -ffreestanding -fno-builtin \
        -fno-stack-protector -fno-pie -c memcpy_probe.c -o "probe$bad.o"
    ld.lld -static -e _start -o "test$bad" entry.o "probe$bad.o" memcpy.lo
    status=0
    "./test$bad" || status=$?
    echo "BAD=$bad exit=$status"
    [[ $status == "$((bad == 0 ? 0 : 10 + bad))" ]]
done
sha256sum memcpy_entry.s memcpy_probe.c entry.o probe?.o test?
