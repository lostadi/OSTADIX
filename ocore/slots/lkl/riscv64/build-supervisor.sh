#!/usr/bin/env bash
# Build a single-hart OKernel S-mode image carrying one validated RV64 ELF.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../.." && pwd)
lkl=$(realpath "${1:?LKL object}")
elf=$(realpath "${2:?RV64 user ELF}")
mkdir -p "${3:?output directory}"
cd "$3"
cc=${CC:-gcc}
ocorec=${OCOREC_BIN:-"$repo/target/debug/ocorec"}
arch=(-march=rv64imac_zicsr_zifencei -mabi=lp64 -mcmodel=medany -mno-relax)
cflags=(-O2 -ffreestanding -fno-builtin -fno-stack-protector -fno-pic -fno-pie -fno-asynchronous-unwind-tables)
asflags=(-march=rv64gc -mabi=lp64 -mcmodel=medany -mno-relax)
cp "$elf" package.elf
cat > package.S <<'ASM'
.section .rodata.package,"a",@progbits
.balign 8
.globl _rv_deb_elf_begin, _rv_deb_elf_end
_rv_deb_elf_begin:
.incbin "package.elf"
_rv_deb_elf_end:
.section .note.GNU-stack,"",@progbits
ASM
"$ocorec" "$repo/ocore/runtime/riscv64/linux_slot.oc" --target riscv64-unknown-none --emit asm -o linux_slot.s
for source in "$here/../okslot.c" "$here/personality.c" "$here/supervisor_platform.c" "$here/user_image.c"; do
    "$cc" "${arch[@]}" "${cflags[@]}" -c "$source" -o "$(basename "$source" .c).o"
done
"$cc" "${asflags[@]}" -c linux_slot.s -o linux_slot.o
"$cc" "${asflags[@]}" -c "$repo/ocore/boot/riscv64/entry.S" -o entry.o
"$cc" "${asflags[@]}" -c "$here/user_image.S" -o enter.o
"$cc" "${arch[@]}" -c "$here/../okslot_switch_riscv64.S" -o switch.o
"$cc" "${arch[@]}" -c package.S -o package.o
"$cc" "${arch[@]}" -static -nostdlib -no-pie -Wl,--no-relax,--build-id=none \
    -Wl,-T,"$here/supervisor.ld" -o supervisor.elf \
    entry.o linux_slot.o personality.o supervisor_platform.o user_image.o enter.o \
    okslot.o switch.o package.o "$lkl" -lgcc
