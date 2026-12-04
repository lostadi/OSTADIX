# Copyright 2026 Lee Daghlar Ostadi
# Distributed under the terms of the GNU Lesser General Public License v2.1

EAPI=8

inherit compartment toolchain-funcs

LKL_COMMIT="6dd755005eda18a701356850d3085f14ed79b211"
SLOT_DIR=/usr/lib/ostadix/ocore/slots/lkl

DESCRIPTION="The OKernel Linux slot (Linux 6.18 library kernel) in a verified compartment"
HOMEPAGE="https://github.com/lkl/linux https://github.com/lostadi/OSTADIX"
SRC_URI="https://github.com/lkl/linux/archive/${LKL_COMMIT}.tar.gz -> lkl-linux-${LKL_COMMIT}.tar.gz"
S="${WORKDIR}/linux-${LKL_COMMIT}"

LICENSE="GPL-2 LGPL-2.1"
SLOT="0"
KEYWORDS="~amd64"
RESTRICT="strip"

BDEPEND="
	app-alternatives/bc
	app-alternatives/lex
	app-alternatives/yacc
	dev-lang/perl
"

# Linux's own CFLAGS come from kbuild; the machine profile reaches it
# through KCFLAGS (see compartment_march).
lkl_make() {
	emake -s ARCH=lkl CC=sfi-cc HOSTCC="$(tc-getBUILD_CC 2>/dev/null || echo gcc)" \
		KCFLAGS="-mno-red-zone -mgeneral-regs-only -fno-stack-protector $(compartment_march)" "$@"
}

src_configure() {
	local want
	want=$(sed -n 's/^CONFIG_SHA256="\(.*\)"$/\1/p' "${SLOT_DIR}/build-lkl.sh") || die
	echo "${want}  ${SLOT_DIR}/lkl.config" | sha256sum -c --quiet || die "slot config digest"
	cp "${SLOT_DIR}/lkl.config" .config || die
	emake -s ARCH=lkl olddefconfig
	# Lines kconfig detects from the toolchain (compiler, assembler,
	# linker, rustc and pahole versions) follow the root's toolchain; every
	# chosen option must match the pin exactly.
	local detected='^CONFIG_(CC_VERSION_TEXT|[A-Z_]*_VERSION)='
	cmp -s <(grep -Ev "${detected}" "${SLOT_DIR}/lkl.config") <(grep -Ev "${detected}" .config) \
		|| die "pinned config drifted"
}

src_compile() {
	lkl_make
	# LKL's generated linker script pads code groups with multi-byte nops
	# that can straddle a bundle: pad code with int3 instead and relink.
	python3 - arch/lkl/kernel/vmlinux.lds <<-'PY' || die
	import sys
	path = sys.argv[1]
	text = open(path).read()
	start = text.index(" .text :")
	end = text.index("\n }\n", start)
	if not text[end:end + 20].startswith("\n } =0xcccccccc"):
	    text = text[:end] + "\n } =0xcccccccc\n" + text[end + 4:]
	open(path, "w").write(text)
	PY
	rm -f vmlinux lkl.o || die
	lkl_make

	local flags=( -O2 -ffreestanding -fno-builtin -fno-stack-protector -mno-red-zone
		-mgeneral-regs-only -fno-asynchronous-unwind-tables -Wall -Wextra -Werror
		-Wno-unused-parameter -I"${SLOT_DIR}" $(compartment_march) )
	mkdir -p "${T}/c1" || die
	compartment_cc "${flags[@]}" -c "${SLOT_DIR}/okslot.c" -o "${T}/c1/okslot.o"
	compartment_cc "${flags[@]}" -c "${COMPARTMENT_DIR}/lkl/harness.c" -o "${T}/c1/harness.o"
	cp "${COMPARTMENT_DIR}/lkl/switch.s" "${T}/c1/switch.s" || die
	compartment_asm "${T}/c1/switch.o" "${T}/c1/switch.s"
	compartment_link "${S}/lkl-compartment.elf" \
		"${T}/c1/switch.o" "${T}/c1/harness.o" "${T}/c1/okslot.o" lkl.o
	compartment_verify "${S}/lkl-compartment.elf"
	edo gcc -O2 -Wall -static -o lkl-compartment-host "${COMPARTMENT_DIR}/lkl/host.c"
}

src_test() {
	local log="${T}/c1-run.log" rc=0
	timeout 180 ./lkl-compartment-host lkl-compartment.bin lkl-compartment.symbols \
		>"${log}" 2>"${T}/c1-host.log" || rc=$?
	cat "${log}" "${T}/c1-host.log"
	[[ ${rc} -eq 0 ]] || die "compartment exited ${rc}"
	local marker
	for marker in \
		'OKSLOT compartment: 36 of 40 host operations installed' \
		'Run /init as init process' \
		'okslot: lkl_start_kernel returned 0' \
		'OKSLOT compartment: forwarded uname -> Linux 6.18.0' \
		'OKSLOT compartment: forwarded getpid -> 1' \
		'OKSLOT compartment: forwarded nanosleep(2s) -> 0' \
		'[host: refused console write outside the compartment]' \
		'OKSLOT compartment: PASS'; do
		grep -qF "${marker}" "${log}" || die "missing marker: ${marker}"
	done
}

src_install() {
	insinto /usr/lib/ostadix/lkl-compartment
	doins lkl-compartment.elf lkl-compartment.bin lkl-compartment.symbols
	exeinto /usr/lib/ostadix/lkl-compartment
	doexe lkl-compartment-host
	newbin - lkl-compartment <<-'EOT'
	#!/bin/sh
	d=/usr/lib/ostadix/lkl-compartment
	exec "$d/lkl-compartment-host" "$d/lkl-compartment.bin" "$d/lkl-compartment.symbols"
	EOT
}
