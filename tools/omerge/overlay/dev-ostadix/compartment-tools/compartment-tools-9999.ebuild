# Copyright 2026 Lee Daghlar Ostadi
# Distributed under the terms of the GNU Lesser General Public License v2.1

EAPI=8

inherit git-r3

DESCRIPTION="Compiler-enforced compartment toolchain (sfi-x86_64-v1) and the OKernel Linux slot"
HOMEPAGE="https://github.com/lostadi/OSTADIX"
EGIT_REPO_URI="https://github.com/lostadi/OSTADIX.git"
# The reviewed toolchain on master, the same tree the gates were run from.
EGIT_BRANCH="master"

LICENSE="LGPL-2.1"
SLOT="0"
PROPERTIES="live"

RDEPEND="dev-lang/python:*
	sys-devel/binutils"

src_compile() {
	:
}

src_test() {
	# Gate C0 (ocore/compartment/run-gate.sh) is the toolchain's real test;
	# here the tools must at least parse.
	python3 -c "import ast,sys; [ast.parse(open(f).read()) for f in sys.argv[1:]]" \
		ocore/compartment/sfi_rewrite.py ocore/compartment/sfi_verify.py ocore/compartment/sfi-cc || die
}

src_install() {
	# Keep the source layout: lkl/run-gate.sh finds the slot at
	# ../slots/lkl relative to the compartment directory.
	insinto /usr/lib/ostadix/ocore
	doins -r ocore/compartment
	insinto /usr/lib/ostadix/ocore/slots
	doins -r ocore/slots/lkl
	fperms +x /usr/lib/ostadix/ocore/compartment/sfi-cc \
		/usr/lib/ostadix/ocore/compartment/sfi_rewrite.py \
		/usr/lib/ostadix/ocore/compartment/sfi_verify.py
	newbin - sfi-cc <<-'EOT'
	#!/bin/sh
	exec python3 /usr/lib/ostadix/ocore/compartment/sfi-cc "$@"
	EOT
}
