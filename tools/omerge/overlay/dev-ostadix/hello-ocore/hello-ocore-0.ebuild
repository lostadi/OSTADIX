# Copyright 2026 Lee Daghlar Ostadi
# Distributed under the terms of the GNU Lesser General Public License v2.1

EAPI=8

inherit edo ocore toolchain-funcs

DESCRIPTION="Smallest O-core program built through omerge (exit status 42)"
HOMEPAGE="https://github.com/lostadi/OSTADIX"
S="${WORKDIR}"

LICENSE="LGPL-2.1"
SLOT="0"
KEYWORDS="~amd64"

src_compile() {
	ocore_compile hello.o "${FILESDIR}/hello.oc"
	edo $(tc-getCC) ${CFLAGS} -c "${FILESDIR}/start.S" -o start.o
	ocore_link_static hello-ocore start.o hello.o
}

src_test() {
	local status=0
	./hello-ocore || status=$?
	[[ ${status} -eq 42 ]] || die "hello-ocore exited ${status}, expected 42"
}

src_install() {
	dobin hello-ocore
}
