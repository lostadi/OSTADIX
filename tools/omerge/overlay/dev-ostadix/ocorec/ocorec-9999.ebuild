# Copyright 2026 Lee Daghlar Ostadi
# Distributed under the terms of the GNU Lesser General Public License v2.1

EAPI=8

inherit cargo git-r3

DESCRIPTION="O-core compiler (ocorec) from the Ostadix repository"
HOMEPAGE="https://github.com/lostadi/OSTADIX"
EGIT_REPO_URI="https://github.com/lostadi/OSTADIX.git"
EGIT_BRANCH="master"

LICENSE="LGPL-2.1"
SLOT="0"
PROPERTIES="live"

src_unpack() {
	git-r3_src_unpack
	# cargo fetch runs in the current directory; the workspace is in ${S}.
	pushd "${S}" >/dev/null || die
	cargo_live_src_unpack
	popd >/dev/null || die
}

src_compile() {
	cargo_src_compile --bin ocorec
}

src_test() {
	:
}

src_install() {
	dobin "$(cargo_target_dir)/ocorec"
}
