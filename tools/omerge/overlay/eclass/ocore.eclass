# Copyright 2026 Lee Daghlar Ostadi
# Distributed under the terms of the GNU Lesser General Public License v2.1

# @ECLASS: ocore.eclass
# @MAINTAINER:
# Lee Daghlar Ostadi
# @SUPPORTED_EAPIS: 8
# @BLURB: build O-core (.oc) sources with ocorec
# @DESCRIPTION:
# Compiles O-core sources with ocorec (dev-ostadix/ocorec) into objects and
# links them, with a caller-supplied start-up object, into a static Linux
# executable. ocorec has no per-CPU tuning option yet, so the machine profile's
# -march applies only to the C/assembly parts; OCORE_FLAGS is recorded for when
# it gains one.

case ${EAPI} in
	8) ;;
	*) die "${ECLASS}: EAPI ${EAPI:-0} not supported" ;;
esac

if [[ -z ${_OCORE_ECLASS} ]]; then

inherit edo toolchain-funcs
_OCORE_ECLASS=1

BDEPEND="dev-ostadix/ocorec"

# @ECLASS_VARIABLE: OCORE_TARGET
# @DESCRIPTION:
# ocorec target triple.
: "${OCORE_TARGET:=x86_64-unknown-none}"

# @FUNCTION: ocore_compile
# @USAGE: <output.o> <source.oc>...
# @DESCRIPTION:
# Compile O-core sources into one object. ocorec's own object path assembles
# with clang; omerge instead takes ocorec's Intel-syntax assembly and assembles
# it with the toolchain's GNU as, so no LLVM build is needed. The two
# assemblers may choose different (equivalent) instruction encodings.
ocore_compile() {
	[[ $# -ge 2 ]] || die "${FUNCNAME}: need an output and at least one source"
	local out=$1; shift
	edo ocorec "$@" --target "${OCORE_TARGET}" --emit asm -o "${out%.o}.s"
	edo $(tc-getAS) "${out%.o}.s" -o "${out}"
}

# @FUNCTION: ocore_link_static
# @USAGE: <output> <object>...
# @DESCRIPTION:
# Link objects into a static, libc-free Linux executable.
ocore_link_static() {
	[[ $# -ge 2 ]] || die "${FUNCNAME}: need an output and at least one object"
	local out=$1; shift
	edo $(tc-getLD) -static -nostdlib -o "${out}" "$@"
}

fi
