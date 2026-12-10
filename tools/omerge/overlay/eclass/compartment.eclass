# Copyright 2026 Lee Daghlar Ostadi
# Distributed under the terms of the GNU Lesser General Public License v2.1

# @ECLASS: compartment.eclass
# @MAINTAINER:
# Lee Daghlar Ostadi
# @SUPPORTED_EAPIS: 8
# @BLURB: build C code into a verified compiler-enforced compartment
# @DESCRIPTION:
# Builds C sources through the sfi-x86_64-v1 compartment toolchain
# (dev-ostadix/compartment-tools): every compile goes through sfi-cc, which
# rewrites the compiler's assembly so all memory accesses and indirect
# branches stay inside the compartment's 4 GiB region. The linked image is
# accepted only if sfi_verify.py, the toolchain's trusted checker, passes it.
# The compiler and the rewriter are untrusted; the verifier is not.

case ${EAPI} in
	8) ;;
	*) die "${ECLASS}: EAPI ${EAPI:-0} not supported" ;;
esac

if [[ -z ${_COMPARTMENT_ECLASS} ]]; then

inherit edo
_COMPARTMENT_ECLASS=1

BDEPEND="dev-ostadix/compartment-tools
	dev-lang/python:*
	sys-devel/binutils"

# @ECLASS_VARIABLE: COMPARTMENT_DIR
# @DESCRIPTION:
# Where compartment-tools installs the toolchain.
COMPARTMENT_DIR=/usr/lib/ostadix/ocore/compartment

# @ECLASS_VARIABLE: COMPARTMENT_BASE
# @DESCRIPTION:
# Region base the image is linked for (4 GiB-aligned).
: "${COMPARTMENT_BASE:=0x200000000000}"

# @FUNCTION: compartment_march
# @DESCRIPTION:
# Print the machine profile's -march/-mtune from CFLAGS, so compartment code
# is tuned for this machine like every other omerge package.
compartment_march() {
	local f out=()
	for f in ${CFLAGS}; do
		case ${f} in
			-march=*|-mtune=*) out+=( "${f}" ) ;;
		esac
	done
	echo "${out[*]}"
}

# @FUNCTION: compartment_cc
# @USAGE: <args>...
# @DESCRIPTION:
# Compile through the compartment toolchain.
compartment_cc() {
	edo sfi-cc "$@"
}

# @FUNCTION: compartment_asm
# @USAGE: <output.o> <source.s>
# @DESCRIPTION:
# Rewrite and assemble a hand-written Intel-syntax assembly source.
compartment_asm() {
	edo python3 "${COMPARTMENT_DIR}/sfi_rewrite.py" "$2" "${2%.s}.sfi.s"
	edo as --64 "${2%.s}.sfi.s" -o "$1"
}

# @FUNCTION: compartment_link
# @USAGE: <output.elf> <object>...
# @DESCRIPTION:
# Link objects behind the host gates into a compartment ELF image.
# The loader's image and symbol files are written only by compartment_verify,
# from the verifier.
compartment_link() {
	local out=$1; shift
	# ld reads any input it cannot recognise as a linker script, which could
	# redefine the gate symbols: accept only ELF relocatable objects and
	# archives.
	local input magic
	for input in "$@"; do
		magic=$(head -c 18 "${input}" | od -An -tx1 | tr -d ' \n') || die
		case ${magic} in
			7f454c46020101*) [[ ${magic:32:4} == 0100 ]] || die "not a relocatable object: ${input}" ;;
			213c617263683e0a*) ;;
			*) die "not an ELF object or archive: ${input}" ;;
		esac
	done
	edo gcc -c "${COMPARTMENT_DIR}/gate.S" -o "${T}/compartment-gate.o"
	edo ld -static -nostdlib --no-relax -z noexecstack \
		--defsym=COMPART_BASE="${COMPARTMENT_BASE}" -T "${COMPARTMENT_DIR}/compart.ld" \
		-o "${out}" "${T}/compartment-gate.o" "$@"
	local undefined
	undefined=$(nm -u "${out}") || die
	[[ -z ${undefined} ]] || die "compartment image has undefined symbols: ${undefined}"
}

# @FUNCTION: compartment_verify
# @USAGE: <image.elf>
# @DESCRIPTION:
# Run the trusted verifier; die unless the whole image passes.
compartment_verify() {
	edo python3 "${COMPARTMENT_DIR}/sfi_verify.py" "$1" --symbols "${1%.elf}.symbols" \
		--image "${1%.elf}.bin"
}

fi
