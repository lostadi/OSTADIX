#!/bin/sh
# Called by Xcode before linking. The archive is a build product, never an app resource.
set -eu

# The Swift indexer reads Bridge.h and doesn't need to run Cargo.
if [ "${ACTION:-}" = indexbuild ]; then
    exit 0
fi

fail() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

case "${PLATFORM_NAME:-}" in
    iphoneos)        target=aarch64-apple-ios ;;
    iphonesimulator) target=aarch64-apple-ios-sim ;;
    *) fail "Build OstadixDesktop for an iPhone or an Apple silicon iOS Simulator." ;;
esac
case "${CONFIGURATION:-}" in
    Debug)   profile=dev; output=debug ;;
    Release) profile=release; output=release ;;
    *) fail "Select the Debug or Release configuration." ;;
esac
case " ${ARCHS:-arm64} " in
    " arm64 ") ;;
    *) fail "Only arm64 builds are supported. Selected architectures: $ARCHS" ;;
esac

version=1.97.1
PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH:/opt/homebrew/bin:/usr/local/bin"
export PATH
command -v rustup >/dev/null 2>&1 || fail "Install Rust using rustup. Xcode could not find rustup on PATH."
rustup run "$version" rustc --version >/dev/null 2>&1 ||
    fail "Install the compiler with: rustup toolchain install $version --profile minimal"
syslib=$(rustup run "$version" rustc --target "$target" --print target-libdir)
[ -d "$syslib" ] || fail "Install the iOS target with: rustup target add --toolchain $version $target"

# rquickjs-sys needs bindgen for both iOS targets. Keep these settings local
# to this shell so a separate macOS test build still uses its own SDK.
developer="${DEVELOPER_DIR:-$(xcode-select -p)}"
sdk=$(xcrun --sdk "$PLATFORM_NAME" --show-sdk-path)
LIBCLANG_PATH="$developer/Toolchains/XcodeDefault.xctoolchain/usr/lib"
BINDGEN_EXTRA_CLANG_ARGS="-isysroot \"$sdk\""
export LIBCLANG_PATH BINDGEN_EXTRA_CLANG_ARGS

cd "${SRCROOT:?}/Engine"
# Cargo writes intermediates into DerivedData and checks the entire source tree
# on each run, including any path dependencies beyond Engine/src.
build="${TARGET_TEMP_DIR:?}/Cargo"
rustup run "$version" cargo build --lib --locked --profile "$profile" \
    --target "$target" --target-dir "$build"
archive=libostadix_phone.a
mkdir -p "${BUILT_PRODUCTS_DIR:?}"
src="$build/$target/$output/$archive"
dst="$BUILT_PRODUCTS_DIR/$archive"
[ -s "$src" ] || fail "Cargo did not produce $src"
if ! cmp -s "$src" "$dst"; then
    cp "$src" "$dst"
fi
