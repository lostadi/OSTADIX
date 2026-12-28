#!/bin/bash
# Exercise the UIKit controllers offscreen on Apple silicon using Mac Catalyst.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
sdk=$(xcrun --sdk macosx --show-sdk-path)
export LIBCLANG_PATH="$DEVELOPER_DIR/Toolchains/XcodeDefault.xctoolchain/usr/lib"
export BINDGEN_EXTRA_CLANG_ARGS="-isysroot \"$sdk\" -isystem \"$sdk/System/iOSSupport/usr/include\""
export SDKROOT="$sdk" IPHONEOS_DEPLOYMENT_TARGET=17.0
out="${OSTADIX_UI_DIR:-$root/Engine/target/UIKitTest}"
mkdir -p "$out"
cd "$out"
rustup run 1.97.1 cargo build -j 4 --manifest-path "$root/Engine/Cargo.toml" \
    --target-dir "$PWD/cargo" --lib --locked --target aarch64-apple-ios-macabi
src="$root/Desktop"
xcrun swiftc -target arm64-apple-ios17.0-macabi -sdk "$sdk" -D OSTADIX_UI_TEST \
    -F "$sdk/System/iOSSupport/System/Library/Frameworks" -I "$sdk/System/iOSSupport/usr/include" \
    -L "$sdk/System/iOSSupport/usr/lib" -swift-version 5 -import-objc-header "$src/Bridge.h" \
    "$src/Desktop.swift" "$src/Phone.swift" "$src/Workspace.swift" "$root/Tests/Render.swift" \
    cargo/aarch64-apple-ios-macabi/debug/libostadix_phone.a -framework Security \
    -framework SystemConfiguration -framework CoreFoundation -liconv -o Render
ulimit -c 0
mkdir -p Probe.app/Contents/MacOS
mv Render Probe.app/Contents/MacOS/Render
cat >Probe.app/Contents/Info.plist <<'END'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.leeostadi.ostadix.desktop.layoutprobe</string>
<key>CFBundleExecutable</key><string>Render</string>
<key>CFBundleName</key><string>LayoutProbe</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSUIElement</key><true/>
</dict></plist>
END
./Probe.app/Contents/MacOS/Render
