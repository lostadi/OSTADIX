#!/bin/bash
# Personal development installation. No distribution or store submission.
set -euo pipefail
cd "$(dirname "$0")"
if [[ -d apps/ios-desktop ]]; then cd apps/ios-desktop; fi
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
if [[ $(uname -s) != Darwin || $(uname -m) != arm64 ]]; then
    echo "Use an Apple silicon Mac to build this app."; exit 1
fi
if [[ -z "${DEVELOPER_DIR:-}" ]]; then
    for app in /Applications/Xcode.app /Applications/Xcode*.app "$HOME"/Applications/Xcode*.app; do
        if [[ -x "$app/Contents/Developer/usr/bin/xcodebuild" ]]; then
            export DEVELOPER_DIR="$app/Contents/Developer"; break
        fi
    done
fi
if ! xcrun --sdk iphoneos --show-sdk-path >/dev/null 2>&1; then
    echo "Full Xcode with iOS support is required. Open it once to complete setup."
    echo "On macOS 26.5.2 use https://developer.apple.com/download/all/?q=Xcode%2026.6"
    exit 2
fi
if ! xcodebuild -checkFirstLaunchStatus; then
    echo "Open Xcode on the Mac and complete first launch before running this installer."
    exit 2
fi
project="OstadixDesktop.xcodeproj"
if [[ ! -e ../../crates/ostadix-api/Cargo.toml ]]; then
    echo "Keep apps and crates together in the extracted folder."; exit 3
fi
command -v rustup >/dev/null || { echo 'Install Rust with rustup first (https://rustup.rs).'; exit 4; }
rustup run 1.97.1 rustc -V || rustup toolchain install 1.97.1 --profile minimal
rustup target add --toolchain 1.97.1 aarch64-apple-ios
derived="$HOME/Library/Developer/Xcode/DerivedData/OstadixDesktop-local"
args=(-project "$project" -scheme OstadixDesktop -configuration Debug)
if [[ "${1:-}" == --check ]]; then
    xcodebuild "${args[@]}" -destination 'generic/platform=iOS' -derivedDataPath "$derived" CODE_SIGNING_ALLOWED=NO build
    exit
fi
open_project() {
    printf '%s\n' "$1" "In Xcode choose the app target → Signing & Capabilities → Team." \
      "Select your iPhone 16 Pro as the destination, then press Command-R."
    open "$project"
    exit 10
}
# Never guess between signing teams. Xcode handles sign-in and initial provisioning.
team="${DEVELOPMENT_TEAM:-}"
if [[ -z "$team" ]]; then
    team=$(security find-identity -v -p codesigning | sed -nE 's/.*"Apple Development: .* \(([A-Z0-9]{10})\)".*/\1/p' | sort -u)
    # The common name can contain a personal ID instead of the team's OU.
    if [[ "$team" =~ ^[A-Z0-9]{10}$ ]]; then
        team=$(security find-certificate -a -c 'Apple Development:' -p | \
            awk '/BEGIN CERTIFICATE/{n++} {s=s $0 ORS} END{if(n==1)printf "%s",s}' | \
            openssl x509 -noout -subject -nameopt RFC2253 | \
            sed -nE 's/^.*OU=([A-Z0-9]{10})(,.*)?$/\1/p') || team=
    fi
fi
if [[ ! "$team" =~ ^[A-Z0-9]{10}$ ]]; then
    open_project "Select a development team for this local app."
fi
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
xcrun devicectl list devices --json-output "$temp/devices.json" >/dev/null || open_project "Check device pairing."
device=$(python3 - "$temp/devices.json" <<'PY'
import json,sys
devices=json.load(open(sys.argv[1]))['result']['devices']
candidates=[]
for d in devices:
    hw=d.get('hardwareProperties',{})
    if hw.get('productType') != 'iPhone17,1' and hw.get('marketingName') != 'iPhone 16 Pro': continue
    if d.get('connectionProperties',{}).get('pairingState') != 'paired': continue
    if hw.get('udid') and d.get('identifier'): candidates.append((hw['udid'],d['identifier']))
if len(candidates)==1: print(*candidates[0])
PY
)
if [[ -z "$device" ]]; then open_project "Connect and trust your unlocked iPhone 16 Pro."; fi
read -r udid cid <<<"$device"
if ! xcodebuild "${args[@]}" -destination "id=$udid" -derivedDataPath "$derived" \
    -allowProvisioningUpdates -allowProvisioningDeviceRegistration DEVELOPMENT_TEAM="$team" build; then
    echo "Check Xcode diagnostics above. You can also select your team and run directly in Xcode."
    open "$project"
    exit 5
fi
product="$derived/Build/Products/Debug-iphoneos/OstadixDesktop.app"
codesign --verify --strict "$product"
xcrun devicectl device install app --device "$cid" "$product"
xcrun devicectl device process launch --device "$cid" com.leeostadi.ostadix.desktop
echo 'Open ••• → Run offline checks on the phone. Connect a USB-C display and a keyboard.'
