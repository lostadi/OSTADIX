#!/bin/bash
# Personal development installation. No distribution or store submission.
set -euo pipefail
case "${1:-}" in
    ""|--check|--verify|--relaunch) ;;
    *) echo "Usage: bash Install.command [--check|--verify|--relaunch]" >&2; exit 2 ;;
esac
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
derived="$HOME/Library/Developer/Xcode/DerivedData/OstadixDesktop-local"
args=(-project "$project" -configuration Debug)
deviceSDK=(-target OstadixDesktop -sdk iphoneos SYMROOT="$derived/Build/Products" OBJROOT="$derived/Build/Intermediates.noindex")
product="$derived/Build/Products/Debug-iphoneos/OstadixDesktop.app"
if [[ "${1:-}" != --verify && "${1:-}" != --relaunch ]]; then
    command -v rustup >/dev/null || { echo 'Install Rust with rustup first (https://rustup.rs).'; exit 4; }
    rustup run 1.97.1 rustc -V || rustup toolchain install 1.97.1 --profile minimal
    rustup target add --toolchain 1.97.1 aarch64-apple-ios
fi
if [[ "${1:-}" == --check ]]; then
    # Xcode can reject generic scheme destinations when no simulator runtime
    # is installed. A device build needs only the installed iPhoneOS SDK.
    xcodebuild "${args[@]}" "${deviceSDK[@]}" CODE_SIGNING_ALLOWED=NO build
    xcrun vtool -show-build "$product/OstadixDesktop" | grep -E 'platform IOS$'
    xcrun nm -gj "$product/OstadixDesktop" | grep -x _ostadix_run
    /usr/libexec/PlistBuddy -c 'Print :UIApplicationSceneManifest:UISceneConfigurations:UIWindowSceneSessionRoleExternalDisplayNonInteractive:0:UISceneDelegateClassName' "$product/Info.plist"
    exit
fi
open_project() {
    printf '%s\n' "$1" "In Xcode choose the app target → Signing & Capabilities → Team." \
      "Then run Install.command again with the iPhone connected."
    open "$project"
    exit 10
}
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
    link=d.get('connectionProperties',{})
    if link.get('pairingState') != 'paired' or link.get('tunnelState') == 'unavailable': continue
    if d.get('deviceProperties',{}).get('developerModeStatus') == 'disabled': continue
    if hw.get('udid') and d.get('identifier'): candidates.append((hw['udid'],d['identifier']))
if len(candidates)==1: print(*candidates[0])
PY
)
if [[ -z "$device" ]]; then open_project "Connect and trust one unlocked iPhone 16 Pro with Developer Mode enabled."; fi
read -r udid cid <<<"$device"
if [[ "${1:-}" == --verify || "${1:-}" == --relaunch ]]; then
    bundle=${PRODUCT_BUNDLE_IDENTIFIER:-com.leeostadi.ostadix.desktop}
    if [[ -f "$product/Info.plist" ]]; then
        bundle=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$product/Info.plist")
    fi
else
    # Never guess between signing teams. Xcode handles sign-in and initial provisioning.
    team="${DEVELOPMENT_TEAM:-}"
    if [[ -z "$team" ]]; then
        # Prefer the team explicitly selected for this target in Xcode.
        team=$(xcodebuild "${args[@]}" "${deviceSDK[@]}" -showBuildSettings | \
            awk '$1=="DEVELOPMENT_TEAM" && $2=="=" {print $3}' | sort -u) || team=
    fi
    if [[ -z "$team" ]]; then
        team=$(security find-identity -v -p codesigning | sed -nE 's/.*"Apple Development: .* \(([A-Z0-9]{10})\)".*/\1/p' | sort -u) || team=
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
    dest=(-scheme OstadixDesktop -derivedDataPath "$derived")
    if xcodebuild "${args[@]}" -scheme OstadixDesktop -showdestinations 2>&1 | grep -E 'error:iOS [0-9.]+ is not installed' >/dev/null; then
        dest=("${deviceSDK[@]}")
    fi
    if ! xcodebuild "${args[@]}" "${dest[@]}" -destination "platform=iOS,id=$udid" \
        -allowProvisioningUpdates -allowProvisioningDeviceRegistration DEVELOPMENT_TEAM="$team" build; then
        echo "Check Xcode diagnostics above. You can also select your team and run directly in Xcode."
        open "$project"
        exit 5
    fi
    codesign --verify --strict "$product"
    bundle=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$product/Info.plist")
    xcrun devicectl device install app --device "$cid" "$product"
fi
check=$(uuidgen)
launch=(--device "$cid" --environment-variables "{\"OSTADIX_CHECK_ID\":\"$check\",\"OSTADIX_SHOW_DEMO\":\"${OSTADIX_SHOW_DEMO:-0}\"}")
if [[ "${1:-}" == --relaunch ]]; then launch+=(--terminate-existing); fi
if ! xcrun devicectl device process launch "${launch[@]}" "$bundle"; then
    echo "Launch failed. Unlock the phone. For an untrusted developer, check your own Apple Account"
    echo "in Settings → General → VPN & Device Management. Retry with bash Install.command --verify."
    exit 8
fi
for delay in 1 2 3 4 5 6; do
    sleep "$delay"
    if xcrun devicectl device copy from --device "$cid" --domain-type appDataContainer \
        --domain-identifier "$bundle" --source "tmp/ostadix-$check.txt" \
        --destination "$temp/check.txt" --timeout 6 >"$temp/check.log" 2>&1 && [[ -s "$temp/check.txt" ]]; then
        cat "$temp/check.txt"
        echo
        grep -Fxq '8 of 8 local checks passed.' "$temp/check.txt" || exit 6
        echo 'Device checks passed. Connect a USB-C display and a keyboard.'
        exit 0
    fi
done
echo 'The app launched, but no fresh check report was available. On the phone use ••• → Run offline checks.'
exit 7
