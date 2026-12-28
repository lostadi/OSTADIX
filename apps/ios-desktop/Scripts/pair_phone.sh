#!/bin/bash
# On the signing Mac after installation. Accepts one private bundle via stdin.
# --status instead launches with a fresh status request and no new pairing.
set -euo pipefail
umask 077
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
xcrun devicectl list devices --timeout 8 --json-output "$temp/dev.json" >/dev/null
cid=$(python3 - "$temp/dev.json" <<'PY'
import sys,json
ds = [d["identifier"] for d in json.load(open(sys.argv[1]))["result"]["devices"]
      if d["hardwareProperties"].get("productType")=="iPhone17,1"
      and d["connectionProperties"].get("pairingState")=="paired"
      and d["connectionProperties"].get("tunnelState")=="connected"]
if len(ds)!=1: raise SystemExit("Connect one paired, unlocked iPhone 16 Pro.")
print(ds[0])
PY
)
id=$(uuidgen)
bundle="${PRODUCT_BUNDLE_IDENTIFIER:-com.leeostadi.ostadix.desktop}"
scope=(--device "$cid" --domain-type appDataContainer --domain-identifier "$bundle")
if [[ "${1:-}" == --status ]]; then
    var=OSTADIX_NET_ID
else
    var=OSTADIX_PAIR_ID
    file="pair-$id.json"
    cat > "$temp/$file"
    test -s "$temp/$file"
    xcrun devicectl device copy to "${scope[@]}" --source "$temp/$file" --destination "tmp/$file" --timeout 12 >/dev/null
    rm -f "$temp/$file"
fi
xcrun devicectl device process launch --timeout 12 --device "$cid" --terminate-existing \
    --environment-variables "{\"$var\":\"$id\"}" "$bundle" >/dev/null
for i in 1 2 3 4 5; do
    sleep 1
    if xcrun devicectl device copy from "${scope[@]}" --source "tmp/net-$id.txt" \
        --destination "$temp/read-$i" --timeout 5 >/dev/null 2>&1; then
        cat "$temp/read-$i"; echo
        if grep -q '^Online' "$temp/read-$i"; then exit 0; fi
    fi
done
echo "No online status yet. Check the Mesh worker panel."
exit 3
