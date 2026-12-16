#!/usr/bin/env bash
# Retrieve an archived reference image only. Never install any package.
# Requires bash, coreutils, awk, grep, curl, gpgv, ubuntu-keyring, xz-utils,
# dpkg and tar. Run as a regular user. The destination must be a new directory.
set -euo pipefail
export LC_ALL=C
umask 077
if [[ $# != 1 ]]; then
    echo "Usage: bash $0 NEW_DIRECTORY" >&2
    exit 2
fi
mkdir -- "$1"
cd -- "$1"

archive=https://snapshot.ubuntu.com/ubuntu/20261020T160000Z
suite="$archive/dists/resolute-updates"
release=7.0.0-38-generic
pkg=linux-image-$release
version=7.0.0-38.38
deb="${pkg}_${version}_amd64.deb"
pool=pool/main/l/linux-signed/$deb
key=/usr/share/keyrings/ubuntu-archive-keyring.gpg
get() {
    curl --proto '=https' --proto-redir '=https' --fail --silent --show-error \
        --location --retry 2 --connect-timeout 15 --max-time 180 -o "$2" "$1"
}
verify() {
    printf '%s  %s\n' "$1" "$2" | sha256sum -c -
}

get "$suite/InRelease" InRelease
verify 1fca50cbd1de13dffa1e3a67c6aa9f252bd48fd74158a639bdb61aa8d3cbeb74 InRelease
gpgv --keyring "$key" --status-fd=1 InRelease > signature.txt
grep -F '[GNUPG:] VALIDSIG F6ECB3762474EDA9D21B7022871920D1991BC93C ' signature.txt
grep -Fx 'Suite: resolute-updates' InRelease
get "$suite/main/binary-amd64/Packages.xz" Packages.xz
for path in Packages.xz Packages; do
    if [[ $path == Packages ]]; then xz -dc Packages.xz > Packages; fi
    digest=$(awk -v file="main/binary-amd64/$path" \
        'length($1)==64 && $3==file {print $1}' InRelease)
    verify "$digest" "$path"
done

awk -v RS='' -v FS='\n' -v package="$pkg" -v version="$version" '
  $1=="Package: " package {
    arch=ver=0
    for(i=2; i<=NF; i++) {
      if ($i=="Architecture: amd64") arch=1
      if ($i=="Version: " version) ver=1
    }
    if(arch && ver) {print; hits++}
  }
  END {if(hits!=1) exit 1}' Packages > package.txt
grep -Fx "Filename: $pool" package.txt
get "$archive/$pool" "$deb"
verify "$(awk '/^SHA256: / {print $2}' package.txt)" "$deb"
verify f268d635efaa2e19a18e12813ffdbc2e32db2390cf67d4416abd59292975e7aa "$deb"
dpkg-deb --fsys-tarfile "$deb" | tar -xOf - "./boot/vmlinuz-$release" > image.tmp
verify 9f55ef7253055a9cf68f8a04323c93dead2fca617386d842fbde9ca7b178b27e image.tmp
mv image.tmp "vmlinuz-$release"
sha256sum InRelease Packages.xz Packages "$deb" "vmlinuz-$release" | tee SHA256SUMS
