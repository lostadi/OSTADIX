#!/bin/sh
set -eu
offline=0
if [ "${1:-}" = --offline-runtime ]; then offline=1; shift; fi
[ "$#" = 0 ] || { echo "Usage: $0 [--offline-runtime]" >&2; exit 2; }
cd "$(dirname "$0")/.."
python3 Scripts/generate_project.py --check
swiftc -frontend -parse -swift-version 5 Desktop/*.swift
cd Engine
cargo test -j 2 --locked --lib
cargo build -j 2 --locked --lib
cd ..
case "$(uname)" in
  Darwin) set -- -framework Security -framework SystemConfiguration -framework CoreFoundation -liconv ;;
  Linux) set -- -lm -ldl -lpthread ;;
esac
cc -std=c17 -Wall -Wextra Tests/Bridge.c Engine/target/debug/libostadix_phone.a "$@" -o Engine/target/test-bridge
swiftc -swift-version 5 -import-objc-header Desktop/Bridge.h Desktop/Workspace.swift Tests/Session.swift \
    Engine/target/debug/libostadix_phone.a "$@" -o Engine/target/test-session
if [ "$offline" = 1 ]; then
  command -v sandbox-exec >/dev/null || { echo 'This check requires macOS sandbox-exec.' >&2; exit 2; }
  sandbox-exec -p '(version 1)(allow default)(deny network*)(deny process-fork)' Engine/target/test-bridge
  exec sandbox-exec -p '(version 1)(allow default)(deny network*)(deny process-fork)' Engine/target/test-session
fi
Engine/target/test-bridge
exec Engine/target/test-session
