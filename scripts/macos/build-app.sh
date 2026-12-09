#!/bin/sh
# Build dist/Argus.app from a compiled argus binary and ad-hoc sign it.
# Usage: scripts/macos/build-app.sh [path-to-argus-binary] [path-to-helper-binary]
# Default binary: target/debug/argus (build it first with forge, see
# scripts/macos/README.md). Release builds work the same way.
# The helper defaults to target/debug/argus-helper (or $HELPER) and is
# bundled when present; an explicit second argument that is missing is
# an error, a missing default only warns. See README-helper.md.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
BIN=${1:-"$ROOT/target/debug/argus"}
HELPER=${2:-${HELPER:-"$ROOT/target/debug/argus-helper"}}
APP="$ROOT/dist/Argus.app"
CONTENTS="$APP/Contents"

if [ ! -x "$BIN" ]; then
    echo "error: binary not found or not executable: $BIN" >&2
    echo "build it first: export PATH=\"\$HOME/.forge/bin:\$PATH\" && forge build -p argus --bin argus" >&2
    exit 1
fi

if [ -n "${2:-}" ] && [ ! -x "$HELPER" ]; then
    echo "error: helper binary not found or not executable: $HELPER" >&2
    echo "build it first: export PATH=\"\$HOME/.forge/bin:\$PATH\" && forge build -p argus-privileged --bin argus-helper" >&2
    exit 1
fi

rm -rf "$APP"
mkdir -p "$CONTENTS/MacOS" "$CONTENTS/Resources"
cp "$BIN" "$CONTENTS/MacOS/Argus"
cp "$ROOT/scripts/macos/Info.plist" "$CONTENTS/Info.plist"

if [ -x "$HELPER" ]; then
    mkdir -p "$CONTENTS/Library/LaunchDaemons"
    cp "$HELPER" "$CONTENTS/MacOS/argus-helper"
    cp "$ROOT/scripts/macos/dev.argus.taskmanager.helper.plist" \
        "$CONTENTS/Library/LaunchDaemons/dev.argus.taskmanager.helper.plist"
else
    echo "warning: helper not found at $HELPER; building without the privileged helper" >&2
fi

# Ad-hoc signing: enough for local runs on this Mac. Distribution needs a
# Developer ID certificate plus notarization (paid Apple Developer account).
codesign --force --deep --sign - "$APP"
codesign --verify --verbose "$APP"
echo "built: $APP"
