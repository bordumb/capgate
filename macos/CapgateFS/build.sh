#!/usr/bin/env bash
set -euo pipefail

# Build, sign, install, and register CapgateFS.app (macOS 27+ FSKit v3 extension).
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
INSTALL_DIR="${CAPGATE_FS_INSTALL_DIR:-$HOME/Applications}"
APP_BUNDLE="$INSTALL_DIR/CapgateFS.app"
EXT_BUNDLE="$APP_BUNDLE/Contents/Extensions/CapgateFS.appex"

SDK_PATH="$(xcrun --show-sdk-path)"
ARCH="$(uname -m)"
TARGET="${ARCH}-apple-macos27.0"

if [[ -n "${CAPGATE_CODESIGN_IDENTITY:-}" ]]; then
    SIGN_ID="$CAPGATE_CODESIGN_IDENTITY"
else
    SIGN_ID="$(security find-identity -v -p codesigning 2>/dev/null | awk -F'"' '/Apple Development:/{print $2; exit}' || true)"
    if [[ -z "$SIGN_ID" ]]; then
        SIGN_ID="-"
    fi
fi

mkdir -p "$APP_BUNDLE/Contents/MacOS"
mkdir -p "$EXT_BUNDLE/Contents/MacOS"

cp "$SCRIPT_DIR/Info.plist" "$APP_BUNDLE/Contents/Info.plist"
cp "$SCRIPT_DIR/ExtensionInfo.plist" "$EXT_BUNDLE/Contents/Info.plist"

xcrun swiftc \
    -O \
    -sdk "$SDK_PATH" \
    -target "$TARGET" \
    -parse-as-library \
    -framework AppKit \
    -framework FSKit \
    "$SCRIPT_DIR/Sources/HostAppMain.swift" \
    -o "$APP_BUNDLE/Contents/MacOS/CapgateFS"

xcrun swiftc \
    -O \
    -sdk "$SDK_PATH" \
    -target "$TARGET" \
    -parse-as-library \
    -Xlinker -e -Xlinker _EXExtensionMain \
    -framework Foundation \
    -framework FSKit \
    -framework ExtensionFoundation \
    "$SCRIPT_DIR/Sources/CglkClient.swift" \
    "$SCRIPT_DIR/Sources/CapgateFSExtension.swift" \
    -o "$EXT_BUNDLE/Contents/MacOS/CapgateFS"

codesign --force --sign "$SIGN_ID" --entitlements "$SCRIPT_DIR/entitlements.plist" "$EXT_BUNDLE"
codesign --force --sign "$SIGN_ID" "$APP_BUNDLE"

LSREGISTER="/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
if [[ -x "$LSREGISTER" ]]; then
    "$LSREGISTER" -f "$APP_BUNDLE"
fi
pluginkit -a "$EXT_BUNDLE" 2>/dev/null || true

echo "Installed: $APP_BUNDLE (signed with: $SIGN_ID)"
pluginkit -m -v -i dev.capgate.fs 2>/dev/null || true
