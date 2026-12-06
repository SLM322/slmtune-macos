#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${1:-4.1}"
DIST="$ROOT/dist"
STAGE="$(mktemp -d "$DIST/dmg.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
cp -R "$DIST/SLMtune.app" "$STAGE/"
ln -s /Applications "$STAGE/Applications"

# hdiutil create -srcfolder can fail when the hosted runner cannot attach a staging volume.
# makehybrid writes an HFS+ image directly, with no staging volume to mount.
IMAGE="$DIST/SLMtune-staging.iso"
trap 'rm -rf "$STAGE"; rm -f "$IMAGE"' EXIT
hdiutil makehybrid -hfs -hfs-volume-name "SLMtune $VERSION" -ov -o "$IMAGE" "$STAGE"
hdiutil convert "$IMAGE" -format UDZO -ov -o "$DIST/SLMtune.dmg"
hdiutil verify "$DIST/SLMtune.dmg"
shasum -a 256 "$DIST/SLMtune.dmg"
