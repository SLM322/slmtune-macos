#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${1:-4.1}"
DIST="$ROOT/dist"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
ditto "$DIST/SLMtune.app" "$STAGE/SLMtune.app"
ln -s /Applications "$STAGE/Applications"
touch "$STAGE/.metadata_never_index"

DMG="$DIST/SLMtune.dmg"
for attempt in 1 2 3; do
  if hdiutil create -volname "SLMtune $VERSION" -fs HFS+ -srcfolder "$STAGE" -ov -format UDZO "$DMG" &&
     hdiutil verify "$DMG"; then
    shasum -a 256 "$DMG"
    exit 0
  fi
  rm -f "$DMG"
  if [ "$attempt" -lt 3 ]; then sleep 5; fi
done

echo "::warning::The runner could not create the DMG. Packaging the signed app as a ZIP."
ZIP="$DIST/SLMtune-macOS.zip"
ditto -c -k --sequesterRsrc --keepParent "$DIST/SLMtune.app" "$ZIP"
unzip -tq "$ZIP"
shasum -a 256 "$ZIP"
