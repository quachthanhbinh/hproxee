#!/bin/bash
# Builds release/hproxee-<version>-macos.dmg, for Apple Silicon and Intel. Runs on a Mac.
# The app is signed "ad hoc": without an Apple certificate, macOS warns when it is first opened.
# To sign it with a Developer ID certificate, set SIGN_IDENTITY to its name.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(sed -n 's/^version = "\([0-9.]*\)"$/\1/p' Cargo.toml | head -1)
export MACOSX_DEPLOYMENT_TARGET=11.0
work=target/dmg
app=$work/image/hproxee.app
rm -rf "$work"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$work/hproxee.iconset" release

# Compiled code records source paths: keep this Mac's user name out of them.
export RUSTFLAGS="--remap-path-prefix=$HOME=home --remap-path-prefix=$PWD=hproxee"
targets=(aarch64-apple-darwin x86_64-apple-darwin)
for t in "${targets[@]}"; do cargo build --release --locked --target "$t"; done
for bin in hproxee hproxee-cli; do
    lipo -create -output "$app/Contents/MacOS/$bin" \
        "target/${targets[0]}/release/$bin" "target/${targets[1]}/release/$bin"
done

for size in 16 32 128 256; do
    icon=assets/msix/Square44x44Logo.targetsize-256.png
    sips -z $size $size $icon --out "$work/hproxee.iconset/icon_${size}x$size.png" >/dev/null
    [ $size = 256 ] || sips -z $((size * 2)) $((size * 2)) $icon \
        --out "$work/hproxee.iconset/icon_${size}x$size@2x.png" >/dev/null
done
iconutil -c icns -o "$app/Contents/Resources/hproxee.icns" "$work/hproxee.iconset"

cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>io.github.huynhhh.hproxee</string>
  <key>CFBundleName</key><string>hproxee</string>
  <key>CFBundleExecutable</key><string>hproxee</string>
  <key>CFBundleIconFile</key><string>hproxee</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$version</string>
  <key>CFBundleVersion</key><string>$version</string>
  <key>LSMinimumSystemVersion</key><string>$MACOSX_DEPLOYMENT_TARGET</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSLocalNetworkUsageDescription</key>
  <string>Connections of other programs to devices on your network pass through hproxee.</string>
</dict>
</plist>
PLIST

cp LICENSE "$app/Contents/Resources/LICENSE.txt"
if command -v pwsh >/dev/null; then
    pwsh -NoProfile -File installer/licenses.ps1 -Platform "${targets[0]}" \
        -OutFile "$PWD/$app/Contents/Resources/THIRD-PARTY-LICENSES.txt"
elif [ -n "${CI:-}" ]; then
    echo "PowerShell is needed to collect the licenses" >&2; exit 1
else
    echo "warning: no PowerShell, so the licenses are missing; do not publish this build" >&2
fi

codesign --force --options runtime --sign "${SIGN_IDENTITY:--}" "$app/Contents/MacOS/hproxee-cli"
codesign --force --options runtime --sign "${SIGN_IDENTITY:--}" "$app"
codesign --verify --strict "$app"
ln -s /Applications "$work/image/Applications"
image=release/hproxee-$version-macos.dmg
# "hdiutil create -srcfolder" does all this in one go, but fails when a virus scanner is looking
# into the new disk at the wrong moment. Here the disk is closed regardless.
size=$(($(du -sm "$work/image" | cut -f1) + 20))
hdiutil create -quiet -ov -size ${size}m -fs HFS+ -volname hproxee "$work/new.dmg"
mkdir "$work/disk"
hdiutil attach -quiet -nobrowse -mountpoint "$work/disk" "$work/new.dmg"
ditto "$work/image" "$work/disk" || { hdiutil detach -quiet -force "$work/disk"; exit 1; }
sync
hdiutil detach -quiet -force "$work/disk"
hdiutil convert -quiet -ov "$work/new.dmg" -format UDZO -o "$image"
hdiutil verify -quiet "$image"
echo "$image"
