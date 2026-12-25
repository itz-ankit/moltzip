#!/bin/bash
# Builds MoltZip for Apple Silicon and Intel, on a Mac:
#   packaging/mac/build.sh
# Result: target/mac/MoltZip-<version>-mac.zip with the app, the command-line
# program and the self test. The app is signed ad hoc, not notarized.
set -euo pipefail
cd "$(dirname "$0")/../.."
export MACOSX_DEPLOYMENT_TARGET=11.0

version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)"
out=target/mac
dir="$out/MoltZip-mac"
app="$dir/MoltZip.app"
rm -rf "$out"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$out/icon.iconset"

for t in aarch64-apple-darwin x86_64-apple-darwin; do
    rustup target add "$t"
    cargo build --release --locked -p moltzip -p moltzip-gui --target "$t"
done
universal() {
    lipo -create -output "$2" "target/aarch64-apple-darwin/release/$1" "target/x86_64-apple-darwin/release/$1"
}
universal MoltZipApp "$app/Contents/MacOS/MoltZip"
universal moltzip "$dir/moltzip"

for size in 16 32 128 256 512; do
    sips -z $size $size crates/gui/assets/icon.png --out "$out/icon.iconset/icon_${size}x${size}.png" >/dev/null
    sips -z $((size * 2)) $((size * 2)) crates/gui/assets/icon.png --out "$out/icon.iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns -o "$app/Contents/Resources/MoltZip.icns" "$out/icon.iconset"
sed "s/@VERSION@/$version/" packaging/mac/Info.plist > "$app/Contents/Info.plist"
plutil -lint "$app/Contents/Info.plist"

codesign --force --sign - "$dir/moltzip"
codesign --force --sign - "$app"
codesign --verify --strict --verbose=2 "$app"

cp packaging/mac/*.command release/src/Licences.txt "$dir/"
sed "s/@VERSION@/$version/" "packaging/mac/Read me first.txt" > "$dir/Read me first.txt"
chmod +x "$dir"/*.command
ditto -c -k --keepParent "$dir" "$out/MoltZip-$version-mac.zip"
ls -l "$out"
