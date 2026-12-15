#!/bin/bash
# SwiftPM can embed the build machine's Swift runtime directories.
# Keep /usr/lib/swift, bundle-relative paths and unrelated rpaths.
set -euo pipefail
binary=$1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# install_name_tool requires the deleted path in every slice it edits.
# Drop linker signatures before editing. The bundle is signed after vtool.
archs=$(lipo -archs "$binary")
for arch in $archs; do
    slice="$tmp/$arch"
    lipo "$binary" -thin "$arch" -output "$slice"
    codesign --remove-signature "$slice"
    otool -l "$slice" |
        sed -En 's|^[[:space:]]+path (/.+/usr/lib/swift(-[0-9.]+)?/macosx/?) \(offset [0-9]+\)$|\1|p' |
        while IFS= read -r path; do
            install_name_tool -delete_rpath "$path" "$slice"
        done
done
lipo -create "$tmp"/* -output "$binary"
