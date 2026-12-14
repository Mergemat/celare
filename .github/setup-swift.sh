#!/bin/bash
# Use the same signed Swift.org toolchain for CI and releases without
# changing the runner's default Xcode or installing a system-wide package.
set -euo pipefail
version=$(cat .swift-version)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
release="swift-$version-RELEASE"
package="$RUNNER_TEMP/swift.pkg"
target="$RUNNER_TEMP/$release"
curl --fail --location --retry 3 --output "$package" \
    "https://download.swift.org/swift-$version-release/xcode/$release/$release-osx.pkg"
signature=$(pkgutil --check-signature "$package")
grep -F 'Developer ID Installer: Swift Open Source (V9AUD2URP3)' <<< "$signature"
pkgutil --expand-full "$package" "$target"
rm "$package"

bin="$target/$release-osx-package.pkg/Payload/usr/bin"
"$bin/swift" --version | grep -F "Swift version $version "
echo "$bin" >> "$GITHUB_PATH"
echo "SWIFT_EXEC=$bin/swiftc" >> "$GITHUB_ENV"

# Swift.org also ships clang. Keep cgo on the runner's Xcode compiler
# and give both toolchains the same macOS SDK.
{
    echo "SDKROOT=$(xcrun --sdk macosx --show-sdk-path)"
    echo "CC=$(xcrun --sdk macosx --find clang)"
    echo "CXX=$(xcrun --sdk macosx --find clang++)"
} >> "$GITHUB_ENV"
