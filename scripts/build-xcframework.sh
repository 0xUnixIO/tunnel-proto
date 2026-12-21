#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="$ROOT_DIR/dist"
BUILD_DIR="$ROOT_DIR/target"

echo "Building tunnel-proto (ffi) for macOS (arm64 + x86_64)..."
cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --release --features ffi --target aarch64-apple-darwin
cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --release --features ffi --target x86_64-apple-darwin

echo "Building tunnel-proto (ffi) for iOS (device arm64 + simulator arm64)..."
cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --release --features ffi --target aarch64-apple-ios
cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --release --target aarch64-apple-ios-sim

MAC_UNIVERSAL_DIR="$BUILD_DIR/universal-macos/release"
mkdir -p "$MAC_UNIVERSAL_DIR"
lipo -create \
  "$BUILD_DIR/aarch64-apple-darwin/release/libtunnel_proto.a" \
  "$BUILD_DIR/x86_64-apple-darwin/release/libtunnel_proto.a" \
  -output "$MAC_UNIVERSAL_DIR/libtunnel_proto.a"

HEADERS_DIR="$BUILD_DIR/xcframework-headers"
rm -rf "$HEADERS_DIR"
mkdir -p "$HEADERS_DIR"
cp "$ROOT_DIR/include/tunnel_proto.h" "$HEADERS_DIR/tunnel_proto.h"
cat > "$HEADERS_DIR/module.modulemap" << 'EOF'
module TunnelProto {
    header "tunnel_proto.h"
    export *
}
EOF

rm -rf "$OUT_DIR/TunnelProto.xcframework" "$OUT_DIR/TunnelProto.xcframework.zip"
mkdir -p "$OUT_DIR"

xcodebuild -create-xcframework \
  -library "$MAC_UNIVERSAL_DIR/libtunnel_proto.a" -headers "$HEADERS_DIR" \
  -library "$BUILD_DIR/aarch64-apple-ios/release/libtunnel_proto.a" -headers "$HEADERS_DIR" \
  -library "$BUILD_DIR/aarch64-apple-ios-sim/release/libtunnel_proto.a" -headers "$HEADERS_DIR" \
  -output "$OUT_DIR/TunnelProto.xcframework"

(cd "$OUT_DIR" && zip -qry TunnelProto.xcframework.zip TunnelProto.xcframework)
echo "Done: $OUT_DIR/TunnelProto.xcframework.zip"
shasum -a 256 "$OUT_DIR/TunnelProto.xcframework.zip"
