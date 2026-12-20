#!/usr/bin/env bash
#
# Build SharCore.xcframework for Apple platforms (iOS, iOS Simulator, macOS).
#
# Usage:
#   ./scripts/build-apple.sh                              # universal release build (iOS + iOS Sim + macOS arm64/x86_64)
#   SHAR_CORE_TARGETS=ios ./scripts/build-apple.sh        # fast dev build (iOS + iOS Sim + macOS arm64)
#   SHAR_CORE_ZIP=1 ./scripts/build-apple.sh              # also package SharCore.xcframework.zip + sha256 checksum
#
# Configurable environment variables:
#   SHAR_CORE_OUTPUT      Output path for SharCore.xcframework (default: ./dist/SharCore.xcframework)
#   SHAR_CORE_BUNDLE_ID   CFBundleIdentifier inside framework Info.plist (default: dev.imanov.SharCore)
#   SHAR_CORE_IOS_MIN     Minimum iOS version (default: 17.0)
#   SHAR_CORE_MACOS_MIN   Minimum macOS version (default: 15.0)
#   SHAR_CORE_TARGETS     "all" (default) or "ios"
#   SHAR_CORE_ZIP         Set to "1" to also produce <output>.zip and <output>.zip.sha256
#
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$PWD"
STAGE="${SHAR_CORE_STAGE:-$ROOT/build/apple-stage}"
DEST="${SHAR_CORE_OUTPUT:-$ROOT/dist/SharCore.xcframework}"
BUNDLE_ID="${SHAR_CORE_BUNDLE_ID:-dev.imanov.SharCore}"
MODE="${SHAR_CORE_TARGETS:-all}"
IOS_MIN="${SHAR_CORE_IOS_MIN:-17.0}"
MACOS_MIN="${SHAR_CORE_MACOS_MIN:-15.0}"

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
export IPHONEOS_DEPLOYMENT_TARGET="$IOS_MIN"
export MACOSX_DEPLOYMENT_TARGET="$MACOS_MIN"

CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_HOME_DIR="${RUSTUP_HOME:-$HOME/.rustup}"
REMAP_FLAGS="--remap-path-prefix=$ROOT=/src --remap-path-prefix=$HOME=/usr --remap-path-prefix=$CARGO_HOME_DIR=/cargo --remap-path-prefix=$RUSTUP_HOME_DIR=/rustup"
export CARGO_TARGET_AARCH64_APPLE_IOS_RUSTFLAGS="$REMAP_FLAGS --cfg aes_armv8 --cfg polyval_armv8 -C target-cpu=apple-a12"
export CARGO_TARGET_AARCH64_APPLE_IOS_SIM_RUSTFLAGS="$REMAP_FLAGS --cfg aes_armv8 --cfg polyval_armv8 -C target-cpu=apple-m1"
export CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS="$REMAP_FLAGS --cfg aes_armv8 --cfg polyval_armv8 -C target-cpu=apple-m1"
export CARGO_TARGET_X86_64_APPLE_DARWIN_RUSTFLAGS="$REMAP_FLAGS"
unset RUSTFLAGS
export CFLAGS="-ffile-prefix-map=$ROOT=/src -ffile-prefix-map=$HOME=/usr"
export CXXFLAGS="-ffile-prefix-map=$ROOT=/src -ffile-prefix-map=$HOME=/usr"

command -v cargo >/dev/null || { echo "error: cargo not found (install rustup)" >&2; exit 1; }
command -v cmake >/dev/null || { echo "error: cmake not found (required by boring-sys)" >&2; exit 1; }

VERSION="$(python3 -c 'import pathlib, re; m = re.search(r"^version\s*=\s*\"([^\"]+)\"", pathlib.Path("Cargo.toml").read_text(), re.M); print(m.group(1) if m else "0.1.0")')"

rm -rf "$STAGE"
mkdir -p "$STAGE/headers"

cat > "$STAGE/headers/SharCore.h" <<'EOF'
#ifndef SHAR_CORE_H
#define SHAR_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef bool (*sc_protector_fn)(int fd, void *ctx);

typedef struct ScPacketEndpoint ScPacketEndpoint;

typedef enum ScPacketStatus {
    SC_PACKET_OK = 0,
    SC_PACKET_EMPTY = 1,
    SC_PACKET_FULL = 2,
    SC_PACKET_CLOSED = 3,
    SC_PACKET_INVALID = 4,
    SC_PACKET_TOO_LARGE = 5,
    SC_PACKET_BUFFER_TOO_SMALL = 6
} ScPacketStatus;

char *sc_engine_invoke(const char *request_json);
void sc_engine_free_str(char *ptr);
void sc_engine_register_protector(sc_protector_fn cb, void *ctx);
void sc_engine_set_dns(const char *endpoint);
void sc_engine_reset_dns(void);

bool sc_engine_start_with_packets(
    const char *config_json,
    size_t config_len,
    const char *tun_tag,
    size_t max_packets,
    size_t max_bytes,
    ScPacketEndpoint **out_endpoint,
    char **out_error
);
void sc_engine_stop(void);

int32_t sc_packet_send(
    const ScPacketEndpoint *endpoint,
    const uint8_t *packet,
    size_t len
);
int32_t sc_packet_recv(
    const ScPacketEndpoint *endpoint,
    uint8_t *buffer,
    size_t capacity,
    size_t *out_len,
    uint32_t timeout_ms
);
uint64_t sc_packet_output_dropped(const ScPacketEndpoint *endpoint);
void sc_packet_close(const ScPacketEndpoint *endpoint);
void sc_packet_free(ScPacketEndpoint *endpoint);

#ifdef __cplusplus
}
#endif

#endif /* SHAR_CORE_H */
EOF

cat > "$STAGE/headers/module.modulemap" <<'EOF'
framework module SharCore {
  umbrella header "SharCore.h"
  export *
  module * { export * }
}
EOF

make_framework() {
  local slice_dir="$1"
  local lib_path="$2"
  local fw="$slice_dir/SharCore.framework"
  mkdir -p "$fw/Headers" "$fw/Modules"
  cp "$STAGE/headers/SharCore.h" "$fw/Headers/SharCore.h"
  cp "$STAGE/headers/module.modulemap" "$fw/Modules/module.modulemap"
  cp "$lib_path" "$fw/SharCore"
  xcrun strip -S "$fw/SharCore"
  cat > "$fw/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key>
  <string>SharCore</string>
  <key>CFBundleIdentifier</key>
  <string>${BUNDLE_ID}</string>
  <key>CFBundleName</key>
  <string>SharCore</string>
  <key>CFBundlePackageType</key>
  <string>FMWK</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleVersion</key>
  <string>1</string>
</dict>
</plist>
PLIST
}

echo "▶ cargo build (aarch64-apple-ios)"
cargo build --release -p sc-ffi --target aarch64-apple-ios

echo "▶ cargo build (aarch64-apple-ios-sim)"
cargo build --release -p sc-ffi --target aarch64-apple-ios-sim

make_framework "$STAGE/ios-arm64" "$ROOT/target/aarch64-apple-ios/release/libsharcore.a"
make_framework "$STAGE/ios-sim" "$ROOT/target/aarch64-apple-ios-sim/release/libsharcore.a"

XC_ARGS=(
  -framework "$STAGE/ios-arm64/SharCore.framework"
  -framework "$STAGE/ios-sim/SharCore.framework"
)

if [[ "$MODE" == "all" ]]; then
  echo "▶ cargo build (aarch64-apple-darwin)"
  cargo build --release -p sc-ffi --target aarch64-apple-darwin
  echo "▶ cargo build (x86_64-apple-darwin)"
  cargo build --release -p sc-ffi --target x86_64-apple-darwin
  mkdir -p "$STAGE/macos-uni"
  lipo -create \
    "$ROOT/target/aarch64-apple-darwin/release/libsharcore.a" \
    "$ROOT/target/x86_64-apple-darwin/release/libsharcore.a" \
    -output "$STAGE/macos-uni/libsharcore.a"
  make_framework "$STAGE/macos" "$STAGE/macos-uni/libsharcore.a"
  XC_ARGS+=(-framework "$STAGE/macos/SharCore.framework")
else
  echo "▶ cargo build (aarch64-apple-darwin)"
  cargo build --release -p sc-ffi --target aarch64-apple-darwin
  make_framework "$STAGE/macos" "$ROOT/target/aarch64-apple-darwin/release/libsharcore.a"
  XC_ARGS+=(-framework "$STAGE/macos/SharCore.framework")
fi

# Verify host filesystem paths did not leak into the device binary.
LEAKED_PATHS="$(strings -a "$STAGE/ios-arm64/SharCore.framework/SharCore" | grep -F -e "$HOME/" -e "$ROOT" | sort -u || true)"
if [[ -n "$LEAKED_PATHS" ]]; then
  echo "error: build machine paths leaked into ios-arm64 slice:" >&2
  printf '%s\n' "$LEAKED_PATHS" | head -5 | sed 's/^/  /' >&2
  exit 1
fi

rm -rf "$DEST"
mkdir -p "$(dirname "$DEST")"
xcodebuild -create-xcframework "${XC_ARGS[@]}" -output "$DEST"
echo "▶ Built $DEST (bundle_id=$BUNDLE_ID, version=$VERSION)"

if [[ "${SHAR_CORE_ZIP:-0}" == "1" ]]; then
  ZIP_PATH="${DEST}.zip"
  rm -f "$ZIP_PATH" "${ZIP_PATH}.sha256"
  ditto -c -k --sequesterRsrc --keepParent "$DEST" "$ZIP_PATH"
  if command -v swift >/dev/null; then
    CHECKSUM="$(swift package compute-checksum "$ZIP_PATH")"
  else
    CHECKSUM="$(shasum -a 256 "$ZIP_PATH" | awk '{print $1}')"
  fi
  printf '%s  %s\n' "$CHECKSUM" "$(basename "$ZIP_PATH")" > "${ZIP_PATH}.sha256"
  echo "▶ Packaged $ZIP_PATH (sha256: $CHECKSUM)"
fi
