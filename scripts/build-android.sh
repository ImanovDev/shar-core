#!/usr/bin/env bash
#
# Build SharCore.aar for Android (arm64-v8a, armeabi-v7a, optional x86_64)
# with 16 KB ELF page alignment (Android 15+ / Google Play compliant).
#
# Usage:
#   ./scripts/build-android.sh                                   # arm64-v8a + armeabi-v7a
#   SHAR_CORE_ABIS=all ./scripts/build-android.sh                # arm64-v8a + armeabi-v7a + x86_64
#   SHAR_CORE_ABIS=arm64-v8a ./scripts/build-android.sh          # fast single-ABI build
#
# Configurable environment variables:
#   ANDROID_NDK_HOME        Path to Android NDK (auto-detected from ANDROID_HOME/ndk/* if unset)
#   ANDROID_HOME            Path to Android SDK (default: ~/Library/Android/sdk or ~/Android/Sdk)
#   SHAR_CORE_OUTPUT        Output path for SharCore.aar (default: ./dist/SharCore.aar)
#   SHAR_CORE_ABIS          Comma-separated ABIs or "all" (default: arm64-v8a,armeabi-v7a)
#   SHAR_CORE_ANDROID_API   Minimum Android API level (default: 24)
#
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$PWD"
STAGE="${SHAR_CORE_STAGE:-$ROOT/build/android-stage}"
DEST="${SHAR_CORE_OUTPUT:-$ROOT/dist/SharCore.aar}"
ABIS_RAW="${SHAR_CORE_ABIS:-arm64-v8a,armeabi-v7a}"
API="${SHAR_CORE_ANDROID_API:-24}"

if [[ "$ABIS_RAW" == "all" ]]; then
  ABIS_RAW="arm64-v8a,armeabi-v7a,x86_64"
fi

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

# Auto-detect ANDROID_HOME / ANDROID_NDK_HOME if not explicitly provided.
if [[ -z "${ANDROID_HOME:-}" ]]; then
  if [[ -d "${ANDROID_SDK_ROOT:-}" ]]; then
    export ANDROID_HOME="$ANDROID_SDK_ROOT"
  elif [[ -d "$HOME/Library/Android/sdk" ]]; then
    export ANDROID_HOME="$HOME/Library/Android/sdk"
  elif [[ -d "$HOME/Android/Sdk" ]]; then
    export ANDROID_HOME="$HOME/Android/Sdk"
  fi
fi

if [[ -z "${ANDROID_NDK_HOME:-}" && -n "${ANDROID_HOME:-}" && -d "$ANDROID_HOME/ndk" ]]; then
  LATEST_NDK="$(ls -1d "$ANDROID_HOME"/ndk/* 2>/dev/null | sort -V | tail -n 1 || true)"
  if [[ -n "$LATEST_NDK" ]]; then
    export ANDROID_NDK_HOME="$LATEST_NDK"
  fi
fi

if [[ -z "${ANDROID_NDK_HOME:-}" || ! -d "$ANDROID_NDK_HOME" ]]; then
  echo "error: ANDROID_NDK_HOME not found (install Android NDK r26+ or set ANDROID_NDK_HOME)" >&2
  exit 1
fi

# Locate NDK prebuilt LLVM bin directory across macOS / Linux hosts.
NDK_LLVM=""
for host_tag in darwin-x86_64 darwin-arm64 linux-x86_64 linux-aarch64; do
  if [[ -d "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$host_tag/bin" ]]; then
    NDK_LLVM="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$host_tag/bin"
    break
  fi
done
if [[ -z "$NDK_LLVM" ]]; then
  echo "error: could not locate LLVM toolchain under $ANDROID_NDK_HOME/toolchains/llvm/prebuilt" >&2
  exit 1
fi
export PATH="$NDK_LLVM:$PATH"

# Locate a working JDK (`javac` + `jar`) — avoid macOS `/usr/bin/javac` stub when JAVA_HOME is unset.
find_jdk_bin() {
  if [[ -n "${JAVA_HOME:-}" && -x "$JAVA_HOME/bin/javac" ]]; then
    echo "$JAVA_HOME/bin"
    return 0
  fi
  for candidate in \
    "$HOME"/.local/share/mise/installs/java/*/bin \
    /opt/homebrew/opt/openjdk*/bin \
    /usr/local/opt/openjdk*/bin \
    "/Applications/Android Studio.app/Contents/jbr/Contents/Home/bin" \
    /usr/lib/jvm/java-*-openjdk*/bin; do
    if [[ -x "$candidate/javac" && -x "$candidate/jar" ]]; then
      echo "$candidate"
      return 0
    fi
  done
  if command -v javac >/dev/null 2>&1 && javac -version >/dev/null 2>&1; then
    dirname "$(command -v javac)"
    return 0
  fi
  return 1
}

JDK_BIN="$(find_jdk_bin || true)"
if [[ -z "$JDK_BIN" ]]; then
  echo "error: working JDK (javac/jar) not found; set JAVA_HOME" >&2
  exit 1
fi
export PATH="$JDK_BIN:$PATH"

command -v cargo >/dev/null || { echo "error: cargo not found (install rustup)" >&2; exit 1; }
command -v cmake >/dev/null || { echo "error: cmake not found (required by boring-sys)" >&2; exit 1; }

CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_HOME_DIR="${RUSTUP_HOME:-$HOME/.rustup}"
REMAP_FLAGS="--remap-path-prefix=$ROOT=/src --remap-path-prefix=$HOME=/usr --remap-path-prefix=$CARGO_HOME_DIR=/cargo --remap-path-prefix=$RUSTUP_HOME_DIR=/rustup"

# Link BoringSSL against static libc++ (`libc++_static.a` + `libc++abi.a`) and hide internal symbols
# so `libsharcore.so` is a single self-contained shared library with zero `libc++_shared.so` conflicts.
export BORING_BSSL_RUST_CPPLIB="c++_static"
export CFLAGS="-ffile-prefix-map=$ROOT=/src -ffile-prefix-map=$HOME=/usr"
export CXXFLAGS="-ffile-prefix-map=$ROOT=/src -ffile-prefix-map=$HOME=/usr"
COMMON_LINK_ARGS="-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,--exclude-libs,ALL -C link-arg=-lc++abi"

unset RUSTFLAGS
unset CC CXX

rm -rf "$STAGE"
mkdir -p "$STAGE/aar/jni" "$STAGE/classes" "$STAGE/ndk-bin"

# Provide unversioned `<triple>-clang` / `<triple>-ar` exec wrappers in PATH for `cc-rs` (`ring`, `sha2-asm`)
# without setting `CC_*` / `CXX_*` env vars (which would conflict with BoringSSL's `android.toolchain.cmake`).
make_wrapper() {
  local name="$1"
  local target="$2"
  printf '#!/usr/bin/env bash\nexec "%s" "$@"\n' "$target" > "$STAGE/ndk-bin/$name"
  chmod +x "$STAGE/ndk-bin/$name"
}
make_wrapper "aarch64-linux-android-clang" "$NDK_LLVM/aarch64-linux-android${API}-clang"
make_wrapper "aarch64-linux-android-clang++" "$NDK_LLVM/aarch64-linux-android${API}-clang++"
make_wrapper "arm-linux-androideabi-clang" "$NDK_LLVM/armv7a-linux-androideabi${API}-clang"
make_wrapper "arm-linux-androideabi-clang++" "$NDK_LLVM/armv7a-linux-androideabi${API}-clang++"
make_wrapper "armv7-linux-androideabi-clang" "$NDK_LLVM/armv7a-linux-androideabi${API}-clang"
make_wrapper "armv7-linux-androideabi-clang++" "$NDK_LLVM/armv7a-linux-androideabi${API}-clang++"
make_wrapper "x86_64-linux-android-clang" "$NDK_LLVM/x86_64-linux-android${API}-clang"
make_wrapper "x86_64-linux-android-clang++" "$NDK_LLVM/x86_64-linux-android${API}-clang++"
for ar_prefix in aarch64-linux-android arm-linux-androideabi armv7-linux-androideabi x86_64-linux-android; do
  make_wrapper "${ar_prefix}-ar" "$NDK_LLVM/llvm-ar"
done
export PATH="$STAGE/ndk-bin:$PATH"

IFS=',' read -r -a ABIS <<< "$ABIS_RAW"

for abi in "${ABIS[@]}"; do
  abi="$(echo "$abi" | xargs)"
  [[ -z "$abi" ]] && continue

  case "$abi" in
    arm64-v8a)
      RUST_TARGET="aarch64-linux-android"
      CLANG_BIN="$NDK_LLVM/aarch64-linux-android${API}-clang"
      export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CLANG_BIN"
      export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="$REMAP_FLAGS --cfg aes_armv8 --cfg polyval_armv8 $COMMON_LINK_ARGS"
      ;;
    armeabi-v7a)
      RUST_TARGET="armv7-linux-androideabi"
      CLANG_BIN="$NDK_LLVM/armv7a-linux-androideabi${API}-clang"
      export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="$CLANG_BIN"
      export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_RUSTFLAGS="$REMAP_FLAGS $COMMON_LINK_ARGS -C link-arg=-lunwind"
      ;;
    x86_64)
      RUST_TARGET="x86_64-linux-android"
      CLANG_BIN="$NDK_LLVM/x86_64-linux-android${API}-clang"
      export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$CLANG_BIN"
      export CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS="$REMAP_FLAGS $COMMON_LINK_ARGS"
      ;;
    *)
      echo "error: unsupported Android ABI '$abi' (expected arm64-v8a, armeabi-v7a, or x86_64)" >&2
      exit 1
      ;;
  esac

  if [[ ! -x "$CLANG_BIN" ]]; then
    echo "error: NDK clang wrapper not found: $CLANG_BIN" >&2
    exit 1
  fi

  echo "▶ cargo build --release ($abi -> $RUST_TARGET)"
  cargo build --release -p sc-ffi --target "$RUST_TARGET"

  SO_SRC="$ROOT/target/$RUST_TARGET/release/libsharcore.so"
  SO_DST_DIR="$STAGE/aar/jni/$abi"
  SO_DST="$SO_DST_DIR/libsharcore.so"
  mkdir -p "$SO_DST_DIR"
  cp "$SO_SRC" "$SO_DST"
  "$NDK_LLVM/llvm-strip" --strip-unneeded "$SO_DST"

  # 1. Verify 16 KB ELF PT_LOAD alignment (Android 15+ requirement: p_align >= 0x4000).
  MIN_ALIGN="$("$NDK_LLVM/llvm-readelf" -l "$SO_DST" | awk '/LOAD/ {print $NF}' | python3 -c '
import sys
vals = [int(line.strip(), 0) for line in sys.stdin if line.strip()]
print(min(vals) if vals else 0)
')"
  if [[ "$MIN_ALIGN" -lt 16384 ]]; then
    echo "error: $abi libsharcore.so PT_LOAD alignment is $MIN_ALIGN (< 16384)" >&2
    exit 1
  fi

  # 2. Verify no external libc++_shared.so runtime dependency leaked into DT_NEEDED.
  NEEDED_LIBS="$("$NDK_LLVM/llvm-readelf" -d "$SO_DST" | grep '(NEEDED)' || true)"
  if echo "$NEEDED_LIBS" | grep -q 'libc++_shared\.so'; then
    echo "error: $abi libsharcore.so unexpectedly depends on libc++_shared.so:" >&2
    echo "$NEEDED_LIBS" >&2
    exit 1
  fi

  # 3. Verify host filesystem paths did not leak into the stripped .so binary.
  LEAKED_PATHS="$(strings -a "$SO_DST" | grep -F -e "$HOME/" -e "$ROOT" | sort -u || true)"
  if [[ -n "$LEAKED_PATHS" ]]; then
    echo "error: build machine paths leaked into $abi/libsharcore.so:" >&2
    printf '%s\n' "$LEAKED_PATHS" | head -5 | sed 's/^/  /' >&2
    exit 1
  fi

  echo "  ✓ $abi/libsharcore.so verified (PT_LOAD align=${MIN_ALIGN}B, standalone C++ runtime)"
done

echo "▶ Compiling Java classes (dev.imanov.sharcore.*)"
"$JDK_BIN/javac" --release 11 -Xlint:all,-options \
  -d "$STAGE/classes" \
  "$ROOT/android/src/main/java/dev/imanov/sharcore/SocketProtector.java" \
  "$ROOT/android/src/main/java/dev/imanov/sharcore/SharCore.java"

"$JDK_BIN/jar" --create --file "$STAGE/aar/classes.jar" -C "$STAGE/classes" .
cp "$ROOT/android/src/main/AndroidManifest.xml" "$STAGE/aar/AndroidManifest.xml"
cp "$ROOT/android/consumer-rules.pro" "$STAGE/aar/proguard.txt"
: > "$STAGE/aar/R.txt"

rm -f "$DEST" "${DEST}.sha256"
mkdir -p "$(dirname "$DEST")"
(
  cd "$STAGE/aar"
  "$JDK_BIN/jar" --create --no-manifest --file "$DEST" \
    AndroidManifest.xml \
    classes.jar \
    proguard.txt \
    R.txt \
    jni
)

if command -v shasum >/dev/null 2>&1; then
  CHECKSUM="$(shasum -a 256 "$DEST" | awk '{print $1}')"
else
  CHECKSUM="$(sha256sum "$DEST" | awk '{print $1}')"
fi
printf '%s  %s\n' "$CHECKSUM" "$(basename "$DEST")" > "${DEST}.sha256"

echo "▶ Packaged $DEST (sha256: $CHECKSUM)"
