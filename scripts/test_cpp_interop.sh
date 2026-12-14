#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
crypto="${SMEP_CRYPTO_DIR:-esp32_mavlink/.pio/libdeps/esp32dev/Crypto}"
if [[ ! -f "$crypto/Ed25519.cpp" ]]; then
    echo 'Install the pinned firmware libraries first: pio pkg install -d esp32_mavlink' >&2
    exit 1
fi
mkdir -p target/cpp-tests
sources=(Crypto Curve25519 Ed25519 BigNumberUtil SHA256 SHA512 Hash AES128 AESCommon BlockCipher GCM GHASH GF128 AuthenticatedCipher Cipher)
args=()
for source in "${sources[@]}"; do args+=("$crypto/$source.cpp"); done
"${CXX:-c++}" -std=c++17 -O2 -Wno-address-of-packed-member \
    -I tests/cpp/stubs -I esp32_mavlink/include -I esp32_mavlink/include/mavlink -I "$crypto" \
    tests/cpp/peer.cpp "${args[@]}" -o target/cpp-tests/peer
SMEP_CPP_PEER="$PWD/target/cpp-tests/peer" cargo test --test cpp_interop -- --ignored
