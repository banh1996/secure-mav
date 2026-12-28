# PQ-BeeKEM / Secure-MAVLink

[![Rust Test Suite](https://img.shields.io/badge/tests-59%20passed%20%2B%207%20C%2B%2B17%20interop-success)](tests/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust Version](https://img.shields.io/badge/rustc-1.97%2B-orange.svg)](https://www.rust-lang.org)

**PQ-BeeKEM** is an embedded partition-tolerant post-quantum continuous group key agreement (CGKA) protocol (`Classical`, `PQ-Hybrid`, and `PQ-DualTier` modes), paired with causal-keyed MAVLink v2 authenticated encryption (`Group SMEP-BK`, +35 B; generic L2/L3 envelope, +26 B) and seed-only ephemeral key expansion for broadcast UAV swarms on `ESP32-D0WD-V3` and `ESP32-C3`.

## Repository Structure

- **Rust Protocol & Swarm Evaluation Harness:** `src/crypto/beekem.rs`, `src/crypto/ml_kem.rs`, `src/crypto/ml_dsa.rs`, `src/bin/beekem_keygen.rs`, `src/bin/beekem_eval.rs` (plus earlier `sw_mls.rs` baseline and evidence logs in `logs/`)
- **Multi-Target ESP32/ESP32-C3/ESP32-S3 C++17 Firmware:** `esp32_mavlink/include/beekem_esp32.h`, `esp32_mavlink/include/ml_kem_512.h`, `esp32_mavlink/include/ml_dsa_44.h`, `esp32_mavlink/src/main.cpp` (`esp32dev` Wi-Fi UDP ≤250-B HIL testbench and `esp32dev_espnow` / `esp32c3_espnow` / `esp32s3_espnow` native `FF:FF:FF:FF:FF:FF` ESP-NOW broadcast with EMA RSSI hysteresis, rolling `wire_gid` + 32-bit HMAC gate, 2-slot LRU reassembly, and 20-B authenticated `BKN1` selective chunk NACK)
- **IEEE Manuscripts & Slide Deck:** `paper/paper.md`, `paper/paper.tex`, `paper/conference/main.tex`, `paper/references.bib`, `paper/figures/*.svg` (5 vector figures), `paper/build.sh`, `paper/overleaf_submission.zip`, `paper/conference_submission.zip`, `paper/slides/pq_beekem_slides.pdf`

## Key Highlights

- **Partition-Tolerant Split, Concurrent Mid-Flight Join, and 1-Op $O(\log N)$ Merge:** Disconnected sub-swarms rotate keys independently over a causal DAG (`BKO1`), admit new reinforcements (`OP_FLAG_JOIN`), preserve monotonic CRDT revocations (`revoked_mask`), enforce cross-partition backward secrecy via exact subtree `covered_mask` resolution, and reconverge in one broadcast merge (`425.0 ms` on ESP32 in `PQ-Hybrid` at $N=8$, clean no-vault firmware; verified live over 2.4 GHz ESP-NOW between `ESP32-D0WD-V3` and `ESP32-C3`).
- **Defense-in-Depth Hybrid & Risk-Adaptive Dual-Tier PQ Auth (`PQ-DualTier`):** Combines classical and NIST PQC primitives (`X25519 + ML-KEM-512` and `Ed25519 + ML-DSA-44`) to prevent quantum public-to-private key inversion while hedging against breaks in younger lattice assumptions, anchored by an HSM-backed root-of-trust architecture. Routine updates, splits, and normal merges use `Ed25519 + 32-B PQ-HMAC` (`4,308 B / 19 ch` split, `5,130 B / 22 ch` merge at $N=8$), while permanent revocations (`8,308 B / 35 ch`), dynamic joins (`8,873 B / 38 ch` at `n_cts = 2`), and post-change merges enforce FIPS 204 `ML-DSA-44` (+2,420 B; measured `51.5 / 152.5 ms` verify/expand+sign on ESP32 and `93.8 / 343.9 ms` on ESP32-C3) with structural anti-downgrade checks and 20-B authenticated `BKN1` selective chunk NACKs.
- **Rolling `wire_gid` Obfuscation, Fast-Reject HMAC Gate & 2-Slot LRU Reassembler:** Replaces plaintext `group_id` on `"SC"`, `BKB1`, `BKQ1`, and `BKN1` with a dual-slot rolling `wire_gid` + 32-bit `HMAC-SHA256` L2 admission gate (plus per-op `obf_gid` on `Group SMEP-BK` with +0 B overhead), eliminating co-channel `group_id` collisions, passive tracking, beacon `Ed25519` CPU floods, and spoofed-chunk/NACK DoS while staying under `18.1%–19.9%` static SRAM.
- **90.2% Same-$N$ Boot TreeRAM Reduction & 0 B Idle `dk`/`sk`:** Rootless `mlkem_ek` omission (-800 B/op), shared ephemeral `X25519`, authenticated 12-B `"SC"` 250-B chunking, four-state `EkKind` tree compression with zero-copy Flash DROM `ML-KEM-512`/`ML-DSA-44` rosters (33.0 KiB in `.rodata`), and seed-only ephemeral key expansion with `mbedtls_platform_zeroize` reduce active boot tree SRAM from `69.59 KiB` to `6.81 KiB` at $N=8$ (`12.28 KiB` all-rotated, -82.4%; `16.12 KiB` vs. `129.78 KiB` at $N=16$, -87.6%) with `0 B` idle `mlkem_dk`/`mldsa_sk` in DRAM, fitting in `18.1%–19.9%` static SRAM.
- **Causal-Keyed Data Plane (`Group SMEP-BK`):** Content-addressed 32-bit `key_id = OpId[0..4]` indexing a 4-slot zeroizing key ring, per-sender 96-bit nonces, ChaCha20-Poly1305 / AES-128-GCM AEAD (`40.3 us / 12,318 pkt/s` on ESP32; `53.5 us / 9,245 pkt/s` on ESP32-C3), and post-AEAD RFC 6479 anti-replay windows.

## Quick Start

### 1. Run Rust Unit, KAT, Fuzz, and Security Regression Tests

```bash
cargo test --all-targets
```

### 2. Run Host C++17 ↔ Rust Bit-Exact Interop Tests

```bash
pio pkg install -d esp32_mavlink
./scripts/test_cpp_interop.sh
```

### 3. Provision Swarm Keys & Flash `ESP32-D0WD-V3`

```bash
cargo run --release --bin beekem_keygen -- \
  --out-json secrets/beekem_swarm.json \
  --out-header esp32_mavlink/include/beekem_mission.local.h

# Native ESP-NOW broadcast target (or -e esp32dev for Wi-Fi UDP <=250-B HIL testbench)
pio run -d esp32_mavlink -e esp32dev_espnow -t upload
```

> **Security Note:** `secrets/` and `esp32_mavlink/include/*.local.h` (including `wifi_secrets.local.h`) are gitignored and never committed.

### 4. Run Live ESP32 Hardware Tests & Build Paper

```bash
BEEKEM_ESP32_ADDR=<esp32_ip>:14555 BEEKEM_SWARM_CFG=secrets/beekem_swarm.json \
  cargo test --test esp32_hardware -- --ignored --nocapture

./paper/build.sh
```

## License

MIT License — see [LICENSE](LICENSE).
