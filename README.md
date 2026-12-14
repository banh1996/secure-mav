# PQ-BeeKEM / Secure-MAVLink

[![Rust Test Suite](https://img.shields.io/badge/tests-53%20passed%20%2B%205%20C%2B%2B%20interop-success)](tests/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust Version](https://img.shields.io/badge/rustc-1.97%2B-orange.svg)](https://www.rust-lang.org)

**PQ-BeeKEM** is an embedded partition-tolerant post-quantum continuous group key agreement (CGKA) protocol (`ML-KEM-512 + X25519 + Ed25519` and `Classical` modes), paired with causal-keyed MAVLink v2 authenticated encryption (`Group SMEP-BK`, +35 B; generic L2/L3 envelope, +26 B) and a 10-arena Zero-Idle-DK RAM seed-masking vault for broadcast UAV swarms on `ESP32-D0WD-V3`.

## Repository Structure

- **Rust Protocol & Swarm Evaluation Harness:** `src/crypto/beekem.rs`, `src/crypto/ml_kem.rs`, `src/bin/beekem_keygen.rs`, `src/bin/beekem_eval.rs` (plus earlier `sw_mls.rs` / `ml_dsa.rs` baselines)
- **ESP32-D0WD-V3 Dual-Transport C++ Firmware:** `esp32_mavlink/include/beekem_esp32.h`, `esp32_mavlink/include/ml_kem_512.h`, `esp32_mavlink/include/esp32_whitebox_vault.h`, `esp32_mavlink/src/main.cpp` (`esp32dev` Wi-Fi UDP <=250-B testbench and `esp32dev_espnow` native `FF:FF:FF:FF:FF:FF` ESP-NOW broadcast with RSSI hysteresis)
- **IEEE Manuscript & Build Pipeline:** `paper/paper.md`, `paper/paper.tex`, `paper/references.bib`, `paper/figures/*.svg`, `paper/build.sh`, `paper/overleaf_submission.zip`

## Key Highlights

- **Partition-Tolerant Split & 1-Op $O(\log N)$ Merge with Cross-Partition Backward Secrecy:** Disconnected sub-swarms rotate keys independently over a causal DAG (`BKO1`), preserve permanent CRDT revocations (`revoked_mask`), keep pre-merge traffic unreadable across sibling partitions via exact subtree `covered_mask` resolution, and reconverge in one broadcast merge (`427.08 ms` on ESP32 in `PQ-Hybrid`, `325.76 ms` in `Classical` at $N=8$).
- **94.5% SRAM Reduction & Zero Idle Plaintext `mlkem_dk`:** Rootless `mlkem_ek` omission (-800 B/op), shared per-operation ephemeral `X25519`, 8-byte `"SC"` 250-B chunking, four-state `EkKind` node storage (zero-copy Flash DROM leaves + 32-B self-path SHA-256 digests), and 10-arena physical SRAM seed vaulting reduce $N=8$ active PQ tree RAM from `125.3 KiB` to `6,972 B` (`6.81 KiB`) with `0 B` of idle plaintext `ML-KEM-512` decapsulation keys in DRAM.
- **Causal-Keyed Data Plane (`Group SMEP-BK`):** Content-addressed 32-bit `key_id = OpId[0..4]` indexing a 4-slot KeyVault ring (`Arenas 0..3`), per-sender 96-bit nonces, ChaCha20-Poly1305 / AES-128-GCM AEAD (`110.1 us` vaulted encrypt on ESP32), and post-AEAD RFC 6479 anti-replay windows.

## Quick Start

### 1. Run Rust Unit, KAT, Fuzz, and Multi-Partition Backward-Secrecy Tests

```bash
cargo test --all-targets
```

### 2. Run Host C++17 <-> Rust Bit-Exact Interop Tests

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
