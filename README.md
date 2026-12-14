# PQ-BeeKEM / Secure-MAVLink

[![Rust Test Suite](https://img.shields.io/badge/tests-58%20passed%20%2B%207%20C%2B%2B17%20interop-success)](tests/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust Version](https://img.shields.io/badge/rustc-1.97%2B-orange.svg)](https://www.rust-lang.org)

**PQ-BeeKEM** is an embedded partition-tolerant post-quantum continuous group key agreement (CGKA) protocol (`Classical`, `PQ-Hybrid`, and `PQ-DualTier` modes), paired with causal-keyed MAVLink v2 authenticated encryption (`Group SMEP-BK`, +35 B; generic L2/L3 envelope, +26 B) and a ten-arena physical memory seed-scattering vault (`Esp32WhiteBoxVault` + `Esp32SeedVault`) for broadcast UAV swarms on `ESP32-D0WD-V3`.

## Repository Structure

- **Rust Protocol & Swarm Evaluation Harness:** `src/crypto/beekem.rs`, `src/crypto/ml_kem.rs`, `src/crypto/ml_dsa.rs`, `src/bin/beekem_keygen.rs`, `src/bin/beekem_eval.rs` (plus earlier `sw_mls.rs` baseline and evidence logs in `logs/`)
- **ESP32-D0WD-V3 Dual-Transport C++17 Firmware:** `esp32_mavlink/include/beekem_esp32.h`, `esp32_mavlink/include/ml_kem_512.h`, `esp32_mavlink/include/ml_dsa_44.h`, `esp32_mavlink/include/esp32_whitebox_vault.h`, `esp32_mavlink/src/main.cpp` (`esp32dev` Wi-Fi UDP ≤250-B HIL testbench and `esp32dev_espnow` native `FF:FF:FF:FF:FF:FF` ESP-NOW broadcast with EMA RSSI hysteresis and 16-B `BKN1` selective chunk NACK)
- **IEEE Manuscript & Build Pipeline:** `paper/paper.md`, `paper/paper.tex`, `paper/references.bib`, `paper/figures/*.svg` (6 vector figures), `paper/build.sh`, `paper/overleaf_submission.zip`

## Key Highlights

- **Partition-Tolerant Split, Concurrent Mid-Flight Join, and 1-Op $O(\log N)$ Merge:** Disconnected sub-swarms rotate keys independently over a causal DAG (`BKO1`), admit new reinforcements (`OP_FLAG_JOIN`), preserve monotonic CRDT revocations (`revoked_mask`), enforce cross-partition backward secrecy via exact subtree `covered_mask` resolution, and reconverge in one broadcast merge (`427.1 ms` on ESP32 in `PQ-Hybrid`, `325.8 ms` in `Classical` at $N=8$).
- **Risk-Adaptive Dual-Tier PQ Auth (`PQ-DualTier`):** Routine updates, splits, and normal merges use `Ed25519 + 32-B PQ-HMAC` (+0 extra chunks: `4,308 B / 18 ch` split, `5,130 B / 22 ch` merge at $N=8$), while permanent revocations (`8,308 B / 35 ch`), dynamic joins (`8,873 B / 37 ch` at `n_cts = 2`), and post-change merges enforce FIPS 204 `ML-DSA-44` (+2,420 B) with structural anti-downgrade checks and 16-B `BKN1` selective chunk NACKs.
- **90.2% Same-$N$ Boot TreeRAM Reduction & Zero Idle Plaintext `dk`/`sk`:** Rootless `mlkem_ek` omission (-800 B/op), shared ephemeral `X25519`, 8-B `"SC"` 250-B chunking, four-state `EkKind` tree compression with zero-copy Flash DROM `ML-KEM-512`/`ML-DSA-44` rosters (33.0 KiB in `.rodata`), and 10-arena physical SRAM seed vaulting reduce active boot tree SRAM from `69.59 KiB` to `6.81 KiB` at $N=8$ (`12.28 KiB` all-rotated, -82.4%; `16.12 KiB` vs. `129.78 KiB` at $N=16$, -87.6%) with `0 B` of idle plaintext `mlkem_dk` or `mldsa_sk` in DRAM.
- **Causal-Keyed Data Plane (`Group SMEP-BK`):** Content-addressed 32-bit `key_id = OpId[0..4]` indexing a 4-slot vault ring (`Arenas 0..3`), per-sender 96-bit nonces, ChaCha20-Poly1305 / AES-128-GCM AEAD (`110.1 us` vaulted encrypt on ESP32), and post-AEAD RFC 6479 anti-replay windows.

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
