# SW-MLS Wire Specification & ESP32 9-Arena KeyVault Architecture

This document specifies the bit-exact wire formats implemented in both the Rust coordinator ([sw_mls.rs](../src/crypto/sw_mls.rs)) and the embedded ESP32-D0WD-V3 leaf ([sw_mls_treekem.h](../esp32_mavlink/include/sw_mls_treekem.h)).

## 1. Group SMEP MAVLink v2 Data Frame (`0xFD`)

Total wire size: `N + 45` bytes (`+33` bytes relative to an unsigned `N + 12`-byte MAVLink v2 frame; maximum unfragmented payload `N = 222` bytes).

| Offset | Field | Size | Details |
| :--- | :--- | :---: | :--- |
| `0..10` | Outer MAVLink v2 Header | 10 B | `STX=0xFD`, `LEN=N+33`, `INC=0x80`, `CMP=0x00`, `SEQ`, `SYSID`, `COMPID`, `MSGID=0x00FE00` |
| `10..24` | Group Security Header | 14 B | `group_id (2 B BE)`, `epoch (2 B BE)`, `anchor_delta[7:4] \| cipher[3:0] (1 B)`, `sender_leaf (1 B)`, `counter (8 B BE)` |
| `24..24+N+3` | AEAD Ciphertext `X` | `N+3` B | `Encrypt(K_epoch, nonce, AAD_20B, InnerMsgID[3B LE] \|\| Payload[N B])` |
| `27+N..43+N` | AEAD Auth Tag `T` | 16 B | Poly1305 (ChaCha20-Poly1305) or GHASH (AES-128-GCM) |
| `43+N..45+N` | Outer CRC-16 | 2 B | ITU-T X.25 CRC over bytes `1..43+N` |

- **20-Byte AAD**: `STX || INC || CMP || SEQ || SYSID || COMPID || GroupSecurityHeader[14B]`
- **96-Bit Per-Sender Unique Nonce**: `epoch_salt[3 B] || sender_leaf[1 B] || counter[8 B BE]`
- **Anti-Replay**: Per-sender 64-packet sliding-window bitmap (`SmepAntiReplay[16]`), committed strictly *after* AEAD tag verification.

## 2. Dual-Mode Sliding-Window Control Frames ($W = 3$)

Control frames exceeding 238 bytes are packetized into $\le 250$-byte `SMC1` chunks (`12 B` header + $\le 238$ B payload) for ESP-NOW v1 MTU compatibility.

- **`SWM2` (TreeKEM Anchor Commit / `HARD_EVICT`)**: Updates the committer's direct path in the left-balanced binary ratchet tree (`2*N - 1` nodes), blanks the evicted leaf's direct path when `evict_leaf != 0xFF`, encrypts path secrets to `resolve(copath)` via hybrid `ML-KEM-512 + X25519` (`PQ-Hybrid` / `PQ-Full`) or `X25519` (`Classical`), commits bottom-up SHA-256 `tree_hash`, and signs with `Ed25519` (`64 B`) or hybrid `Ed25519 + ML-DSA-44` (`2,484 B` in `PQ-Full`).
- **`SWM4` (`CATCHUP_REQ`)**: `90 B` (1 frame in `PQ-Hybrid`/`Classical`) or `2,510 B` (`11 × ≤250 B` chunks in `PQ-Full` with `Ed25519 + ML-DSA-44` signature). Emitted automatically when a lagging leaf receives a packet whose `anchor_epoch > local_anchor_epoch` within lag `< W`.
- **`SWM5` (`TARGETED_CATCHUP`)**: **`950 B` (`4 × ≤250 B` chunks) in `PQ-Hybrid`**, **`3,370 B` (`15 × ≤250 B` chunks) in `PQ-Full`**, or **`182 B` (1 frame) in `Classical`**. Implicitly binds `req_nonce` inside the signature transcript.
- **`SWM6` (`EVICTED_NACK`, 16 B, 1 frame)**: `"SWM6" || group_id(2) || target_leaf(1) || reason(1) || group_epoch(2) || req_nonce[0..6]`. Instructs stale ($> W$) or evicted leaves to crypto-shred group KeyVault arenas (`OUT GROUP`).

## 3. ESP32-D0WD-V3 10-Arena Physical RAM KeyVault (`Esp32WhiteBoxVault`)

Total vault storage: `5,120 B` per physical memory bank (`DRAM_SRAM2`, 32-bit `IRAM_SRAM0`, `SRAM1_DMA`, `RTC_SLOW` = `62.5%` of `8,192 B RTC_SLOW_MEM`), `20,480 B` total across 4 banks:

- **Arenas `0..2`**: Active $W = 3$ sliding-window group traffic keys (`K_e`, `K_{e-1}`, `K_{e-2}`), with expired arenas crypto-shredded on epoch advance.
- **Arena `3`**: 32-byte Ed25519 leaf identity signing seed.
- **Arenas `4..7`**: `node_seed[0..3]` (4 × 32 B = `128 B`) covering the leaf's direct path up to $N = 16$ UAVs (`D = 4`), eliminating `6,528 B` of idle plaintext `ML-KEM-512 dk`.
- **Arena `8`**: 32-byte MLS `init_secret` for forward epoch chaining.
- **Arena `9`**: 32-byte NIST FIPS 204 `ML-DSA-44` signing seed $\xi$, eliminating `2,560 B` of idle plaintext `mldsa_sk` (`9,088 B` total idle private PQ secrets eliminated from DRAM!).
