# Secure-MAVLink (SMEP)

[![Rust Test Suite](https://img.shields.io/badge/tests-26%20passed-success)](tests/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust Version](https://img.shields.io/badge/rustc-1.80%2B-orange.svg)](https://www.rust-lang.org)

**Secure-MAVLink (SMEP: Secure MAVLink Encapsulation Protocol)** is a lightweight, authenticated encryption and dynamic session key agreement framework designed for unmanned aerial vehicles (UAVs / drones). 

This repository contains both the **publication-ready academic research paper** (written in Markdown with automated Pandoc compilation to HTML/LaTeX) and the **production-grade reference implementation in Rust** with microsecond-level benchmarking and `log4rs` logging.

---

## Key Features

- **Single-Pass Authenticated Encryption with Associated Data (AEAD)**:
  - Supports **ChaCha20-Poly1305** (RFC 8439, optimized for ARM Cortex-M microcontrollers without AES-NI) and **AES-128-GCM** (NIST SP 800-38D).
  - Binds outer unencrypted routing headers (`SYSID`, `COMPID`, `SEQ`, `SessionID`, `Counter`) into the 128-bit authentication tag using Additional Authenticated Data (AAD).
- **Dynamic Mutual Key Agreement & Forward Secrecy**:
  - Ephemeral **X25519 Elliptic-Curve Diffie-Hellman (ECDH)** + **HKDF-SHA256** session key exchange.
  - Generates distinct unidirectional session keys (`K_gcs_to_uav`, `K_uav_to_gcs`) and session salts per mission, ensuring **Perfect Forward Secrecy (PFS)**.
- **Sliding-Window Anti-Replay Defense**:
  - RFC 6479 64-packet bitmask filter that accepts out-of-order wireless frames within the window while strictly blocking duplicate and stale replay packets.
- **TCP/IP 5-Layer Model Architecture Mapping**:
  - Systematic mapping across Layer 1 (Physical RF/Wi-Fi/LTE), Layer 2 (Serial UART & CRC-16), Layer 3 (Network & Multi-Node Addressing), Layer 4 (Transport & MAVLink v2 Framing), and Layer 5 (Application Flight Control).
- **Extreme Embedded Performance**:
  - Sub-microsecond cryptographic latency ($\approx 0.5\text{–}1.3\,\mu\text{s}$ per frame), processing up to $990{,}000\text{ msgs/sec}$ with only $26\text{–}29\text{ bytes}$ of security overhead.

---

## Repository Structure

```
.
├── Cargo.toml                  # Rust project manifest & dependencies
├── config/
│   └── log4rs.yaml             # Logging configuration (console & file appenders)
├── logs/
│   └── sec_mavlink_benchmark.log # High-resolution benchmark & simulation log file
├── paper/                      # Academic Research Paper
│   ├── paper.md                # Complete paper draft in Markdown
│   ├── references.bib          # BibTeX literature bibliography
│   ├── build.sh                # Pandoc build script (compiles to HTML & LaTeX)
│   ├── figures/                # Vector SVG diagrams
│   │   ├── protocol_stack.svg  # TCP/IP 5-layer model architecture
│   │   ├── frame_structure.svg # Byte-level frame layout & AAD scope
│   │   ├── handshake_flow.svg  # Detailed sequence & threat mitigation flow
│   │   └── comparison_chart.svg# Comparative evaluation matrix
│   └── output/                 # Generated outputs (paper.html, paper.tex)
├── src/                        # Rust Core Implementation
│   ├── lib.rs                  # Library entry point
│   ├── crc.rs                  # ITU-T X.25 / MAVLink standard CRC-16
│   ├── frame.rs                # MAVLink v2 & Secure Frame (SMEP) framing
│   ├── channel.rs              # Simulated RF telemetry channel & attack injector
│   ├── metrics.rs              # Nanosecond-precision statistical analyzer
│   ├── main.rs                 # CLI benchmark & attack simulation executable
│   ├── crypto/
│   │   ├── aead.rs             # ChaCha20-Poly1305 & AES-GCM AEAD engine
│   │   ├── handshake.rs        # X25519 ECDH + HKDF key exchange
│   │   └── replay.rs           # 64-packet bitmask anti-replay filter
│   └── messages/
│       └── standard.rs         # MAVLink messages (Heartbeat, Attitude, GPS, Command)
└── tests/                      # Comprehensive Test Suites (26 tests)
    ├── crypto_tests.rs         # AEAD encryption, decryption, and tag tampering
    ├── protocol_tests.rs       # Handshake flow & active anti-replay defense
    ├── message_tests.rs        # Message serialization & boundary conditions
    ├── security_tests.rs       # 100% single-bit tamper matrix & session isolation
    ├── fuzz_tests.rs           # 1,000 random byte sequences & truncation fuzzing
    └── channel_tests.rs        # 25% packet loss recovery & ciphertext entropy
```

---

## Quick Start

### Prerequisites

- **Rust & Cargo** (1.80+ recommended): [Install Rust](https://rustup.rs/)
- **Pandoc** (for compiling the academic paper): `brew install pandoc` (macOS) or `sudo apt install pandoc` (Linux)

### 1. Run the Test Suite

```bash
cargo test
```

Runs all 26 unit, integration, boundary, security, and fuzz tests:
```
test result: ok. 26 passed; 0 failed; 0 ignored; finished in 0.04s
```

### 2. Run Benchmarks & Live Simulation

```bash
cargo run --release -- --bench --sim --iterations 10000
```

This will:
1. Execute microbenchmarks across 4 MAVLink message types (`Heartbeat`, `Attitude`, `GlobalPositionInt`, `CommandLong`) under both `ChaCha20-Poly1305` and `AES-128-GCM`.
2. Run a live telemetry simulation testing active **Eavesdropping**, **Bit Tampering / MITM**, and **Replay Injection Attacks**.
3. Record high-resolution metrics to `logs/sec_mavlink_benchmark.log`.

### 3. Compile the Academic Paper

```bash
./paper/build.sh
```

Generates:
- **`paper/output/paper.html`**: Standalone HTML document rendered with MathJax equations and IEEE bibliography.
- **`paper/output/paper.tex`**: Complete LaTeX source file ready for Overleaf, IEEE Transactions, or ACM conference submission.

---

## Empirical Benchmark Results

Measured on Apple Silicon / ARM (10,000 iterations per configuration):

| Message Type | Payload Size (B) | Cipher Suite | Encrypt Latency ($\mu\text{s}$) | Decrypt Latency ($\mu\text{s}$) | Full Pipeline ($\mu\text{s}$) | Throughput (msgs/sec) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Heartbeat** | 9 | ChaCha20-Poly1305 | 0.727 | 0.668 | **1.396** | **650,057** |
| **Heartbeat** | 9 | AES-128-GCM | 1.057 | 1.016 | **2.074** | **469,806** |
| **Attitude** | 28 | ChaCha20-Poly1305 | 0.723 | 0.680 | **1.403** | **640,741** |
| **Attitude** | 28 | AES-128-GCM | 1.241 | 1.190 | **2.430** | **403,086** |
| **GlobalPosInt** | 28 | ChaCha20-Poly1305 | 0.529 | 0.613 | **1.143** | **809,894** |
| **GlobalPosInt** | 28 | AES-128-GCM | 1.160 | 1.133 | **2.293** | **427,183** |
| **CommandLong** | 33 | ChaCha20-Poly1305 | 0.486 | 0.444 | **0.930** | **990,372** |
| **CommandLong** | 33 | AES-128-GCM | 1.347 | 1.321 | **2.668** | **367,680** |

---

## Comparison with Existing Protocols

| Feature | Vanilla MAVLink v2 | MAVLink v2 Signing | SecMAV / MAVSec | IPsec / DTLS VPN | **Secure-MAVLink (SMEP)** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Confidentiality** | None (Cleartext) | None (Cleartext) | AES-CTR / CBC | AES-GCM / CBC | **ChaCha20 / AES-GCM (AEAD)** |
| **Authenticity & Integrity** | CRC-16 Only | Trunc. HMAC (48-bit) | HMAC-SHA256 | GCM / HMAC | **128-bit Poly1305 / GHASH** |
| **Key Agreement & PFS** | None | Static Pre-Shared Key | Static Pre-Shared Key | IKEv2 / TLS 1.3 | **X25519 ECDH + HKDF (PFS)** |
| **Anti-Replay Mechanism** | None (Vulnerable) | 48-bit Timestamp | Strict Counter | Sliding Window | **64-Packet Bitmask Window** |
| **Security Overhead** | 0 Bytes | +13 Bytes | +20–28 Bytes | +50–80 Bytes | **+26–29 Bytes (Optimal)** |
| **Microcontroller Fit** | High (No crypto) | Good (No encryption) | Moderate (Two-pass) | Poor (Too heavy for MCU) | **Sub-microsecond Execution** |

---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
