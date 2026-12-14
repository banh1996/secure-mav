# PQ-BeeKEM: Partition-Tolerant Post-Quantum Continuous Group Key Agreement and Zero-Idle-DK RAM Vaulting for Broadcast UAV Swarms on ESP32

| IEEE Manuscript Metadata | Submission Details |
| :--- | :--- |
| **Target IEEE Venue** | NEED_INFO *(e.g., IEEE Internet of Things Journal / IEEE Trans. Mobile Comput. / IEEE Trans. Aerosp. Electron. Syst.)* |
| **Lead Author** | NEED_INFO *(Full Name)*, *IEEE Membership Grade:* NEED_INFO *(e.g., Member, IEEE)* |
| **Co-Author(s)** | NEED_INFO *(Full Name(s) and IEEE Membership Grade(s), or remove if single-author)* |
| **Department & Institution** | Department/Lab: NEED_INFO; Institution/University: NEED_INFO; City, Postal Code, Country: NEED_INFO |
| **Contact & Identifiers** | E-mail: NEED_INFO \| ORCID: NEED_INFO \| **Corresponding Author:** NEED_INFO |
| **Manuscript Dates** | Received NEED_INFO; revised NEED_INFO; accepted NEED_INFO; published NEED_INFO *(Associate Editor: NEED_INFO)* |
| **Funding / Grant** | Supported by NEED_INFO under Grant/Contract No. NEED_INFO |
| **DOI & IEEE Copyright** | DOI: NEED_INFO \| Copyright/ISBN/ISSN: NEED_INFO *(e.g., 979-8-XXXX-XXXX-X/26/\$31.00 © 2026 IEEE)* |

---

## Abstract

Small unmanned aerial vehicle (UAV) swarms operating over connectionless Layer-2 broadcast radios such as Espressif ESP-NOW (`FF:FF:FF:FF:FF:FF`, 250-byte maximum payload) routinely split into isolated sub-swarms around terrain or interference zones and later rejoin in flight without a ground coordinator. Standard Messaging Layer Security (MLS, IETF RFC 9420) and leader-sequenced TreeKEM variants stall during symmetric partitions because concurrent commits fork the epoch timeline irreconcilably. Decentralized conflict-tree protocols such as Ink & Switch's BeeKEM tolerate concurrent updates, yet they assume host-class memory and classical elliptic-curve keys whose post-quantum lattice equivalents quickly exhaust microcontroller SRAM. We present PQ-BeeKEM, an embedded post-quantum continuous group key agreement (CGKA) protocol paired with causal-keyed MAVLink v2 authenticated encryption (`Group SMEP-BK`, $+35$ B over unsigned MAVLink v2; generic L2/L3 envelope, $+26$ B) and a ten-arena physical RAM seed-masking vault on the `ESP32-D0WD-V3` microcontroller. PQ-BeeKEM supports runtime-selectable `PQ-Hybrid` (NIST FIPS 203 `ML-KEM-512` + `X25519` + `Ed25519`) and `Classical` (`X25519` + `Ed25519`) modes over a causal Directed Acyclic Graph (DAG) of signed `BKO1` operations. Disconnected sub-swarms rekey independently, preserve cross-partition backward secrecy so reunited peers cannot read pre-merge traffic from sibling partitions, retain monotonic CRDT post-compromise revocations across merges, and reconverge in one $O(\log N)$ broadcast operation. Fitting post-quantum conflict trees within 320 KiB of SRAM and 250-byte frames relies on five implementation choices: omitting unused root `mlkem_ek` keys (saving 800 B per operation), sharing one ephemeral `X25519` public key across $m$ copath ciphertexts (saving $32(m-1)$ B), framing multi-chunk operations with an 8-byte `"SC"` header (242 B payload per frame), representing node keys with a four-state `EkKind` layout that combines zero-copy Flash DROM leaf pointers (12,800 B in `.rodata`) with 32-byte SHA-256 self-path digests (`EK_HASH_32`) to cut active $N=8$ tree RAM from 128,320 B (125.3 KiB) to 6,972 B (6.81 KiB, a 94.5% reduction), and scattering four 32-byte direct-path seeds across four physical memory banks (`DRAM`, 32-bit `IRAM`, `SRAM1_DMA`, and 62.5% of 8 KiB `RTC_SLOW_MEM`) so zero bytes of idle plaintext 1,632-byte `ML-KEM-512` decapsulation keys sit in DRAM. Dual-transport ESP32 builds consume 76,944 B (23.5%, Wi-Fi UDP $\le 250$-B testbench) and 78,464 B (23.9%, native ESP-NOW broadcast with RSSI hysteresis) of static RAM and 62.8%–63.1% of flash, leaving 198.8–208.8 KiB of free heap for $N \in \{4, 8, 16\}$. On physical `ESP32-D0WD-V3` hardware, `PQ-Hybrid` `BKO1` processing takes $233.76 \pm 1.37$ ms ($N=4$), $287.12 \pm 1.16$ ms ($N=8$), and $344.74 \pm 1.18$ ms ($N=16$), representing an 18.4%–30.0% CPU increase over `Classical`. ESP32-authored 2-way merges finish in $427.08 \pm 0.13$ ms (`PQ-Hybrid`, 5,098 B / 22 chunks) and $325.76 \pm 0.02$ ms (`Classical`, 394 B / 2 chunks) with 20/20 cross-partition backward secrecy and 20/20 bit-exact `tree_hash` convergence, while $2\times$ jittered broadcast retransmission raises `PQ-Hybrid` delivery at 5% per-chunk loss from 40.0% to 100.0% (15/15).

**Index Terms—**Authenticated encryption with associated data (AEAD), BeeKEM, conflict-free replicated data types (CRDTs), continuous group key agreement (CGKA), ESP32, ESP-NOW, key masking, MAVLink, Messaging Layer Security (MLS), ML-KEM, network partition tolerance, post-quantum cryptography, unmanned aerial vehicle (UAV) swarms.

---

## I. Introduction

Small unmanned aerial vehicle (UAV) swarms often exchange MAVLink v2 telemetry, formation coordinates, and mission updates over connectionless Layer-2 broadcast links such as Espressif ESP-NOW (`FF:FF:FF:FF:FF:FF`), which runs directly over 2.4 GHz IEEE 802.11 vendor action frames without an access point or IP routing infrastructure [1]–[4], [12]. Despite carrying flight-critical traffic, standard MAVLink v2 frames include only a non-cryptographic CRC-16 checksum [5]. The protocol's optional 13-byte signing footer computes a truncated SHA-256 hash [7] over a static pre-shared secret rather than a standard HMAC construction [8], leaving payloads in cleartext and providing neither forward secrecy (FS) nor post-compromise member eviction [6].

Bringing group key agreement to broadcast drone swarms in obstructed or contested airspace runs into three practical problems that existing protocols tend to solve only in isolation.

First, swarm topology splits and merges symmetrically. When terrain masking, canyon flight, or localized interference divides an $N$-UAV formation into separate sub-swarms (for example, $A = \{0..3\}$ and $B = \{4..7\}$), each group still needs to rotate keys, evict captured nodes locally, and keep communicating internally. Once line-of-sight returns, the two groups should merge back into a single cryptographic session without ground-station intervention, and without exposing messages sent inside $A$ during the split to members of $B$ (cross-partition backward secrecy). Standard IETF Messaging Layer Security (MLS, RFC 9420 [9] and RFC 9750 [10]) and implementations such as OpenMLS [42] assume a single commit order serialized by a Delivery Service. If two disconnected sub-swarms both advance from epoch $e$ to $e+1$, their ratchet trees diverge and cannot be reconciled without tearing down and rebuilding the group [11]. Leader-sequenced sliding-window TreeKEM schemes likewise assume one linear epoch history. At the other end of the spectrum, Ink & Switch's local-first BeeKEM design (*Keyhive*) [57] tolerates concurrent updates by allowing tree nodes to hold temporary conflict key sets over a causal Directed Acyclic Graph (DAG). However, Keyhive targets desktop and cloud replicas with classical `X25519` keys, reliable streams, and unconstrained heap memory, and arbitrary asymmetric UAV splits require an explicit subtree coverage invariant during tree resolution so path secrets never leak across partitions.

Second, post-quantum key encapsulation strains small broadcast frames. Because an adversary can record broadcast RF traffic today and decrypt classical `X25519` [27], [28] key exchanges later on a quantum computer, long-lived mission confidentiality calls for hybrid encapsulation with NIST FIPS 203 `ML-KEM-512` [13]. Replacing 32-byte elliptic-curve points with 800-byte `ML-KEM-512` encapsulation keys and 768-byte ciphertexts expands control traffic sharply; adding post-quantum signatures such as NIST FIPS 204 `ML-DSA-44` (2,420 B signatures, 1,312 B public keys) [14] inflates frames further [15]. On ESP-NOW v1 links, where each MAC frame carries at most 250 payload bytes and broadcast frames receive no link-layer acknowledgments [12], every extra public key or curve point translates directly into more fragments and higher drop probability.

Third, microcontroller SRAM is tight and physically exposed. An `ESP32-D0WD-V3` provides 320 KiB of usable DRAM, 8 KiB of `RTC_SLOW_MEM`, and an 8 KiB FreeRTOS `loopTask` stack [17], [51]. A straightforward 16-UAV post-quantum BeeKEM port that pre-allocates four conflict slots per node (`31 × 4 × 800 B = 99,200 B` of `mlkem_ek`) alongside cached direct-path decapsulation keys (`4 × 4 × 1,632 B = 26,112 B` of `mlkem_dk`) takes 128,320 B (125.3 KiB) of DRAM, more than 60% of the heap left after Wi-Fi/ESP-NOW bring-up, while leaving 26.1 KiB of contiguous plaintext lattice secret keys sitting in memory if a vehicle crashes and is recovered [16].

In this paper, we design, implement, and benchmark PQ-BeeKEM on physical `ESP32-D0WD-V3` hardware, combining a partition-tolerant hybrid post-quantum conflict-tree protocol with a causal-keyed AEAD data plane (`Group SMEP-BK`, supporting ChaCha20-Poly1305 [18]–[20] and AES-128-GCM [21]–[24]) and a ten-arena Zero-Idle-DK RAM seed vault.

### A. Contributions and Scope

Our work makes four concrete contributions:

1. *Partition-Tolerant PQ-BeeKEM with Subtree Covered-Mask Resolution and CRDT Revocation:* We adapt conflict-tree CGKA to connectionless broadcast links with runtime-selectable `PQ-Hybrid` (`ML-KEM-512 + X25519 + Ed25519`) and `Classical` (`X25519 + Ed25519`) modes. Combining Lamport-stamped [59] causal parent hashes (`OpId = SHA-256(BKO1_body)[0..16]`) with an exact subtree covered-mask resolution rule (`v.covered_mask == (target_mask & subtree_leaf_mask(x))`) and a monotonic CRDT OR-set `revoked_mask` [58] lets 2-way, 3-way, asymmetric, and interleaved sub-swarms rekey independently while keeping pre-merge traffic unreadable across sibling partitions. Revocations issued inside any partition persist across all later causal merges, and reunited sub-swarms reconverge to an identical SHA-256 `tree_hash` in a single $O(\log N)$ broadcast merge authored directly on an ESP32 leaf (427.08 ms in `PQ-Hybrid` and 325.76 ms in `Classical` for $N=8$).
2. *Memory and Wire Co-Design for 320 KiB SRAM and 250-Byte Frames:* Five optimizations shrink wire size and RAM footprint without reducing cryptographic bit security: (i) dropping the unused root `mlkem_ek` saves 800 B on the wire and in heap per operation; (ii) sharing one per-operation ephemeral `X25519` public key [60] removes $32(m-1)$ B across $m$ copath ciphertexts; (iii) an 8-byte `"SC"` chunk header with an FNV-1a `frame_tag` leaves 242 payload bytes per 250-byte frame; (iv) a four-state `EkKind` allocator (`EK_NONE`, zero-copy Flash `EK_DROM_800`, 32-B self-path `EK_HASH_32`, and sibling-only `EK_HEAP_800`) reduces active $N=8$ `PQ-Hybrid` tree RAM from 125.3 KiB to 6,972 B (6.81 KiB, $-94.5\%$; 2.53, 6.81, and 16.12 KiB at $N = 4, 8, 16$); and (v) Zero-Idle-DK seed vaulting (`Esp32WhiteBoxVault`) [30], [31] keeps only 32-byte path seeds masked across four physical SRAM banks, expanding a 1,632-byte `mlkem_dk` transiently on the heap for roughly 4 ms during decapsulation before `volatile`-wiping it.
3. *Causal-Keyed MAVLink v2 Data Plane (`Group SMEP-BK`, $+35$ B) and Dual-Transport Firmware:* Because disconnected sub-swarms advancing independently would collide on integer MLS epoch numbers, `Group SMEP-BK` tags data packets with a content-addressed 32-bit `key_id = OpId[0..4]` indexing a 4-slot KeyVault ring, paired with collision-free per-sender 96-bit nonces and post-AEAD RFC 6479 anti-replay bitmaps [50]. We build both a Wi-Fi UDP hardware-in-the-loop target enforcing $\le 250$-B `"SC"` datagrams (23.5% static RAM) and a native ESP-NOW broadcast target (`FF:FF:FF:FF:FF:FF`, 23.9% static RAM) with promiscuous RSSI split/merge hysteresis and lowest-active-leaf merge sponsorship.
4. *Cross-Language Validation and On-Silicon Benchmarks:* We verify bit-exact parity across 53 automated Rust tests (including OpenSSL 4.0.3 NIST FIPS 203 KATs, IND-CCA2 ciphertext-tamper checks, and multi-partition backward-secrecy suites), 5 host C++17-to-Rust interop tests against `beekem_esp32.h`, live hardware tests (`esp32_hardware`, 2.95 s across both modes), and physical `ESP32-D0WD-V3` campaigns covering $N \in \{4, 8, 16\}$ scaling, 20-cycle ESP32-authored split/merge runs, and 0%–15% broadcast chunk loss.

---

## II. Related Work and Architectural Comparison

### A. UAV Telemetry, Link-Layer, and Middleware Security

Early studies of MAVLink deployments cataloged passive eavesdropping, waypoint spoofing, and packet-replay attacks on unencrypted telemetry radios [1], [2], [4], motivating symmetric payload encryption proposals such as MAVSec [32]. At neighboring layers, IEEE 802.1AE MACsec protects wired Ethernet segments [33], while Secure ROS 2 (SROS 2) authenticates and encrypts DDS middleware traffic on Linux companion boards using X.509 certificates [34]. Static or pairwise MAVLink wrappers, however, lack dynamic group forward secrecy and member revocation, whereas POSIX DDS stacks do not fit bare-metal or FreeRTOS flight/radio microcontrollers communicating over 250-byte unacknowledged broadcast frames.

### B. MLS, Decentralized CGKA, and BeeKEM Conflict Trees

IETF MLS (RFC 9420 [9], RFC 9750 [10]) established $O(\log N)$ TreeKEM group key management under a serialized commit stream. Follow-on work verified ratchet-tree integrity in TreeSync [39], bounded post-compromise exposure from offline members in Quarantined-TreeKEM [40], examined post-quantum application authentication in MLS [15], and measured amortized post-quantum combiners [41]. Within aerial and wireless testbeds, Dietz *et al.* [11] showed how lost commits and temporary link splits stall standard MLS groups in drone swarms. Soler *et al.* [42] profiled OpenMLS resource costs, Rochford *et al.* [43] reviewed cryptographic scaling limits for autonomous UAS, and Xue *et al.* [44] introduced an asynchronous privacy-preserving UAV TreeKEM construction (`Hide in a Tree`) built on classical primitives and companion-class memory budgets.

Decentralized CGKA constructions drop the central Delivery Service so peers can update keys concurrently. Weidner *et al.*'s DCGKA [35] operates over causal broadcast at the cost of $O(N)$ state growth, while CoCoA [36], FREEK [37], and IETF draft DMLS [38] handle concurrent or forked commits using larger host-resident state graphs. Zelenka and Good's BeeKEM (*Keyhive*) [57] keeps the binary TreeKEM layout during partitions by letting internal nodes accumulate unordered conflict public keys that collapse back to $O(\log N)$ when merged along a causal DAG. Still, Keyhive assumes classical `X25519` arithmetic, reliable document synchronization, and dynamic host heap allocation. Bringing conflict-tree CGKA to `ML-KEM-512` inside 320 KiB of microcontroller SRAM over 250-byte lossy broadcast links, with strict cross-partition backward secrecy under arbitrary asymmetric splits and zero idle plaintext lattice secret keys, is the specific problem PQ-BeeKEM addresses.

### C. Post-Quantum Cryptography on Constrained Microcontrollers

On point-to-point transport links, KEMTLS [45] replaces TLS 1.3 handshake signatures with KEM decapsulation. On ESP32 hardware, Espressif's `esp-pqc` component [46] integrates `liboqs` for pairwise hybrid TLS 1.3 evaluation (noting that ESP32 lacks hardware key storage for large PQC keys), and Blanco-Romero *et al.* [47] measured `wolfSSL` DTLS 1.3 with `ML-KEM-512` and `ML-DSA-44` over IP sockets. Those stacks secure 1-to-1 sessions rather than decentralized broadcast groups and keep private keys unmasked in contiguous RAM. Table I compares PQ-BeeKEM against prior UAV, MLS/CGKA, and embedded PQC designs.

**TABLE I. Architectural Comparison of UAV Telemetry Security, MLS/DCGKA Protocols, and Embedded PQC Systems**

| Approach | Protected Boundary | Swarm Split & Merge | PQC Confidentiality | $\le 250$-B Broadcast Support | Embedded Key-RAM Scope |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Unsigned / Signed MAVLink v2 [5], [6] | MAVLink framing | Static PSK (no split FS/BS) | None (CRC / SHA-256) | 1-frame stateless | Plaintext static secret |
| MAVSec [32] / MACsec [33] / SROS 2 [34] | MAVLink / LAN / DDS | Pairwise or static PKI | Classical only | LAN / RTPS MTU | Plaintext / POSIX OS RAM |
| RFC 9420 MLS / OpenMLS [9], [42] | E2E group messaging | Breaks on concurrent split | Extensible (large tree) | Requires ordered stream | Plaintext heap (~MB) |
| UAV MLS (Dietz [11], Xue [44]) | Aerial swarm group | Loss study / async leader | Classical TreeKEM | Sim / IP datagrams | Companion RAM; unmasked |
| DCGKA / CoCoA / FREEK / DMLS [35]–[38] | Decentralized CGKA | Fork/concurrent tolerant | Classical / theoretical | Large host messages | Host RAM; no MCU port |
| Keyhive BeeKEM (Zelenka & Good [57]) | Local-first group DAG | Causal conflict-tree merge | Classical (`X25519`) | Reliable sync documents | Dynamic host heap; unmasked |
| KEMTLS [45] / `esp-pqc` [46] / DTLS [47] | Pairwise TLS/DTLS 1.3 | 1-to-1 session only | `ML-KEM` / `ML-DSA` | TCP/IP records | Plaintext RAM; no group |
| **PQ-BeeKEM + SMEP-BK (this work)** | **Broadcast MAVLink + L2/L3** | **2/3-way Split + $O(\log N)$ Merge + Strict BS** | **`ML-KEM-512 + X25519` (`PQ-Hybrid`)** | **8-B `"SC"` ($\le 250$ B) + $2\times$ Jitter + ESP-NOW** | **6.81 KiB Tree ($-94.5\%$) + 10-Arena Vault (0 B idle `dk`)** |

---

## III. System and Threat Model

### A. System and Dual-Transport Radio Model

We model a swarm of $N \in \{2, 4, 8, 16\}$ UAVs provisioned offline before flight (`beekem_keygen`). Every vehicle receives a fixed mission `group_id`, the public swarm roster (32-byte `Ed25519` verifying keys [25], [26], 32-byte `X25519` leaf public keys [28], and 800-byte `ML-KEM-512` leaf encapsulation keys [13] pinned in zero-copy SPI Flash DROM), and only its own 32-byte private leaf and signing seeds. No peer private seed is ever placed on another drone. Because each leaf index $i \in \{0,\dots,N-1\}$ is bound to a fixed `Ed25519` identity in DROM, spoofing a Wi-Fi MAC address or MAVLink `SYSID` does not allow one drone to impersonate another or re-enter under a fresh alias.

To support repeatable packet-loss injection alongside standalone Layer-2 broadcast deployment on the same `ESP32-D0WD-V3` SoC (dual-core Xtensa LX6 at 240 MHz, 320 KiB DRAM [17]), the firmware compiles in two transport configurations that share identical `PQ-BeeKEM`, `Group SMEP-BK`, `"SC"` chunking, and `10-Arena` KeyVault code:

1. `esp32dev` (*Wi-Fi UDP $\le 250$-B Hardware-in-the-Loop Testbench*): Communicates over 2.4 GHz IEEE 802.11n UDP between physical `ESP32-D0WD-V3` `Leaf #3` and the Rust multi-UAV harness (`beekem_eval` running sibling leaves `#0..N-1`), capping every UDP payload at 250 B to match ESP-NOW v1 framing.
2. `esp32dev_espnow` (*Native ESP-NOW Layer-2 Broadcast*): Sends connectionless IEEE 802.11 vendor action frames to the broadcast MAC `FF:FF:FF:FF:FF:FF` (`esp_now_send` [12]) and attaches an `esp_wifi_set_promiscuous_rx_cb` callback to sample per-peer RSSI (in dBm) for autonomous split/merge hysteresis without an access point or IP stack.

### B. Adversaries and Security Assumptions

Our security model considers three adversary capabilities.

1. *Active Network and Harvest-Now-Decrypt-Later (HNDL) Adversary:* Under a Dolev-Yao wireless channel [48], an external attacker may eavesdrop on all 2.4 GHz broadcasts, archive traffic for future quantum decryption, drop or reorder packets, replay old frames, or inject forged control (`BKO1`, `BKB1`, `BKQ1`) and data (`Group SMEP-BK`) messages. Hybrid `ML-KEM-512` (IND-CCA2) [13] combined with `X25519` [28] protects recorded key exchanges against quantum recovery, while 64-byte `Ed25519` signatures [26] authenticate live control operations without the 11-chunk fragmentation penalty of 2,420-byte `ML-DSA-44` signatures on 250-byte links [14], [15]. Wideband RF jamming and battery-exhaustion floods fall outside cryptographic scope.
2. *Partitioned Sub-Swarms and Captured Nodes (Cross-Partition Backward Secrecy and CRDT PCS):* When a swarm divides into disjoint sub-swarms $A$ and $B$, members of $A$ must not be able to compute $B$'s pre-merge traffic keys or decrypt recorded pre-merge frames $M_B$ even after $A$ and $B$ reunite and run a causal merge `Op_M` to derive a shared key $K(\mathrm{Op}_M)$ (and symmetrically for $B$ against $M_A$). If a drone $r$ is physically captured, setting its bit in `revoked_mask` (`revoked_mask |= (1 << r)`) locks $r$ out of the local sub-swarm immediately (`0`-operation post-compromise security), and CRDT OR-set monotonicity preserves that exclusion across all later causal merges.
3. *Single-Bank SRAM Readout Adversary:* If a recovered drone undergoes partial memory inspection or automated scanning for contiguous private keys in DRAM [16], the Zero-Idle-DK KeyVault keeps zero bytes of idle plaintext 1,632-byte `ML-KEM-512` decapsulation keys in DRAM and splits 32-byte seeds across four physical memory regions (`DRAM_SRAM2`, 32-bit `IRAM_SRAM0`, `SRAM1_DMA`, and `RTC_SLOW_MEM`). Software share scattering does not protect against a simultaneous full-chip JTAG or DMA dump (which requires burning ESP32 `JTAG_DISABLE`, Flash Encryption, and Secure Boot eFuses), nor against oscilloscope Differential Power/Computation Analysis (DPA/DCA) or electromagnetic probing [49].

---

## IV. Decentralized PQ-BeeKEM Protocol and Causal Framing Design

### A. Group SMEP-BK Causal Data Framing (+35 B) and Generic Envelope (+26 B)

Standard MLS data headers identify group keys by a 16-bit sequential `epoch` counter. In a split UAV swarm, sequential counters break: two sub-swarms branching independently from Genesis `Op_0` both increment to step 1 under distinct keys, and two nodes sponsoring concurrent merges during reunification produce distinct valid keys at the same Lamport height.

PQ-BeeKEM avoids counter collisions by tagging each data frame with a content-addressed 32-bit `key_id` taken from the leading four bytes of the operation's SHA-256 digest (`key_id = OpId[0..4]`). Fig. 1 shows the `Group SMEP-BK` MAVLink v2 frame ($N + 47$ B total, adding 35 B over unsigned MAVLink v2) alongside the generic L2/L3 caller-header envelope ($+26$ B) and the 8-byte `"SC"` broadcast chunker.

![PQ-BeeKEM Group SMEP-BK causal-keyed MAVLink v2 data frame (+35 B), generic L2/L3 caller-header envelope (+26 B), and 8-byte SC 250-byte broadcast chunker.](figures/beekem_frame_structure.svg)

*Fig. 1. Wire layouts of (a) the `Group SMEP-BK` MAVLink v2 frame ($N+47$ B total; $+35$ B over unsigned MAVLink v2, maximum payload $N=220$ B), binding a 16-byte causal BeeKEM header (`group_id`, content-addressed `key_id = OpId[0..4]`, `flags|cipher`, `sender_leaf`, `counter`) into 22 bytes of AAD and a per-sender 96-bit nonce; (b) the generic caller-header L2/L3 envelope ($+26$ B); and (c) the 8-byte `"SC"` broadcast chunk header (242 B payload per chunk within ESP-NOW's 250-byte MTU).*

`Group SMEP-BK` wraps the 3-byte little-endian MAVLink `InnerMsgID` and $N$-byte payload $P$ inside a MAVLink v2 container (`STX = 0xFD`, incompatibility bit `INC = 0x80`, outer message ID `0x00FE00` [5]) followed by a 16-byte BeeKEM header $H_{\mathrm{BK},16\,\mathrm{B}}$ (`group_id` 2 B BE, `key_id` 4 B, `flags[7:4]|cipher[3:0]` 1 B, `sender_leaf` 1 B, and monotonic per-key `counter` $C$ 8 B BE). Six outer header bytes and $H_{\mathrm{BK},16\,\mathrm{B}}$ form the 22-byte Additional Authenticated Data (AAD):

$$
A_{\mathrm{BK}} = \mathrm{STX} \parallel \mathrm{INC} \parallel \mathrm{CMP} \parallel \mathrm{SEQ} \parallel \mathrm{SYSID} \parallel \mathrm{COMPID} \parallel H_{\mathrm{BK}, 16\,\mathrm{B}}.
$$

From the root secret of causal head $\mathrm{Op}$, HKDF-SHA256 [29] derives a 32-byte traffic key $K_{\mathrm{Op}}$ and a 3-byte `KeySalt`. Embedding `sender_leaf` into the 96-bit nonce prevents multi-sender counter collisions without adding wire bytes:

$$
\nu = \mathrm{KeySalt}_{3\,\mathrm{B}} \parallel \mathrm{sender\_leaf}_{1\,\mathrm{B}} \parallel C_{8\,\mathrm{B}},
$$

$$
(X, T) = \mathrm{AEAD.Encrypt}(K_{\mathrm{Op}}, \nu, A_{\mathrm{BK}}, \mathrm{InnerMsgID} \parallel P).
$$

Each drone keeps a 4-slot causal traffic key ring in KeyVault `Arenas 0..3`, indexed by `(key_id, KeySalt, SmepAntiReplay_16)`. Out-of-order broadcast packets straddling key rotations or simultaneous double-merge branches therefore decrypt in 0 RTT. Per-sender 64-packet anti-replay bitmaps (RFC 6479 [50]) run a read-only window check prior to AEAD decryption and advance state only after tag verification passes, so forged high-counter packets cannot shift a legitimate sender's window. For non-MAVLink L2/L3 traffic with caller header $H$ ($\le 54$ B on ESP32), `SecL2L3Frame` appends `2 B SID + 8 B Counter + 16 B Tag` ($+26$ B) under $A_{\mathrm{generic}} = H \parallel \mathrm{SID} \parallel C$.

### B. Causal Operation DAG, Conflict-Key Tree, and Exact Covered-Mask Resolution

PQ-BeeKEM places $N \in \{2, 4, 8, 16\}$ swarm members at even indices $2i$ of a left-balanced binary array tree with $2N - 1 \le 31$ nodes and depth $D = \log_2 N \le 4$ [9], [57]. Instead of overwriting a single public key at each internal node, node $x$ holds a bounded conflict set $\mathcal{V}(x)$ of up to `MAX_CONFLICT_KEYS = 4` concurrent `NodeVersion` entries:

$$
v = \langle \mathrm{origin\_op}, \mathrm{lamport}, \mathrm{covered\_mask}, \mathrm{x25519\_pk}, \mathrm{EkStorage} \rangle.
$$

Key rotations, partition splits, permanent revocations, and merges all travel as self-contained signed `BKO1` operations over a causal DAG. Each operation is addressed by $\mathrm{OpId} = \mathrm{SHA\text{-}256}(\mathrm{BKO1\_unsigned})[0..16]$ and lists $k \in \{1..4\}$ parent `OpId`s, a Lamport clock $L = 1 + \max_{p \in \mathrm{parents}} L(p)$ [59], a temporary 16-bit `absent_mask` for unreachable peers, and a permanent CRDT OR-set `revoked_mask` [58]:

$$
\mathrm{revoked\_mask}(\mathrm{Op}) = \mathrm{local\_revoked} \;\cup\; \bigcup_{p \in \mathrm{parents}(\mathrm{Op})} \mathrm{revoked\_mask}(p).
$$

Because bitwise OR is associative, commutative, and idempotent, a compromised drone revoked in one partition stays excluded across every subsequent merge. Fig. 2 traces an 8-UAV swarm through split, independent rekeying, conflict-tree formation on re-encounter, and single-operation $O(\log N)$ merge.

![PQ-BeeKEM partition-tolerant split, independent sub-swarm rekey, conflict-tree re-encounter, and 1-op O(log N) causal merge lifecycle.](figures/beekem_split_merge_flow.svg)

*Fig. 2. Four-stage PQ-BeeKEM split-and-merge lifecycle ($N=8$): (1) Unified swarm at `Op_0`; (2) RF partition (`absent_mask`) into independent Sub-Swarms $A=\{0..3\}$ (`Op_A`) and $B=\{4..7\}$ (`Op_B`), each rotating mission keys while retaining CRDT revocations; (3) Mid-air re-encounter (`BKB1` RSSI $\ge -82$ dBm $\times 3$ streak + `BKQ1` missing-parent sync), forming a 2-version conflict set at Root 7 (`NO_KEY` status 2 on foreign ops, preserving cross-partition backward secrecy); and (4) Single $O(\log N)$ broadcast merge `Op_M` (`parents = [Op_A, Op_B]`, 5,098 B / 22 chunks in `PQ-Hybrid`, 427.1 ms on ESP32), collapsing conflicts to a unified key while keeping pre-merge $M_A, M_B$ unreadable across partitions.*

#### 1) Exact Subtree Covered-Mask Resolution and Cross-Partition Backward Secrecy

Adapting conflict-key TreeKEM to asymmetric or multi-way partitions requires care during copath resolution. When author leaf $a$ creates an operation for active target mask $T = \mathrm{all\_leaves}(N) \setminus (\mathrm{absent\_mask} \cup \mathrm{revoked\_mask})$, each step $p_d$ along $a$'s direct path must resolve copath sibling $c_d$ into a minimal set of node versions covering $T \cap \mathrm{Sub}(c_d)$, where $\mathrm{Sub}(x)$ denotes the leaf bitmask of subtree $x$.

Testing only whether $|\mathcal{V}(x)| = 1$ fails in two opposite ways. If an earlier partial-partition update installed a single version $v \in \mathcal{V}(x)$ while omitting an absent leaf $j \in \mathrm{Sub}(x)$ ($j \notin v.\mathrm{covered\_mask}$), encrypting a later merge's path secret to $v$ leaves honest drone $j$ unable to decapsulate (completeness failure). Conversely, if $v.\mathrm{covered\_mask}$ still includes a foreign-partition or newly excluded leaf $q \notin T$, encapsulating to $v$ hands the new sub-swarm secret to $q$ (backward/forward secrecy violation). PQ-BeeKEM therefore resolves $x$ directly if and only if its single unconflicted version matches the required active subset of $\mathrm{Sub}(x)$:

$$
\mathrm{resolve}(x, T) = \begin{cases} \emptyset, & \text{if } T \cap \mathrm{Sub}(x) = \emptyset, \\ \{(x, v)\}, & \text{if } |\mathcal{V}(x)| = 1 \text{ and } v.\mathrm{covered\_mask} = T \cap \mathrm{Sub}(x), \\ \{(\ell(x), v_\ell)\} \text{ or descend } \ell(x) \cup r(x), & \text{otherwise.} \end{cases}
$$

When applying $\mathrm{Op}$, every direct-path node $p_d$ records a version $v^*$ with $v^*.\mathrm{covered\_mask} = T \cap \mathrm{Sub}(p_d)$ and prunes all versions in $\mathcal{V}(p_d)$ that are causal ancestors of `Op.parents` (evicting the oldest `(lamport, OpId)` entry if $|\mathcal{V}(p_d)| > 4$). Two properties follow directly:

- *Split Isolation (`Op_A` on $T_A = \{0..3\}$, `Op_B` on $T_B = \{4..7\}$):* Because $T_A \cap \mathrm{Sub}(11) = \emptyset$, `Op_A` emits zero ciphertexts toward right-half subtree `Node 11`. When $A$ and $B$ later meet and pull `Op_A` and `Op_B` via `BKQ1`, drones in $B$ verify `Op_A`'s `Ed25519` signature, insert its public versions into their conflict sets—reaching an identical SHA-256 `tree_hash` across all 8 drones regardless of packet arrival order—and return `NO_KEY` (`status = 2`). Neither partition obtains the other's pre-merge key.
- *Logarithmic Re-Merge (`Op_M` with `parents = [Op_A, Op_B]`, $T_M = \{0..7\}$):* Sponsor `#3` draws a fresh random `leaf_secret` and derives fresh path secrets `ps_0 -> ps_1 -> ps_2 -> ps_root`. At copath `Node 11`, `Op_B`'s version has $|\mathcal{V}(11)| = 1$ and $\mathrm{covered\_mask} = \{4..7\} = T_M \cap \mathrm{Sub}(11)$, so `resolve` encrypts once to `Node 11` rather than descending to four individual leaves, keeping merge size at $O(\log N)$ (3 ciphertexts at $N=8$). All 8 drones derive $K(\mathrm{Op}_M)$, while one-way HKDF derivation prevents members of $A$ from inverting `Op_M` to recover `Op_B`'s pre-merge root secret.

#### 2) Broadcast Beacon Hysteresis (`BKB1`), DAG Pull (`BKQ1`), and Merge Sponsorship

To prevent brief multipath fades from triggering split/merge thrashing on raw radio links, each drone broadcasts a 1 Hz signed `BKB1` beacon (96–144 B, one unfragmented frame) carrying `(group_id, sender_leaf, lamport, n_heads, frontier_heads[1..4], tree_hash[0..8], active_mask, revoked_mask)` and a 64-byte `Ed25519` signature. A peer is marked `absent` only after 4,000 ms without either `BKB1` beacons or `SMEP-BK` telemetry. Conversely, observing a foreign causal head in `BKB1` triggers a 24-byte `BKQ1` parent-sync request and merge eligibility only after three consecutive valid beacons from that peer measure at least $-82\text{ dBm}$ RSSI. Once missing parents arrive and the local DAG frontier holds multiple heads, the active non-revoked member with the lowest leaf index broadcasts `Op_M` immediately while the second-lowest waits 350 ms; this deterministic rule avoids election traffic, and the 4-slot `key_id` ring absorbs rare two-sponsor races without dropping data frames.

### C. Minimalist Post-Quantum Hybrid Wire Co-Design and 250-Byte Chunking

Lifting BeeKEM naively to `ML-KEM-512 + X25519` wastes substantial airtime on 250-byte links. We trim the `BKO1` wire format (20-byte header: `"BKO1" || group_id || mode || op_flags || author_leaf || lamport || absent_mask || revoked_mask || n_parents || n_pks || n_cts`) in three places:

1. *Omitting the Root `mlkem_ek` ($-800$ B Wire and Heap per Op):* Copath resolution in binary TreeKEM addresses only strict descendants of the root (`0..2N-2`); no operation ever encapsulates a ciphertext to `root_idx = 2N-2`. Skipping the 800-byte `mlkem_ek` on the root direct-path entry (33 B root record versus 833 B at lower levels) removes 800 B (more than three ESP-NOW frames) from every `BKO1` operation at zero cryptographic cost.
2. *Sharing One Ephemeral `X25519` Key per Operation ($-32(m-1)$ B):* Instead of attaching a separate 32-byte ephemeral `X25519` public key to each of the $m$ copath ciphertexts, the author generates one operation-wide ephemeral pair `(op_eph_sk, op_eph_pk)` (serialized once as 32 B whenever `n_cts > 0`) and domain-separates each target `(u, origin_op[0..4])` inside an HPKE-style [60] hybrid combiner:

   $$
   \mathrm{ss}_{\mathrm{X},u} = \mathrm{X25519}(\mathrm{op\_eph\_sk}, v_u.\mathrm{x25519\_pk}), \quad (\mathrm{ct}_{\mathrm{PQ},u}, \mathrm{ss}_{\mathrm{PQ},u}) = \mathrm{ML\text{-}KEM\text{-}512.Encaps}(v_u.\mathrm{mlkem\_ek}),
   $$

   $$
   M_u = \mathrm{HKDF\text{-}SHA256}\!\left(\mathrm{ss}_{\mathrm{X},u} \parallel \mathrm{ss}_{\mathrm{PQ},u},\; \text{"BEEKEM-WRAP"} \parallel u_{2\,\mathrm{B}} \parallel v_u.\mathrm{origin\_op}_{0..4}\right).
   $$

   Each copath ciphertext entry then occupies 806 B (`2 B` `node_idx` + `4 B` `target_op_prefix` + `768 B` `mlkem_ct` + `32 B` XOR-masked `path_secret`) in `PQ-Hybrid`, or 38 B in `Classical`. At $N = 8$ ($D = 3$), a full `PQ-Hybrid` `BKO1` operation drops from 5,978 B (26 chunks) to 5,082 B (21 `"SC"` chunks), a 2-way split update (`absent = 0x00F0`, 2 ciphertexts) takes 4,276 B (18 chunks), and a `Classical` update takes 378 B (2 chunks).
3. *8-Byte `"SC"` Chunker (242 B Payload/Frame) and Jittered Broadcast:* Control frames larger than 250 B are split using an 8-byte `"SC"` header (`"SC" || gid[2B] || idx[1B] || total[1B] || last_len[1B] || frame_tag[1B]`), carrying 242 payload bytes per frame (4 B more per chunk than 12-byte chunk headers). Receivers track up to 64 chunks (15,488 B) with a 64-bit `received_mask` and reject cross-frame chunk splicing via the 8-bit folded FNV-1a `frame_tag`. Because broadcast ESP-NOW frames have no MAC ACK, senders can transmit each control burst $R \in \{1, 2\}$ times with 12–25 ms random inter-burst jitter, relying on `OpId` and chunk-bitmap deduplication at receivers.

---

## V. Minimalist Tree Storage and Ten-Arena Seed-Vaulted RAM Protection on ESP32

### A. Four-State `EkKind` Tree Compression and Zero-Idle-DK Seed Vaulting

Fitting post-quantum conflict sets into 320 KiB of ESP32 DRAM without blowing the 8 KiB `loopTask` stack requires tailoring how public and private lattice keys live in memory. Fig. 3 contrasts naive static PQ conflict-tree storage (128,320 B / 125.3 KiB) against the `EmbeddedBeeKem` layout in `beekem_esp32.h` (6,972 B / 6.81 KiB at $N=8$, a 94.5% SRAM reduction).

![Minimalist PQ-BeeKEM memory architecture on ESP32-D0WD-V3 reducing active SRAM by 94.5% (125.3 KiB down to 6.81 KiB at N=8) with zero idle plaintext ML-KEM-512 decapsulation keys.](figures/beekem_memory_architecture.svg)

*Fig. 3. `PQ-BeeKEM` memory layout on `ESP32-D0WD-V3` ($N=8$, `Leaf #3`): replacing a 128,320 B (125.3 KiB) static PQ conflict-tree and `mlkem_dk` cache with four `EkKind` storage classes (`EK_NONE` at the root, zero-copy Flash `EK_DROM_800` at genesis peer leaves, 32-B SHA-256 `EK_HASH_32` along the node's own direct path, and dynamic `EK_HEAP_800` only at active sibling copath targets) plus 128 B of vaulted path seeds (0 B idle `mlkem_dk`), yielding 6,972 B (6.81 KiB) of active TreeRAM ($-94.5\%$).*

Each `NodeVersion` tags its post-quantum key storage with one of four `EkKind` states while preserving bit-identical `tree_hash` values with full Rust nodes:

1. `EK_NONE` (*Tree Root, 0 B PQ Heap*): Because the root carries no `mlkem_ek`, root versions allocate no lattice buffer.
2. `EK_DROM_800` (*Genesis Peer Leaves, 0 B DRAM*): The 16 pre-provisioned 800-byte leaf encapsulation keys (12,800 B total) live in `const` SPI Flash `.rodata` mapped through the ESP32 `DROM` cache [51]. Genesis leaf versions hold a `const uint8_t*` DROM pointer and allocate heap only when a peer rotates its leaf key in flight.
3. `EK_HASH_32` (*Own Leaf and Direct Path, 32 B Inline vs. 800 B Heap*): In TreeKEM, peers encapsulate ciphertexts to *sibling* subtrees rather than to a receiver's own leaf or direct-path ancestors; along its own path, the receiver only decapsulates using its private seeds. A node therefore needs the `mlkem_ek` values along `[my_leaf, my_direct_path]` solely to compute the bottom-up Merkle `tree_hash`:

   $$
   H_{\mathrm{ver}}(v) = \mathrm{SHA\text{-}256}\!\left(v.\mathrm{origin\_op} \parallel v.\mathrm{lamport} \parallel v.\mathrm{covered\_mask} \parallel v.\mathrm{x25519\_pk} \parallel \mathrm{SHA\text{-}256}(v.\mathrm{mlkem\_ek})\right).
   $$

   Defining $H_{\mathrm{ver}}(v)$ over $\mathrm{SHA\text{-}256}(v.\mathrm{mlkem\_ek})$ in both Rust and C++ lets the ESP32 hash its own-path `mlkem_ek` once on creation or receipt, store the 32-byte digest inline (`EK_HASH_32`), and free the 800-byte key immediately, saving 768 B per level with no change to `tree_hash`.
4. `EK_HEAP_800` (*Active Sibling Subtrees Only*): Dynamic 800-byte heap buffers (`new uint8_t[800]`) are allocated only for non-root sibling internal nodes and rotated peer leaves (4 nodes = 3,200 B in steady-state $N=8$), and are released via `delete[]` as soon as a causal merge prunes dominated conflict versions.
5. *Zero-Idle-DK Seed Vaulting (`PqDecapsBuf` Transient Heap):* Rather than keeping 1,632-byte `ML-KEM-512` decapsulation keys in DRAM (26,112 B across four conflict slots), the ESP32 seals only four 32-byte `level_secrets[0..3]` (128 B total) in KeyVault `Arenas 5..8`. When `process_op` or `create_op` runs, one heap-allocated `PqDecapsBuf` (`1,632 B dk + 800 B ek = 2,432 B`) expands `(d, z) = HKDF(path_secret, "BEEKEM-MLKEM-DZ")` in ~4 ms, performs FIPS 203 decapsulation with IND-CCA2 implicit rejection $K_{\mathrm{rej}} = H(z \parallel c)$ [13], and is `volatile`-wiped and freed before the call returns.

### B. Ten-Arena Physical Memory Scattering (`Esp32WhiteBoxVault`)

Despite the legacy class name `Esp32WhiteBoxVault`, our vault is an experimental software key-masking and multi-bank share-scattering mechanism, not a formally side-channel-resistant white-box cipher [30], [49]. Fig. 4 shows the ten-arena layout across the `ESP32-D0WD-V3` memory map.

![ESP32-D0WD-V3 10-arena physical memory scattering across DRAM, 32-bit IRAM, SRAM1 DMA, and RTC_SLOW memory for PQ-BeeKEM.](figures/esp32_key_protection.svg)

*Fig. 4. Ten-arena physical memory scattering and PQ-BeeKEM key lifecycle on `ESP32-D0WD-V3` (5,120 B per bank, 62.5% of 8,192 B `RTC_SLOW_MEM`, 20,480 B total across four physical banks): `Arenas 0..3` hold the 4-slot causal `key_id` traffic ring, `Arena 4` seals the `Ed25519` signing seed, `Arenas 5..8` seal direct-path `level_secrets[0..3]` (0 B idle `mlkem_dk`), and `Arena 9` holds auxiliary PQ seed state.*

Every 32-bit secret word $K[w]$ ($w \in \{0,\dots,7\}$) is XOR-split across four stored Boolean shares [31] and a runtime binding word $S_{\mathrm{bind}}[w]$:

$$
K[w] = S_0[\pi(w)] \oplus S_1[\pi(w)] \oplus S_2[\pi(w)] \oplus S_3[\pi(w)] \oplus S_{\mathrm{bind}}[w].
$$

Each of the 10 arenas holds sixteen 32-byte slots per bank (512 B per arena; one live slot surrounded by 15 high-entropy chaff slots [52]), placing 5,120 B in each of four distinct regions: `Bank 0` in `DRAM_SRAM2`, `Bank 1` in 32-bit word-addressed `IRAM_SRAM0` (where unaligned byte reads trap on Xtensa [51]), `Bank 2` in `SRAM1_DMA` heap, and `Bank 3` in `RTC_SLOW_MEM` (62.5% of 8,192 B, in the RTC power domain [17]). Every AEAD packet or `BKO1` seed extraction samples three fresh hardware TRNG words $\Delta_0, \Delta_1, \Delta_2$ from `esp_random()` [53], sets $\Delta_3 = \Delta_0 \oplus \Delta_1 \oplus \Delta_2$ so $\bigoplus_{j=0}^3 \Delta_j = 0$, hops to a new random slot, and overwrites the old slot with TRNG noise. AES-128 uses byte-masked S-Boxes whose mask propagates cleanly across `ShiftRows` and `MixColumns` [21], [22], whereas ChaCha20-Poly1305 avoids table-lookup cache-timing leakage [55] and retains a 256-bit key against Grover search [56], subject as always to strict nonce uniqueness [24], [54].

---

## VI. Experimental Evaluation on Physical ESP32-D0WD-V3

### A. Experimental Testbed and Dual-Firmware Footprint

Table II lists the hardware setup, compiler versions, and compiled static RAM/Flash usage for both ESP32 firmware targets (`esp32dev` Wi-Fi UDP $\le 250$-B testbench and `esp32dev_espnow` native ESP-NOW broadcast). All PQ-BeeKEM experiments ran on a physical `ESP32-D0WD-V3` board (`/dev/cu.usbserial-0001`, `192.168.122.66:14555`, MAC `40:22:D8:5D:47:18`), with raw measurements logged in `logs/beekem_eval_phase2_pq.json` and `logs/beekem_eval_phase1.json` alongside our earlier AEAD baseline in `logs/smep_v2_validation_manifest.json`.

**TABLE II. Experimental Testbed Hardware, Toolchains, and Compiled Dual-Transport `PQ-BeeKEM` Firmware Footprints**

| Parameter | Embedded Swarm UAV Leaf (`Leaf #3`) | Swarm Evaluation Host (`Leaves #0..N-1`) |
| :--- | :--- | :--- |
| **Hardware Platform / SoC** | Espressif `ESP-WROOM-32` (`ESP32-D0WD-V3` rev 3.0) [17] | Apple Silicon Mac (`Apple M5`, `aarch64-apple-darwin`) |
| **Carrier & Interface** | `ESP32-DevKitC`; Silicon Labs `CP2102` UART (`/dev/cu.usbserial-0001`) | 16 GB unified RAM; macOS (`rustc 1.97.1`, Cargo `--release`) |
| **CPU & Clock** | Dual-core 32-bit Xtensa LX6 @ 240 MHz | Single-core user-space Rust harness (`beekem_eval`) |
| **Compiler Toolchain** | PlatformIO `espressif32`, Arduino ESP32, Xtensa GCC `8.4.0+2021r2-patch5` | Pure Rust FIPS 203 `ML-KEM-512`, `ed25519-dalek` 2.2, `x25519-dalek` 2.0 |
| **Firmware 1 (`esp32dev` UDP $\le 250$ B)** | Static RAM: **76,944 / 327,680 B (23.5%)**; Flash: **827,157 / 1,310,720 B (63.1%)** | Live Wi-Fi UDP enforcing strict $\le 250$-B `"SC"` chunks |
| **Firmware 2 (`esp32dev_espnow` L2)** | Static RAM: **78,464 / 327,680 B (23.9%)**; Flash: **823,601 / 1,310,720 B (62.8%)** | Native `FF:FF:FF:FF:FF:FF` ESP-NOW + promiscuous RSSI hook |
| **Vault & Heap Headroom** | `RTC_SLOW`: **5,120 / 8,192 B (62.5%)**; Free Heap ($N=4..16$ PQ): **198.8–207.8 KiB** | Boot Genesis Init ($N=8$ `PQ-Hybrid` on silicon): **329.18 ms** |

Both dual-mode (`Classical` + `PQ-Hybrid`) images, which bundle pure C++ FIPS 203 `ML-KEM-512`, `X25519`, `Ed25519`, `Group SMEP-BK` AEAD, the 10-arena KeyVault, and the 12,800-byte DROM `ML-KEM-512` roster, use under 24.0% of static SRAM and 63.1% of flash, leaving roughly 200 KiB of free heap during operation without stack pressure on the 8 KiB `loopTask`.

### B. Data-Plane AEAD Microbenchmarks (Host and ESP32-D0WD-V3)

After a `BKO1` update installs a traffic key into KeyVault `Arenas 0..3`, per-frame `Group SMEP-BK` encryption and decryption execute purely symmetric AEAD. Tables III and IV report 10,000-iteration host benchmarks on Apple Silicon and 500-iteration on-device `ESP32-D0WD-V3` timings (28-byte payload, timed via `esp_timer_get_time()`, including KeyVault share reconstruction, TRNG slot hopping, and buffer zeroization).

**TABLE III. Rust Host AEAD Data-Plane Microbenchmarks (Apple Silicon macOS; 10,000 Iterations per Configuration)**

| MAVLink Message | Payload (B) | Cipher Suite | Encapsulate (µs) | Decode (µs) | Combined (µs) | Loop Rate (iter/s) |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: |
| `Heartbeat` (Msg 0) | 9 | ChaCha20-Poly1305 | 0.727 | 0.668 | 1.396 | 650,057 |
| `Heartbeat` (Msg 0) | 9 | AES-128-GCM | 1.057 | 1.016 | 2.074 | 469,806 |
| `Attitude` (Msg 30) | 28 | ChaCha20-Poly1305 | 0.723 | 0.680 | 1.403 | 640,741 |
| `Attitude` (Msg 30) | 28 | AES-128-GCM | 1.241 | 1.190 | 2.430 | 403,086 |
| `GlobalPosInt` (Msg 33) | 28 | ChaCha20-Poly1305 | 0.529 | 0.613 | 1.143 | 809,894 |
| `GlobalPosInt` (Msg 33) | 28 | AES-128-GCM | 1.160 | 1.133 | 2.293 | 427,183 |
| `CommandLong` (Msg 76) | 33 | ChaCha20-Poly1305 | 0.486 | 0.444 | 0.930 | 990,372 |
| `CommandLong` (Msg 76) | 33 | AES-128-GCM | 1.347 | 1.321 | 2.668 | 367,680 |

**TABLE IV. Physical `ESP32-D0WD-V3` AEAD Data-Plane Microbenchmarks (One Run of 500 Iterations per Configuration, 28-Byte Payload)**

| Configuration | Encrypt (µs) | Decrypt (µs) | Combined (µs) | Derived Rate (pairs/s) | Encryption Speedup |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Software AES-128-GCM | 660.4 | 661.4 | 1,321.7 | 757 | 1.00× |
| Software AES-128-GCM with KeyVault | 666.8 | 667.6 | 1,334.4 | 749 | 0.99× |
| AES-128-GCM with Hardware AES | 146.7 | 148.2 | 294.9 | 3,391 | 4.50× |
| Software ChaCha20-Poly1305 | 61.6 | 62.4 | 123.9 | 8,069 | 10.72× |
| ChaCha20-Poly1305 with KeyVault | 110.1 | 110.9 | 221.0 | 4,524 | 6.00× |
| Generic L2/L3 Envelope + ChaCha20 + Vault | 112.5 | 113.5 | 226.0 | 4,426 | 5.87× |

On `ESP32-D0WD-V3`, vaulted ChaCha20-Poly1305 encrypts a 28-byte attitude payload in 110.1 µs (4,524 encrypt/decrypt pairs/s, well above standard 50 Hz telemetry rates). It beats hardware-assisted AES-128-GCM (146.7 µs) because the ESP32 accelerates raw AES block rounds in silicon but still evaluates $\mathrm{GF}(2^{128})$ `GHASH` multiplication in software [17].

### C. Campaign A: Classical vs. PQ-Hybrid Swarm Scaling ($N = 4, 8, 16$)

To measure how tree size and post-quantum encapsulation scale on silicon, `beekem_eval` reconfigured the live `ESP32-D0WD-V3` across $N \in \{4, 8, 16\}$ leaves in both `Classical` and `PQ-Hybrid` modes (`BKC0`) and ran 20 consecutive over-the-air `BKO1` updates per point (120 hardware operations total, all converging to bit-identical `tree_hash` values). Table V lists active `TreeRAM`, free heap, `BKO1` wire size, stage-by-stage ESP32 CPU latency, and round-trip time (RTT).

**TABLE V. Physical `ESP32-D0WD-V3` Swarm Scaling: Minimalist `PQ-Hybrid` vs. `Classical` BeeKEM ($N = 4, 8, 16$; 20 Live Ops/Config; 0 B Idle `mlkem_dk`)**

| Mode & Swarm Size ($2N-1$ Nodes) | Active `TreeRAM` (B) | PQ `mlkem_ek` Heap (B) | Free Heap (B) | `BKO1` Wire ($\le 250$-B `"SC"` Chunks) | `Ed25519` Verify (ms) | KEM + Path Derive (ms) | Total ESP32 CPU (ms, Mean ± SD) | OTA RTT (ms, Mean ± SD / p50) |
| :--- | ---: | ---: | ---: | :---: | :---: | :---: | :---: | :---: |
| `Classical` $N=4$ (7) | 1,724 (1.68 KiB) | 0 | 208,828 | 307 B (2 ch) | $97.10 \pm 1.33$ | $97.81 \pm 0.03$ | $197.47 \pm 1.34$ | $222.77 \pm 26.74$ / 212.6 |
| `Classical` $N=8$ (15) | 3,676 (3.59 KiB) | 0 | 208,828 | 378 B (2 ch) | $97.02 \pm 1.49$ | $130.38 \pm 0.02$ | $231.11 \pm 1.49$ | $256.40 \pm 30.74$ / 245.6 |
| `Classical` $N=16$ (31) | 7,580 (7.40 KiB) | 0 | 208,828 | 449 B (2 ch) | $96.86 \pm 1.07$ | $162.97 \pm 0.02$ | $265.15 \pm 1.07$ | $288.63 \pm 20.56$ / 280.7 |
| **`PQ-Hybrid` $N=4$ (7)** | **2,588 (2.53 KiB)** | **864** | **207,828** | **3,443 B (15 ch)** | **$97.75 \pm 1.38$** | **$130.44 \pm 0.01$** | **$233.76 \pm 1.37$ (+18.4%)** | **$287.60 \pm 12.19$ / 284.2** |
| **`PQ-Hybrid` $N=8$ (15)** | **6,972 (6.81 KiB)** | **3,296** | **205,332** | **5,082 B (21 ch)** | **$98.45 \pm 1.15$** | **$178.18 \pm 0.09$** | **$287.12 \pm 1.16$ (+24.2%)** | **$364.17 \pm 23.20$ / 356.5** |
| **`PQ-Hybrid` $N=16$ (31)** | **16,508 (16.12 KiB)** | **8,928** | **198,764** | **6,721 B (28 ch)** | **$99.50 \pm 1.18$** | **$225.93 \pm 0.05$** | **$344.74 \pm 1.18$ (+30.0%)** | **$453.43 \pm 29.77$ / 437.2** |

Enabling `ML-KEM-512` atop `Classical` BeeKEM adds 36.3 ms of ESP32 compute at $N=4$ (+18.4%), 56.0 ms at $N=8$ (+24.2%), and 79.6 ms at $N=16$ (+30.0%), with standard deviations below 1.4 ms across all configurations. This modest gap reflects the underlying arithmetic on a 240 MHz 32-bit Xtensa core: number-theoretic transform (NTT) operations over $\mathbb{Z}_{3329}[X]/(X^{256}+1)$ fit natively in 32-bit integer registers (~15 ms per level key derivation/decapsulation), whereas 255-bit `X25519` scalar multiplication costs ~32.6 ms per step.

Memory telemetry on the device confirms the expected `EkKind` savings. At $N=8$, active `PQ-Hybrid` `TreeRAM` totals 6,972 B (6.81 KiB), with dynamic `mlkem_ek` heap (`PQ_EK`) accounting for 3,296 B (`4 × 800 B` sibling internal nodes plus `3 × 32 B` self-path SHA-256 digests, 0 B at Root 7, and 0 B of DRAM for DROM peer leaves). At $N=16$, `TreeRAM` reaches 16,508 B (16.12 KiB) while 198,764 B (194.1 KiB) of free heap remain available and idle DRAM still holds 0 B of plaintext `mlkem_dk`. On the wire, quadrupling swarm size from $N=4$ to $N=16$ increases `Classical` `BKO1` messages from 307 B to 449 B (still fitting in two 250-byte `"SC"` chunks) and grows `PQ-Hybrid` updates logarithmically from 3,443 B (15 chunks) to 6,721 B (28 chunks).

### D. Campaigns B and C: Partition Split/Merge, Backward Secrecy, and 250-Byte Broadcast Loss Resilience

Campaign B tested full 2-way partition splits, independent sub-swarm rekeying, cross-partition backward secrecy, conflict-tree synchronization, and ESP32-authored causal merges (`BKC1`) on physical hardware ($N=8$, Sub-Swarm $A = \{0..3\}$ containing physical ESP32 `Leaf #3` and Sub-Swarm $B = \{4..7\}$, 20 split-merge cycles per mode). In each cycle, $A$ split away (`absent = 0x00F0`, 4,276 B / 18 chunks in `PQ-Hybrid`) and exchanged encrypted MAVLink messages $M_A$, while $B$ concurrently split (`absent = 0x000F`) and exchanged messages $M_B$. Upon simulated re-encounter, ESP32 `Leaf #3` loaded $B$'s foreign split operation into its conflict tree (`status = NO_KEY`), then generated, hybrid-encapsulated, `Ed25519`-signed, and chunk-transmitted the 2-parent merge `Op_M` (`parents = [Op_A, Op_B]`) directly from its 240 MHz MCU. All eight leaves subsequently checked `tree_hash` agreement and tested whether pre-merge ciphertexts $M_A$ or $M_B$ could be decrypted across partitions. Table VI reports the outcomes.

**TABLE VI. Physical `ESP32-D0WD-V3` 2-Way Swarm Split, Cross-Partition Backward Secrecy, and ESP32-Authored Merge ($N = 8$; 20 Cycles/Mode)**

| Cryptographic Mode | Split `BKO1` Wire | ESP32-Authored Merge `Op_M` Wire | Cross-Partition Backward Secrecy ($A \not\leftrightarrow B$ Pre-Merge) | Post-Merge Convergence (1 Head, Bit-Exact `tree_hash`) | ESP32 Create Merge CPU (Mean ± SD / p50) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `Classical` (`X25519 + Ed25519`) | 340 B (2 ch) | 394 B (2 ch) | **20 / 20 (100.0%)** | **20 / 20 (100.0%)** | **$325.76 \pm 0.02$ ms** / 325.8 ms |
| **`PQ-Hybrid` (`ML-KEM-512 + X25519`)** | **4,276 B (18 ch)** | **5,098 B (22 ch)** | **20 / 20 (100.0%)** | **20 / 20 (100.0%)** | **$427.08 \pm 0.13$ ms** / 427.0 ms |

Authoring a 2-parent post-quantum merge `Op_M` on the ESP32—unsealing KeyVault seeds, deriving three direct-path `ML-KEM-512 + X25519` keypairs, encapsulating three hybrid ciphertexts to unconflicted copath subtrees (`Node 11`, `Node 1`, `Leaf #2`), signing with `Ed25519` (`Arena 4`), and freeing dominated conflict versions—takes $427.08 \pm 0.13$ ms (101.3 ms above `Classical`'s 325.76 ms). All 40 hardware cycles preserved cross-partition backward secrecy and converged to a single causal head.

Campaign C evaluated unacknowledged broadcast delivery of $N=8$ `BKO1` updates under 0%, 5%, 10%, and 15% independent per-chunk ($\le 250$ B) drop rates (15 runs per point), comparing a single blind transmission (`1× TX`) against two jittered broadcast bursts (`2× Jittered TX`, deduplicated by `OpId` and chunk bitmap on the ESP32). Fig. 5 plots the combined results from Campaigns A–C, and Table VII gives the delivery rates.

![Physical ESP32-D0WD-V3 empirical evaluation of Minimalist PQ-BeeKEM vs. Classical BeeKEM across scaling, TreeRAM/merge CPU, and 250-byte broadcast packet loss.](figures/beekem_eval.svg)

*Fig. 5. Physical `ESP32-D0WD-V3` (240 MHz) evaluation (`logs/beekem_eval_phase2_pq.json` and `logs/beekem_eval_phase1.json`). (a) Swarm scaling ($N \in \{4, 8, 16\}$, $n=20$ ops/pt) showing stacked `Classical` and `PQ-Hybrid` CPU (`Ed25519` Verify + KEM/Path) and mean OTA RTT. (b) Active `TreeRAM` (1.68–7.40 KiB `Classical`; 2.53–16.12 KiB `PQ-Hybrid`, $-94.5\%$ at $N=8$ relative to 125.3 KiB naive static PQ, 0 B idle `mlkem_dk`) and ESP32-authored 2-way merge latency (325.8 ms vs. 427.1 ms, 20/20 backward secrecy). (c) Unacknowledged $\le 250$-B broadcast delivery rate under 0%–15% per-chunk loss ($N=8$, 15 runs/pt) for $1\times$ vs. $2\times$ jittered broadcast.*

**TABLE VII. Physical `ESP32-D0WD-V3` $\le 250$-Byte Broadcast Chunk-Loss Resilience ($N = 8$; 15 Runs/Point; Unacknowledged Broadcast)**

| Per-Chunk Drop Rate $p$ | `Classical` `BKO1` (378 B, 2 Chunks) — `1× TX` | `Classical` `BKO1` (2 Chunks) — **`2× Jittered TX`** | `PQ-Hybrid` `BKO1` (5,082 B, 21 Chunks) — `1× TX` | `PQ-Hybrid` `BKO1` (21 Chunks) — **`2× Jittered TX`** |
| :---: | :---: | :---: | :---: | :---: |
| **0%** | 100.0% (15 / 15) | **100.0% (15 / 15)** | 100.0% (15 / 15) | **100.0% (15 / 15)** |
| **5%** | 100.0% (15 / 15) | **100.0% (15 / 15)** | 40.0% (6 / 15) | **100.0% (15 / 15)** |
| **10%** | 46.7% (7 / 15) | **100.0% (15 / 15)** | 0.0% (0 / 15) | **53.3% (8 / 15)** |
| **15%** | 86.7% (13 / 15) | **100.0% (15 / 15)** | 0.0% (0 / 15) | **60.0% (9 / 15)** |

Because a $k$-chunk unacknowledged broadcast arrives intact across $R$ independent bursts with probability $(1 - p^R)^k$, repeating a 2-chunk `Classical` update twice keeps delivery at 100.0% (60/60) across the entire 0%–15% loss sweep. For 21-chunk `PQ-Hybrid` updates at 5% loss, `2×` jittered transmission raises single-round completion from 40.0% (analytical $(0.95)^{21} \approx 34.1\%$) to 100.0% (15/15; analytical $(1 - 0.05^2)^{21} \approx 94.9\%$). Once per-chunk drop rates reach 10%–15%, single-burst `PQ-Hybrid` fails (`0/15`), while `2×` jittered transmission delivers 53.3%–60.0% in one round and relies on the next 1 Hz `BKB1` / `BKQ1` pull to recover stragglers. Heavy-loss channels therefore motivate either selective 64-bit chunk NACK bitmaps or ESP-NOW v2's 1,470-byte MTU, which packs a 5,082-byte `PQ-Hybrid` operation into 4 frames instead of 21.

### E. Cross-Platform Validation and Limitations

We check protocol and cryptographic correctness through 53 automated Rust unit and integration tests (`tests/beekem_tests.rs` 10/10 plus workspace 43/43, covering OpenSSL 4.0.3 FIPS 203 KATs, IND-CCA2 tampered-ciphertext rejection, 2-way/3-way/asymmetric/interleaved split-merge backward secrecy, CRDT revocation persistence, out-of-order causal delivery, double-merge races, and `"SC"` chunk loss/duplication), 5 host C++17-to-Rust interop suites (`scripts/test_cpp_interop.sh` compiling `beekem_esp32.h` and `esp32_whitebox_vault.h` directly against Rust for `Classical` and `PQ-Hybrid` $N \in \{4, 8, 16\}$), and live hardware integration tests (`tests/esp32_hardware.rs`, completing both modes on `ESP32-D0WD-V3` in 2.95 s).

Several practical constraints bound our current prototype. First, although the native `esp32dev_espnow` broadcast firmware (`FF:FF:FF:FF:FF:FF` + promiscuous RSSI hook) compiles cleanly at 23.9% static RAM and 62.8% flash, Campaigns A–C ran over 2.4 GHz Wi-Fi UDP (`esp32dev`, enforcing $\le 250$-B `"SC"` chunks) between the Rust multi-drone harness and a single physical `ESP32-D0WD-V3` board; outdoor flight tests across four or more ESP-NOW quadrotors remain to be conducted. Second, `PQ-Hybrid` pairs post-quantum `ML-KEM-512 + X25519` confidentiality against HNDL recording with classical 64-byte `Ed25519` signatures so control messages avoid the 11-chunk overhead of 2,420-byte `ML-DSA-44` signatures on 250-byte frames [14], [15]. Third, without chunk-level selective NACKs, losing the same chunk across both jittered bursts at $\ge 10\%$ packet loss falls back to a full-operation `BKQ1` pull. Fourth, our covered-mask resolution invariant is specified analytically and property-tested across multi-way splits, but we have not yet mechanized a symbolic proof in Tamarin or ProVerif, nor have we added quorum-signed revocation rules to stop a compromised insider from abusing `revoked_mask` against honest peers. Finally, we did not run oscilloscope DPA/DCA or electromagnetic side-channel measurements [49], and Table IV reflects one 500-iteration on-board AEAD run.

---

## VII. Deployment Requirements and Future Work

Deploying PQ-BeeKEM on operational vehicles requires enabling ESP32 hardware Flash Encryption (AES-XTS), Secure Boot v2, and `JTAG_DISABLE` eFuses so physical access to flash or debug pins cannot expose the 64-byte boot seeds (`Ed25519` + `leaf_seed`) or dump all four SRAM and RTC banks at once. Production firmware must also persist Lamport clocks and per-key packet counters in encrypted NVS across brownout resets, and enforce a table mapping `sender_leaf` to allowed MAVLink `SYSID` values.

Next steps for this system include: (i) adding a 16-byte selective chunk-bitmap NACK (`BKN1`) so receivers missing one of 21 `PQ-Hybrid` chunks request only that 250-byte fragment rather than pulling all 5,082 B; (ii) evaluating multi-board ESP-NOW v2 (1,470-byte MTU) on `ESP32-S3` and `ESP32-C6` radios, which reduces `PQ-Hybrid` merges from 22 chunks to 4 frames and makes optional `ML-DSA-44` authentication practical [14], [41]; (iii) gating permanent CRDT `revoked_mask` bits behind $t$-of-$m$ sub-swarm witness signatures so a single compromised drone cannot unilaterally ban honest teammates; and (iv) formalizing the covered-mask backward-secrecy argument in Tamarin.

---

## VIII. Conclusion

We have presented PQ-BeeKEM, a partition-tolerant post-quantum continuous group key agreement protocol (`ML-KEM-512 + X25519 + Ed25519` and `Classical` modes) integrated with causal-keyed MAVLink v2 AEAD framing (`Group SMEP-BK`, $+35$ B; generic L2/L3 envelope, $+26$ B) and a ten-arena Zero-Idle-DK RAM vault for $\le 250$-byte broadcast UAV swarms on `ESP32-D0WD-V3`. Maintaining conflict-key sets over a causal operation DAG, governed by an exact subtree covered-mask resolution rule and a monotonic CRDT revocation mask, allows disconnected sub-swarms to rotate keys independently, maintain cross-partition backward secrecy, and reunite in one $O(\log N)$ broadcast merge. Combining rootless `mlkem_ek` omission (800 B saved per op), a shared per-operation ephemeral `X25519` key, 8-byte `"SC"` chunking, four-state `EkKind` node storage (zero-copy Flash DROM leaves and 32-byte self-path SHA-256 digests), and ten-arena seed vaulting lowers active $N=8$ PQ tree SRAM by 94.5% (from 125.3 KiB to 6.81 KiB) while leaving 0 B of idle plaintext `mlkem_dk` in DRAM. Physical `ESP32-D0WD-V3` measurements show an 18.4%–30.0% post-quantum CPU cost (233.8–344.7 ms across $N=4..16$), 427.1 ms ESP32-authored 2-way PQ merges with 20/20 convergence and backward secrecy, and 100% delivery at 5% chunk loss under $2\times$ jittered broadcast.

## Data and Code Availability

Physical `ESP32-D0WD-V3` evaluation datasets (`logs/beekem_eval_phase2_pq.json`, `logs/beekem_eval_phase1.json`, `logs/smep_v2_validation_manifest.json`), Rust protocol and evaluation sources (`src/crypto/beekem.rs`, `src/crypto/ml_kem.rs`, `src/bin/beekem_eval.rs`, `src/bin/beekem_keygen.rs`), dual-transport ESP32 C++ firmware (`esp32_mavlink/include/beekem_esp32.h`, `esp32_mavlink/include/esp32_whitebox_vault.h`, `esp32_mavlink/src/main.cpp`), and cross-language test suites (`tests/beekem_tests.rs`, `tests/cpp_interop.rs`, `tests/esp32_hardware.rs`) are maintained in the project repository. Public archival URL and permanent DOI: NEED_INFO.

## Acknowledgment

The authors thank NEED_INFO for laboratory support and technical discussions. Funding agency and grant number: NEED_INFO.

## Author Contributions and Conflicts of Interest

**Author Contributions (CRediT):** Conceptualization, NEED_INFO; methodology, NEED_INFO; software and embedded firmware, NEED_INFO; validation and hardware experiments, NEED_INFO; writing—original draft, NEED_INFO; writing—review and editing, NEED_INFO; supervision and funding acquisition, NEED_INFO.

**Conflicts of Interest:** The authors declare NEED_INFO *(e.g., no conflict of interest)*.

## References

**[1]** J.-P. Yaacoub, H. Noura, O. Salman, and A. Chehab, "Security analysis of drones systems: Attacks, limitations, and recommendations," *Internet of Things*, vol. 11, p. 100218, Sep. 2020, doi: [10.1016/j.iot.2020.100218](https://doi.org/10.1016/j.iot.2020.100218).

**[2]** A. Y. Javaid, W. Sun, V. K. Devabhaktuni, and M. Alam, "Cyber security threat analysis and modeling of unmanned aerial vehicles," in *Proc. IEEE Conf. Technologies for Homeland Security (HST)*, Waltham, MA, USA, Nov. 2012, pp. 585–590, doi: [10.1109/THS.2012.6459914](https://doi.org/10.1109/THS.2012.6459914).

**[3]** L. Meier, D. Honegger, and M. Pollefeys, "MAVLink: Micro air vehicle communication protocol," *Autonomous Systems Lab, ETH Zurich, Tech. Rep.*, 2015. [Online]. Available: [https://mavlink.io/en/](https://mavlink.io/en/)

**[4]** A. Koubâa, A. Allouch, M. Alajlan, Y. Javed, A. Belghith, and M. Khalgui, "Micro Air Vehicle Link (MAVLink) in a nutshell: A survey," *IEEE Access*, vol. 7, pp. 87658–87680, Jun. 2019, doi: [10.1109/ACCESS.2019.2924410](https://doi.org/10.1109/ACCESS.2019.2924410).

**[5]** MAVLink Project, "Packet serialization," 2026. [Online]. Available: [https://mavlink.io/en/guide/serialization.html](https://mavlink.io/en/guide/serialization.html)

**[6]** MAVLink Project, "Message signing (authentication)," 2026. [Online]. Available: [https://mavlink.io/en/guide/message_signing.html](https://mavlink.io/en/guide/message_signing.html)

**[7]** National Institute of Standards and Technology, "Secure Hash Standard (SHS)," U.S. Dept. of Commerce, NIST, Gaithersburg, MD, USA, FIPS PUB 180-4, Aug. 2015, doi: [10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4).

**[8]** H. Krawczyk, M. Bellare, and R. Canetti, "HMAC: Keyed-hashing for message authentication," Internet Engineering Task Force (IETF), RFC 2104, Feb. 1997, doi: [10.17487/RFC2104](https://doi.org/10.17487/RFC2104).

**[9]** R. Barnes, B. Beurdouche, R. Robert, J. Millican, E. Omara, and K. Cohn-Gordon, "The Messaging Layer Security (MLS) protocol," Internet Engineering Task Force (IETF), RFC 9420, Jul. 2023, doi: [10.17487/RFC9420](https://doi.org/10.17487/RFC9420).

**[10]** B. Beurdouche, E. Rescorla, E. Omara, S. Inguva, and A. Duric, "The Messaging Layer Security (MLS) architecture," Internet Engineering Task Force (IETF), RFC 9750, Apr. 2025, doi: [10.17487/RFC9750](https://doi.org/10.17487/RFC9750).

**[11]** E. Dietz, D. Davis, and B. Hale, "Utilizing the Messaging Layer Security protocol in a lossy communications aerial swarm," in *Proc. 56th Hawaii Int. Conf. System Sciences (HICSS)*, Jan. 2023, pp. 6591–6600, doi: [10.24251/HICSS.2023.797](https://doi.org/10.24251/HICSS.2023.797). [Online]. Available: [https://hdl.handle.net/10125/103632](https://hdl.handle.net/10125/103632)

**[12]** Espressif Systems, "ESP-IDF programming guide: ESP-NOW user guide," Nov. 2026. [Online]. Available: [https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/network/esp_now.html](https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/network/esp_now.html)

**[13]** National Institute of Standards and Technology, "Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)," U.S. Dept. of Commerce, NIST, Gaithersburg, MD, USA, FIPS PUB 203, Aug. 2024, doi: [10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203).

**[14]** National Institute of Standards and Technology, "Module-Lattice-Based Digital Signature Standard (ML-DSA)," U.S. Dept. of Commerce, NIST, Gaithersburg, MD, USA, FIPS PUB 204, Aug. 2024, doi: [10.6028/NIST.FIPS.204](https://doi.org/10.6028/NIST.FIPS.204).

**[15]** K. Hashimoto, S. Katsumata, and G. Pascual-Perez, "Exploring how to authenticate application messages in MLS: More efficient, post-quantum, and anonymous blocklistable," in *Proc. 34th USENIX Security Symp. (USENIX Security)*, 2025. [Online]. Available: [https://www.usenix.org/conference/usenixsecurity25/presentation/hashimoto](https://www.usenix.org/conference/usenixsecurity25/presentation/hashimoto)

**[16]** J. A. Halderman *et al.*, "Lest we remember: Cold-boot attacks on encryption keys," *Communications of the ACM*, vol. 52, no. 5, pp. 91–98, May 2009, doi: [10.1145/1506409.1506429](https://doi.org/10.1145/1506409.1506429).

**[17]** Espressif Systems, *ESP32 Technical Reference Manual (ESP32-D0WD-V3 Dual-Core Xtensa LX6)*, Espressif Systems, 2024. [Online]. Available: [https://www.espressif.com/sites/default/files/documentation/esp32_technical_reference_manual_en.pdf](https://www.espressif.com/sites/default/files/documentation/esp32_technical_reference_manual_en.pdf)

**[18]** D. J. Bernstein, "ChaCha, a variant of Salsa20," in *Workshop Record of SASC: The State of the Art of Stream Ciphers*, Lausanne, Switzerland, Feb. 2008, pp. 1–6. [Online]. Available: [https://cr.yp.to/chacha/chacha-20080128.pdf](https://cr.yp.to/chacha/chacha-20080128.pdf)

**[19]** D. J. Bernstein, "The Poly1305-AES message-authentication code," in *Proc. Int. Workshop Fast Software Encryption (FSE)*, Lecture Notes in Computer Science, vol. 3557, Feb. 2005, pp. 32–49, doi: [10.1007/11502760_3](https://doi.org/10.1007/11502760_3).

**[20]** Y. Nir and A. Langley, "ChaCha20 and Poly1305 for IETF protocols," Internet Engineering Task Force (IETF), RFC 8439, Jun. 2018, doi: [10.17487/RFC8439](https://doi.org/10.17487/RFC8439).

**[21]** J. Daemen and V. Rijmen, *The Design of Rijndael: AES — The Advanced Encryption Standard*. Berlin, Heidelberg, Germany: Springer, 2002, doi: [10.1007/978-3-662-04722-4](https://doi.org/10.1007/978-3-662-04722-4).

**[22]** National Institute of Standards and Technology, "Advanced Encryption Standard (AES)," U.S. Dept. of Commerce, NIST, Gaithersburg, MD, USA, FIPS PUB 197-upd1, May 2023, doi: [10.6028/NIST.FIPS.197-upd1](https://doi.org/10.6028/NIST.FIPS.197-upd1).

**[23]** D. A. McGrew and J. Viega, "The security and performance of the Galois/Counter Mode (GCM) of operation," in *Proc. Int. Conf. Cryptology in India (INDOCRYPT)*, Lecture Notes in Computer Science, vol. 3348, Dec. 2004, pp. 343–355, doi: [10.1007/978-3-540-30556-9_27](https://doi.org/10.1007/978-3-540-30556-9_27).

**[24]** M. Dworkin, "Recommendation for block cipher modes of operation: Galois/Counter Mode (GCM) and GMAC," National Institute of Standards and Technology, Gaithersburg, MD, USA, NIST Special Publication 800-38D, Nov. 2007, doi: [10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D).

**[25]** D. J. Bernstein, N. Duif, T. Lange, P. Schwabe, and B.-Y. Yang, "High-speed high-security signatures," *Journal of Cryptographic Engineering*, vol. 2, no. 2, pp. 77–89, Sep. 2012, doi: [10.1007/s13389-012-0027-1](https://doi.org/10.1007/s13389-012-0027-1).

**[26]** S. Josefsson and I. Liusvaara, "Edwards-curve digital signature algorithm (EdDSA)," Internet Engineering Task Force (IETF), RFC 8032, Jan. 2017, doi: [10.17487/RFC8032](https://doi.org/10.17487/RFC8032).

**[27]** D. J. Bernstein, "Curve25519: New Diffie-Hellman speed records," in *Proc. Int. Workshop Public Key Cryptography (PKC)*, Lecture Notes in Computer Science, vol. 3958, Apr. 2006, pp. 207–228, doi: [10.1007/11745853_14](https://doi.org/10.1007/11745853_14).

**[28]** A. Langley, M. Hamburg, and S. Turner, "Elliptic curves for security," Internet Engineering Task Force (IETF), RFC 7748, Jan. 2016, doi: [10.17487/RFC7748](https://doi.org/10.17487/RFC7748).

**[29]** H. Krawczyk and P. Eronen, "HMAC-based extract-and-expand key derivation function (HKDF)," Internet Engineering Task Force (IETF), RFC 5869, May 2010, doi: [10.17487/RFC5869](https://doi.org/10.17487/RFC5869).

**[30]** S. Chow, P. Eisen, H. Johnson, and P. C. Van Oorschot, "White-box cryptography and an AES implementation," in *Proc. Int. Workshop Selected Areas in Cryptography (SAC)*, Lecture Notes in Computer Science, vol. 2595, Aug. 2002, pp. 250–270, doi: [10.1007/3-540-36492-7_17](https://doi.org/10.1007/3-540-36492-7_17).

**[31]** Y. Ishai, A. Sahai, and D. Wagner, "Private circuits: Securing hardware against probing attacks," in *Proc. Annu. Int. Cryptology Conf. (CRYPTO)*, Lecture Notes in Computer Science, vol. 2729, Aug. 2003, pp. 463–481, doi: [10.1007/978-3-540-45146-4_27](https://doi.org/10.1007/978-3-540-45146-4_27).

**[32]** A. Allouch, O. Cheikhrouhou, A. Koubâa, M. Khalgui, and T. Abbes, "MAVSec: Securing the MAVLink protocol for ArduPilot/PX4 unmanned aerial systems," *arXiv preprint arXiv:1905.00265*, May 2019, doi: [10.48550/arXiv.1905.00265](https://doi.org/10.48550/arXiv.1905.00265).

**[33]** IEEE 802.1 Working Group, *IEEE Standard for Local and Metropolitan Area Networks—Media Access Control (MAC) Security*, IEEE Std 802.1AE-2018, Dec. 2018, doi: [10.1109/IEEESTD.2018.8585421](https://doi.org/10.1109/IEEESTD.2018.8585421).

**[34]** S. Macenski, T. Foote, B. Gerkey, C. Lalancette, and W. Woodall, "Robot Operating System 2: Design, architecture, and uses in the wild," *Science Robotics*, vol. 7, no. 66, p. eabm6074, May 2022, doi: [10.1126/scirobotics.abm6074](https://doi.org/10.1126/scirobotics.abm6074).

**[35]** M. Weidner, M. Kleppmann, D. Hugenroth, and A. R. Beresford, "Key agreement for decentralized secure group messaging with strong security guarantees," in *Proc. ACM SIGSAC Conf. Computer and Communications Security (CCS)*, Nov. 2021, pp. 2024–2045, doi: [10.1145/3460120.3484542](https://doi.org/10.1145/3460120.3484542).

**[36]** J. Alwen, B. Auerbach, M. Cueto Noval, K. Klein, G. Pascual-Perez, K. Pietrzak, and M. Walter, "CoCoA: Concurrent continuous group key agreement," in *Proc. Annu. Int. Conf. Theory and Applications of Cryptographic Techniques (EUROCRYPT)*, Lecture Notes in Computer Science, vol. 13276, 2022, pp. 815–844, doi: [10.1007/978-3-031-07085-3_28](https://doi.org/10.1007/978-3-031-07085-3_28).

**[37]** J. Alwen, M. Mularczyk, and Y. Tselekounis, "Fork-resilient continuous group key agreement," in *Proc. Annu. Int. Cryptology Conf. (CRYPTO)*, Lecture Notes in Computer Science, vol. 14081, 2023, doi: [10.1007/978-3-031-38551-3_13](https://doi.org/10.1007/978-3-031-38551-3_13).

**[38]** K. Kohbrok *et al.*, "Decentralized Messaging Layer Security (DMLS)," IETF Internet-Draft `draft-kohbrok-mls-dmls`, 2025. [Online]. Available: [https://datatracker.ietf.org/doc/draft-kohbrok-mls-dmls/](https://datatracker.ietf.org/doc/draft-kohbrok-mls-dmls/)

**[39]** T. Wallez, J. Protzenko, B. Beurdouche, and K. Bhargavan, "TreeSync: Authenticated group management for Messaging Layer Security," in *Proc. 32nd USENIX Security Symp. (USENIX Security)*, Aug. 2023, pp. 1217–1233. [Online]. Available: [https://www.usenix.org/conference/usenixsecurity23/presentation/wallez](https://www.usenix.org/conference/usenixsecurity23/presentation/wallez)

**[40]** C. Chevalier, G. Lebrun, A. Martinelli, and A. R. Taleb, "Quarantined-TreeKEM: A continuous group key agreement for MLS, secure in presence of inactive users," in *Proc. ACM SIGSAC Conf. Computer and Communications Security (CCS)*, 2024, doi: [10.1145/3658644.3690265](https://doi.org/10.1145/3658644.3690265).

**[41]** B. Hale, X. Tian, and L. Wang, "Benchmarking of the amortized post quantum combiner for MLS," in *Proc. Int. Conf. Security Standardisation Research (SSR)*, Lecture Notes in Computer Science, 2025, doi: [10.1007/978-3-032-19567-8_5](https://doi.org/10.1007/978-3-032-19567-8_5).

**[42]** D. Soler, C. Dafonte, M. Fernández-Veiga, A. Fernández Vilas, and F. J. Nóvoa, "Analysis of efficiency of the Messaging Layer Security protocol in experimental settings," *IEEE Open Journal of the Communications Society*, vol. 7, pp. 10930–10941, 2026, doi: [10.1109/OJCOMS.2026.3728023](https://doi.org/10.1109/OJCOMS.2026.3728023).

**[43]** P. Rochford, W. J. Buchanan, R. Macfarlane, and M. Tehrani, "Securely scaling autonomy: The role of cryptography in future unmanned aircraft systems (UASs)," *Cryptography*, vol. 10, no. 2, p. 20, 2026, doi: [10.3390/cryptography10020020](https://doi.org/10.3390/cryptography10020020).

**[44]** P. Xue, X. Li, Z. Ren, Z. Zhang, and R. H. Deng, "Hide in a tree: Asynchronous group key agreement with an indistinguishable TreeKEM structure to secure UAVs," *IEEE Transactions on Mobile Computing*, 2026, doi: [10.1109/TMC.2026.3736596](https://doi.org/10.1109/TMC.2026.3736596).

**[45]** P. Schwabe, D. Stebila, and T. Wiggers, "Post-quantum TLS without handshake signatures," in *Proc. ACM SIGSAC Conf. Computer and Communications Security (CCS)*, Nov. 2020, pp. 1461–1480, doi: [10.1145/3372297.3423350](https://doi.org/10.1145/3372297.3423350).

**[46]** Espressif Systems, "esp-pqc: Post-Quantum Cryptography Evaluation Component for ESP-IDF," 2025. [Online]. Available: [https://github.com/espressif/esp-pqc](https://github.com/espressif/esp-pqc)

**[47]** F. J. Blanco-Romero, Y. M. Garcia-Niño, F. Almenares Mendoza, D. Díaz-Sánchez, C. García-Rubio, and C. Campo, "Post-quantum entropy as a service for embedded systems," *arXiv preprint arXiv:2603.10274*, 2026. [Online]. Available: [https://arxiv.org/abs/2603.10274](https://arxiv.org/abs/2603.10274)

**[48]** D. Dolev and A. Yao, "On the security of public key protocols," *IEEE Transactions on Information Theory*, vol. 29, no. 2, pp. 198–208, Mar. 1983, doi: [10.1109/TIT.1983.1056650](https://doi.org/10.1109/TIT.1983.1056650).

**[49]** J. W. Bos, C. Hubain, W. Michiels, and P. Teuwen, "Differential computation analysis: Hiding your white-box designs is not enough," in *Proc. Int. Conf. Cryptographic Hardware and Embedded Systems (CHES)*, Lecture Notes in Computer Science, vol. 9813, Aug. 2016, pp. 215–236, doi: [10.1007/978-3-662-53140-2_11](https://doi.org/10.1007/978-3-662-53140-2_11).

**[50]** X. Zhang and R. Tsang, "IPsec anti-replay algorithm without bit shifting," Internet Engineering Task Force (IETF), RFC 6479, Jan. 2012, doi: [10.17487/RFC6479](https://doi.org/10.17487/RFC6479).

**[51]** Espressif Systems, "ESP-IDF programming guide: Heap memory allocation," Nov. 2026. [Online]. Available: [https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/system/mem_alloc.html](https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/system/mem_alloc.html)

**[52]** R. L. Rivest, "Chaffing and winnowing: Confidentiality without encryption," *CryptoBytes (RSA Laboratories)*, vol. 4, no. 1, pp. 12–17, 1998. [Online]. Available: [https://people.csail.mit.edu/rivest/pubs/Riv98a.pdf](https://people.csail.mit.edu/rivest/pubs/Riv98a.pdf)

**[53]** Espressif Systems, "ESP-IDF programming guide: Random number generation," Nov. 2026. [Online]. Available: [https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/system/random.html](https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/system/random.html)

**[54]** A. Joux, "Authentication failures in NIST version of GCM," Public Comment to NIST on Special Publication 800-38D, 2006. [Online]. Available: [https://csrc.nist.gov/csrc/media/projects/block-cipher-techniques/documents/bcm/comments/800-38-series-drafts/gcm/joux_comments.pdf](https://csrc.nist.gov/csrc/media/projects/block-cipher-techniques/documents/bcm/comments/800-38-series-drafts/gcm/joux_comments.pdf)

**[55]** D. J. Bernstein, "Cache-timing attacks on AES," Dept. Math., Stat., Comput. Sci., Univ. Illinois at Chicago, Chicago, IL, USA, Apr. 2005. [Online]. Available: [https://cr.yp.to/antiforgery/cachetiming-20050414.pdf](https://cr.yp.to/antiforgery/cachetiming-20050414.pdf)

**[56]** L. K. Grover, "A fast quantum mechanical algorithm for database search," in *Proc. 28th Annu. ACM Symp. Theory of Computing (STOC)*, Philadelphia, PA, USA, May 1996, pp. 212–219, doi: [10.1145/237814.237866](https://doi.org/10.1145/237814.237866).

**[57]** B. Zelenka and A. Good, "Group key agreement with BeeKEM," *Ink & Switch (Keyhive Lab Notebook, Entry 02)*, Jan. 2025. [Online]. Available: [https://www.inkandswitch.com/keyhive/notebook/02/](https://www.inkandswitch.com/keyhive/notebook/02/)

**[58]** M. Shapiro, N. Preguiça, C. Baquero, and M. Zawirski, "Conflict-free replicated data types," in *Proc. 13th Int. Symp. Stabilization, Safety, and Security of Distributed Systems (SSS)*, Lecture Notes in Computer Science, vol. 6976, Oct. 2011, pp. 386–400, doi: [10.1007/978-3-642-24550-3_29](https://doi.org/10.1007/978-3-642-24550-3_29).

**[59]** L. Lamport, "Time, clocks, and the ordering of events in a distributed system," *Communications of the ACM*, vol. 21, no. 7, pp. 558–565, Jul. 1978, doi: [10.1145/359545.359563](https://doi.org/10.1145/359545.359563).

**[60]** R. Barnes, K. Bhargavan, B. Lipp, and C. A. Wood, "Hybrid public key encryption," Internet Engineering Task Force (IETF), RFC 9180, Feb. 2022, doi: [10.17487/RFC9180](https://doi.org/10.17487/RFC9180).
