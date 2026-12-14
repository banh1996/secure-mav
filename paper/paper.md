# PQ-BeeKEM: Partition-Tolerant Post-Quantum Continuous Group Key Agreement with Risk-Adaptive Dual-Tier Authentication on ESP32

| IEEE Manuscript Metadata | Submission Details |
| :--- | :--- |
| **Target IEEE Venue** | NEED_INFO *(e.g., IEEE Internet of Things Journal / IEEE Trans. Mobile Comput. / IEEE Trans. Inf. Forensics Security)* |
| **Lead Author** | NEED_INFO *(Full Name)*, *IEEE Membership Grade:* NEED_INFO *(e.g., Member, IEEE)* |
| **Co-Author(s)** | NEED_INFO *(Full Name(s) and IEEE Membership Grade(s), or remove if single-author)* |
| **Department & Institution** | Department/Lab: NEED_INFO; Institution/University: NEED_INFO; City, Postal Code, Country: NEED_INFO |
| **Contact & Identifiers** | E-mail: NEED_INFO \| ORCID: NEED_INFO \| **Corresponding Author:** NEED_INFO |
| **Manuscript Dates** | Received NEED_INFO; revised NEED_INFO; accepted NEED_INFO; published NEED_INFO *(Associate Editor: NEED_INFO)* |
| **Funding / Grant** | Supported by NEED_INFO under Grant/Contract No. NEED_INFO |
| **DOI & IEEE Copyright** | DOI: NEED_INFO \| Copyright/ISBN/ISSN: NEED_INFO *(e.g., 979-8-XXXX-XXXX-X/26/\$31.00 © 2026 IEEE)* |

---

## Abstract

Small unmanned aerial vehicle (UAV) swarms over connectionless 250-byte Layer-2 broadcast links (e.g., Espressif ESP-NOW) routinely split around terrain and reunite in flight without a ground coordinator. Serialized protocols such as IETF MLS (RFC 9420) stall on concurrent partition commits, while decentralized conflict-tree protocols such as BeeKEM target host-class memory and classical keys whose post-quantum replacements strain microcontroller SRAM and fragment over 250-byte frames. We present PQ-BeeKEM, a partition-tolerant post-quantum continuous group key agreement (CGKA) protocol paired with causal-keyed MAVLink v2 AEAD (`Group SMEP-BK`, +35 B; generic L2/L3, +26 B) and ten-arena seed vaulting on `ESP32-D0WD-V3`. Across `Classical`, `PQ-Hybrid` (`ML-KEM-512` + `X25519` + `Ed25519`), and `PQ-DualTier` modes over a causal DAG, `PQ-DualTier` pairs `Ed25519` with a 32-byte `PQ-HMAC` (0 extra chunks) for routine updates, splits, and normal merges, while enforcing FIPS 204 `ML-DSA-44` (+2,420 B) with structural anti-downgrade checks for revocations, mid-flight joins, and post-change merges alongside a 16-byte `BKN1` chunk-bitmap NACK. Wire trimming, Flash DROM rosters (33.0 KiB), 32-byte own-path digests, and four-bank seed vaulting cut active $N=8$ boot tree SRAM from 69.59 to 6.81 KiB (-90.2%; 16.12 vs. 129.78 KiB at $N=16$, -87.6%) with 0 B idle `mlkem_dk`/`mldsa_sk` in DRAM. On `ESP32-D0WD-V3` over 250-byte Wi-Fi UDP HIL, `PQ-Hybrid` updates take 233.8–344.7 ms ($N \in \{4, 8, 16\}$), 2-way merges take 427.1 ms (20/20 cross-partition backward secrecy), and $2\times$ jittered broadcast achieves 100% delivery at 5% chunk loss. We also audit residual risks: insider revocation abuse, post-revoke Tier-1 windows, reactive jamming, reassembler hijacking, and unmeasured on-silicon `ML-DSA-44` signing latency.

**Index Terms—**Authenticated encryption with associated data (AEAD), BeeKEM, conflict-free replicated data types (CRDTs), continuous group key agreement (CGKA), ESP32, ESP-NOW, key masking, MAVLink, Messaging Layer Security (MLS), ML-DSA, ML-KEM, post-quantum cryptography, unmanned aerial vehicle (UAV) swarms.

---

## I. Introduction

Small UAV swarms frequently exchange MAVLink v2 telemetry, formation states, and commands over connectionless Layer-2 broadcast links such as Espressif ESP-NOW (`FF:FF:FF:FF:FF:FF`), which carries 2.4 GHz IEEE 802.11 vendor action frames without an access point or IP router [1]–[4], [12]. Standard MAVLink v2 frames check integrity only with a non-cryptographic CRC-16 [5]. Its optional 13-byte signing footer computes a truncated SHA-256 hash [7] over a static pre-shared secret rather than an HMAC construction [8], leaving payloads unencrypted and providing neither forward secrecy nor post-compromise member eviction [6].

Securing broadcast UAV groups under intermittent connectivity exposes four conflicting engineering constraints. First, aerial formations split and reunite symmetrically around terrain or interference. Disconnected sub-swarms must rekey locally, admit reinforcements, or ban captured drones, then merge without a ground station and without exposing pre-merge traffic to sibling partitions (cross-partition backward secrecy). Standard IETF MLS (RFC 9420 [9], RFC 9750 [10]) and OpenMLS [42] assume a single serialized commit stream from a Delivery Service, so concurrent commits in isolated partitions fork the epoch irreconcilably [11]. Ink & Switch's decentralized BeeKEM (*Keyhive*) [57] permits concurrent updates via node-level conflict sets over a causal DAG, yet targets host-class replicas using classical `X25519` keys over reliable streams. Asymmetric UAV splits further require an exact subtree coverage invariant during resolution so path secrets never leak across partitions.

Second, post-quantum cryptography clashes with 250-byte unacknowledged broadcast frames. Harvest-Now-Decrypt-Later (HNDL) adversaries can record 2.4 GHz broadcasts today and break classical `X25519` exchanges [27], [28] later on a quantum computer. Hybrid encapsulation with NIST FIPS 203 `ML-KEM-512` (800 B public keys, 768 B ciphertexts) [13] closes this passive window, whereas signing every routine control operation with FIPS 204 `ML-DSA-44` (2,420 B signatures, 1,312 B public keys) [14], [15] adds 10 extra fragments on ESP-NOW v1 links [12] and sharpens multi-chunk drop probability.

Third, microcontrollers face narrow SRAM budgets and physical capture risk. An `ESP32-D0WD-V3` provides 320 KiB of usable DRAM, 8 KiB of `RTC_SLOW_MEM`, and an 8 KiB FreeRTOS `loopTask` stack [17], [51]. A naive static 16-UAV post-quantum conflict tree holding four conflict versions of 800-byte `mlkem_ek` keys across 31 nodes (99,200 B), cached 1,632-byte `mlkem_dk` keys across four levels (26,112 B), and 7,580 B of node metadata requires 132,892 B (129.78 KiB, over 60% of post-Wi-Fi heap; 69.59 KiB for a comparable 8-UAV static build) while leaving contiguous plaintext lattice secret keys in DRAM upon vehicle recovery [16].

Fourth, cryptography alone leaves operational swarm hazards open: single-insider mass-revocation abuse, reactive jamming of fragmented control bursts, unauthenticated PQC verification CPU floods, non-volatile counter loss across brownouts, and the gap between single-board hardware-in-the-loop (HIL) rigs and outdoor multi-UAV flights.

We implement and evaluate PQ-BeeKEM across Rust and ESP32 C++17 (`ESP32-D0WD-V3`), combining partition-tolerant hybrid post-quantum CGKA, Risk-Adaptive Dual-Tier authentication (`PQ-DualTier`), causal-keyed MAVLink v2 AEAD (`Group SMEP-BK` with ChaCha20-Poly1305 [18]–[20] and AES-128-GCM [21]–[24]), and ten-arena seed vaulting. Our contributions are:

1. *Partition-Tolerant PQ-BeeKEM with Dual-Tier Auth and Dynamic Join:* We extend conflict-tree CGKA with an order-independent subtree covered-mask resolution rule, monotonic CRDT OR-set revocation (`revoked_mask`) [58], Lamport-stamped causal DAGs [59], dynamic mid-flight joins (`OP_FLAG_JOIN`), anti-ghosting validation, and revoked-author quarantine. `PQ-DualTier` pairs `Ed25519` [25], [26] with a 32-byte `PQ-HMAC` (0 extra chunks) for routine updates, splits, and normal merges, while enforcing FIPS 204 `ML-DSA-44` with structural anti-downgrade verification for permanent revocations, dynamic joins, and post-change merges. Upon convergence, every member rotates `reunion_auth_key` in zero extra messages.
2. *Embedded Wire, Flash DROM, and RAM Co-Design:* Wire trimming, four-state `EkKind` tree compression with zero-copy Flash DROM `ML-KEM-512` and `ML-DSA-44` rosters, and four-bank seed vaulting (`Esp32WhiteBoxVault` and `Esp32SeedVault`) [30], [31] cut active same-$N$ boot tree SRAM by 90.2% at $N=8$ (69.59 KiB to 6.81 KiB; 12.28 KiB all-rotated) and 87.6% at $N=16$ (129.78 KiB to 16.12 KiB). No idle plaintext `mlkem_dk` or `mldsa_sk` key resides in DRAM.
3. *Causal-Keyed Broadcast Data Plane (`Group SMEP-BK`) and Dual-Transport Firmware:* Tagging MAVLink v2 containers with a 32-bit content-addressed `key_id = OpId[0..4]` indexing a 4-slot vault ring avoids integer epoch collisions across concurrent partitions and enables 0-RTT decryption with post-AEAD RFC 6479 anti-replay [50]. One C++17 codebase builds both a Wi-Fi UDP HIL testbench and a native ESP-NOW broadcast firmware with EMA RSSI hysteresis and 16-byte `BKN1` selective chunk NACKs.
4. *Cross-Language Verification, Silicon Benchmarks, and Residual Risk Audit:* We verify bit-exact parity across 58 Rust unit/integration tests (including OpenSSL 4.0.3 FIPS 203/204 KATs and security regression checks) and 7 C++17-to-Rust interop suites, report physical `ESP32-D0WD-V3` scaling, merge, `ML-DSA-44` verify, and loss measurements, and catalog the residual cryptographic, RF, and firmware risks in Section VII.

---

## II. Related Work

Early UAV security surveys documented eavesdropping, spoofing, and replay on cleartext MAVLink links [1], [2], [4], motivating symmetric payload wrappers such as MAVSec [32]. At adjacent layers, IEEE 802.1AE MACsec protects wired LAN segments [33], while SROS 2 authenticates DDS middleware on Linux companion computers via X.509 certificates [34]. None of these designs support partition-tolerant group forward secrecy or fit 250-byte microcontroller broadcast frames.

IETF MLS (RFC 9420 [9], RFC 9750 [10]) provides $O(\log N)$ TreeKEM rekeying under a centralized commit order, extended by TreeSync [39], Quarantined-TreeKEM [40], post-quantum MLS application authentication [15], and amortized PQ combiners [41]. For aerial swarms, Dietz *et al.* [11] showed how packet loss and link splits stall standard MLS groups, and Soler *et al.* [42] profiled OpenMLS memory overhead. Rochford *et al.* [43] analyzed UAS cryptographic scaling, while Xue *et al.* [44] designed an asynchronous UAV TreeKEM scheme (`Hide in a Tree`) using classical primitives on companion-class hardware.

Decentralized CGKA protocols eliminate the Delivery Service: DCGKA [35] incurs $O(N)$ state growth, whereas CoCoA [36], FREEK [37], and DMLS [38] tolerate forks using host-resident state graphs. Zelenka and Good's BeeKEM (*Keyhive*) [57] preserves binary TreeKEM scaling via node-level conflict sets over a causal DAG, but targets classical `X25519` keys over reliable host sync channels. On microcontrollers, KEMTLS [45], Espressif's `esp-pqc` [46], and Blanco-Romero *et al.* [47] evaluate `ML-KEM` and `ML-DSA` for pairwise TLS/DTLS 1.3 or entropy services with unmasked RAM keys rather than broadcast groups. Table I compares PQ-BeeKEM with prior work.

**TABLE I. Architectural Comparison of UAV Security, MLS/DCGKA Protocols, and Embedded PQC Systems**

| Approach | Scope | Split & Merge | Post-Quantum Auth & KEM | $\le 250$-B Broadcast | Embedded Key-RAM Model |
| :--- | :--- | :--- | :--- | :--- | :--- |
| MAVLink v2 Sign [5], [6] | MAVLink framing | Static PSK only | None (CRC / SHA-256) | 1-frame stateless | Plaintext static secret |
| MAVSec [32] / MACsec [33] / SROS 2 [34] | MAVLink / LAN / DDS | Pairwise or static PKI | Classical only | LAN / RTPS MTU | Plaintext / POSIX RAM |
| RFC 9420 MLS / OpenMLS [9], [42] | E2E group messaging | Breaks on concurrent split | Extensible (heavy tree) | Ordered stream | Plaintext heap (~MB) |
| UAV MLS (Dietz [11], Xue [44]) | Aerial swarm group | Loss study / async leader | Classical TreeKEM | Sim / IP datagrams | Companion RAM; unmasked |
| DCGKA / CoCoA / FREEK / DMLS [35]–[38] | Decentralized CGKA | Fork/concurrent tolerant | Classical / theoretical | Large host frames | Host RAM; no MCU port |
| Keyhive BeeKEM [57] | Local-first DAG | Causal conflict merge | Classical (`X25519`) | Reliable doc sync | Host heap; unmasked |
| KEMTLS [45] / `esp-pqc` [46] / DTLS [47] | Pairwise TLS/DTLS | 1-to-1 session only | `ML-KEM` / `ML-DSA` | TCP/IP records | Plaintext RAM; no group |
| **PQ-BeeKEM (this work)** | **Broadcast MAVLink + L2/L3** | **Multi-partition Split (2-way HIL; 3-way tested) + Dynamic Join + $O(\log N)$ Merge** | **`ML-KEM-512` + Dual-Tier `PQ-HMAC`/`ML-DSA-44`** | **8-B `"SC"` + 16-B `BKN1` NACK + ESP-NOW** | **6.81 KiB Tree (-90.2% vs. $N=8$ naive) + 10-Arena Vault (0 B idle `dk`/`sk`)** |

---

## III. System and Threat Model

### A. Swarm Provisioning and Dual-Transport Radio Targets

We model a swarm of capacity $N \in \{2, 4, 8, 16\}$ UAVs provisioned offline before flight using our host tool `beekem_keygen` (which generates the Genesis operation `Op_0` from an initial mission secret). Each vehicle receives a `group_id`, the public mission roster (`Ed25519` 32 B, `X25519` 32 B, `ML-KEM-512` 800 B, and `ML-DSA-44` 1,312 B public keys pinned in Flash `.rodata` DROM), and only its own 32-byte identity and leaf seeds. No peer private seed is stored on another vehicle. Unpopulated capacity slots remain blank (0 B heap) until admitted mid-flight via `OP_FLAG_JOIN`. Binding each leaf index $i \in \{0,\dots,N-1\}$ to long-term `Ed25519` and `ML-DSA-44` verifying keys prevents MAC-address or MAVLink `SYSID` spoofing from impersonating another UAV or re-admitting a banned identity.

One C++17 codebase (`beekem_esp32.h`, `main.cpp`) compiles two firmware targets for `ESP32-D0WD-V3` (dual-core Xtensa LX6 at 240 MHz, 320 KiB DRAM [17]): `esp32dev` (Wi-Fi UDP HIL testbench enforcing 250-byte `"SC"` control chunks against our Rust multi-UAV harness) and `esp32dev_espnow` (native Layer-2 broadcast to `FF:FF:FF:FF:FF:FF` over ESP-NOW v1's 250-byte payload limit via `esp_now_send` [12], compared against ESP-NOW v2's 1,470-byte MTU on newer Espressif chips in Section VII).

### B. Adversary Capabilities and Scope Boundaries

On the wireless channel, we consider a Dolev-Yao network and HNDL adversary [48] capable of recording 2.4 GHz broadcasts for future quantum decryption, dropping, reordering, replaying, or injecting packets, and attempting tier-downgrade attacks. Hybrid `ML-KEM-512 + X25519` blocks passive HNDL key recovery. Under `PQ-DualTier`, Tier-2 `ML-DSA-44` resists active quantum forgery on `Leave`, `Join`, and `Post-Change Merge`, while Tier-1 `PQ-HMAC` resists external quantum forgery whenever receivers hold a synchronized 256-bit `reunion_auth_key`. Wideband RF jamming falls outside cryptographic scope.

Against partitioned sub-swarms and captured nodes, sibling partitions $A$ and $B$ must not decrypt each other's pre-merge traffic even after reuniting (cross-partition backward secrecy), and mid-flight reinforcements must not decrypt pre-join traffic (pre-join backward secrecy). When a UAV $r$ is captured, banning $r$ via Tier-2 `ML-DSA-44` `OP_FLAG_REVOKE` must exclude $r$ immediately (0-op post-compromise security, PCS), persist across merges via CRDT OR-set monotonicity, and block $r$ from injecting new `BKO1` operations or `BKB1` beacons. We separate post-ban defense from pre-ban insider revocation abuse, post-revoke partitioned Tier-1 fallback windows, and shared-key data-plane impersonation, all detailed in Section VII.

Against physical memory inspection, our ten-arena vault raises the bar against static DRAM scanning for contiguous plaintext `mlkem_dk` (1,632 B) or `mldsa_sk` (2,560 B) keys [16] by keeping primary 32-byte seeds Boolean-split across four memory regions. It does *not* protect against simultaneous full-chip JTAG/DMA dumps (which require burning ESP32 `JTAG_DISABLE`, Flash Encryption, and Secure Boot v2 eFuses) or differential power, computation, and electromagnetic analysis (DPA/DCA/EMA) [49], and Section VII documents the auxiliary secrets that remain in DRAM in the current prototype.

---

## IV. Protocol, Lifecycle, and Wire Co-Design

This section specifies the `Group SMEP-BK` data plane (Section IV-A), traces the four-phase handshake, join, revocation, and quarantine lifecycle (Section IV-B), defines `PQ-DualTier` authentication (Section IV-C), and details conflict-tree resolution and wire trimming (Section IV-D); hardware memory vaulting follows in Section V.

### A. Causal-Keyed Data Plane (`Group SMEP-BK`, +35 B) and Dual-Tier Wire Layouts

Sequential MLS epoch integers collide whenever two disconnected sub-swarms advance from the same ancestor. `Group SMEP-BK` tags each data packet with a content-addressed 32-bit `key_id = OpId[0..4]` derived from the causal operation identifier `OpId = SHA-256("BEEKEM-OPID-V1" || BKO1_body)[0..16]`. Fig. 1 illustrates the data frame, the `PQ-DualTier` `BKO1` control frame, the 8-byte `"SC"` chunker, and the 16-byte `BKN1` selective NACK.

![PQ-BeeKEM wire framing for Group SMEP-BK data plane, Dual-Tier BKO1 control operations, 8-byte SC chunks, and 16-byte BKN1 NACK.](figures/beekem_frame_structure.svg)

*Fig. 1. PQ-BeeKEM wire layouts: (a) `Group SMEP-BK` MAVLink v2 frame ($N+47$ B total including the 1-byte `LEN` field; +35 B over unsigned MAVLink v2; $N \le 203$ B on 250-B ESP-NOW v1), binding `STX`, `INC..COMPID`, and the 16-byte `H_BK` header into 22-B AAD (`LEN` and `Outer ID` excluded); (b) Dual-Tier `BKO1` frame branching to Tier-1 +32 B `PQ-HMAC` or Tier-2 +2,420 B `ML-DSA-44`; (c) 8-byte `"SC"` broadcast chunk; and (d) 16-byte `BKN1` selective NACK and generic L2/L3 envelope (+26 B).*

`Group SMEP-BK` wraps the 3-byte `InnerMsgID` and $N$-byte MAVLink payload $P$ inside a MAVLink v2 container (`STX = 0xFD`, `LEN`, `INC = 0x80`, outer ID `0x00FE00` [5], max $N = 220$ B in framing and $N \le 203$ B within 250-byte ESP-NOW v1 frames) prefixed by a 16-byte header $H_{\mathrm{BK},16\,\mathrm{B}}$ (`group_id`, `key_id`, `flags|cipher`, `sender_leaf`, and 8-byte counter $C$). Using HKDF-SHA256 [29], each causal root derives a 32-byte traffic key $K_{\mathrm{Op}}$ and 3-byte `KeySalt`, forming 22-byte AAD $A_{\mathrm{BK}}$ and a per-sender 96-bit nonce:

$$
A_{\mathrm{BK}} = \mathrm{STX} \parallel \mathrm{INC} \parallel \mathrm{CMP} \parallel \mathrm{SEQ} \parallel \mathrm{SYSID} \parallel \mathrm{COMPID} \parallel H_{\mathrm{BK},16\,\mathrm{B}}, \qquad \nu = \mathrm{KeySalt}_{3\,\mathrm{B}} \parallel \mathrm{sender\_leaf}_{1\,\mathrm{B}} \parallel C_{8\,\mathrm{B}}.
$$

A 4-slot vault ring (`Arenas 0..3`, Section V-B) indexed by `key_id` allows 0-RTT decryption across concurrent merge branches. Per-sender 64-packet anti-replay bitmaps (RFC 6479 [50], `SmepAntiReplay` instantiated as `sender_replay[MAX_LEAVES]`) run a read-only freshness check prior to AEAD verification and commit state only after tag authentication passes, blocking forged high counters from shifting honest windows. For generic non-MAVLink frames with caller header $H$ ($\le 54$ B on ESP32), `SecL2L3Frame` appends `SID(2 B) + C(8 B) + Tag(16 B)` (+26 B).

### B. Security Lifecycle: Handshake, Dynamic Join, Leave/Ban, and Compromise Defense

Fig. 2 traces the four-phase lifecycle across sponsor, active teammates, a joining reinforcement, and a compromised node.

![PQ-BeeKEM end-to-end security lifecycle covering bootstrap handshake, dynamic mid-flight join, compromise leave/ban, and post-ban quarantine.](figures/beekem_lifecycle_handshake.svg)

*Fig. 2. PQ-BeeKEM security lifecycle: (1) Bootstrap from Flash DROM rosters and 1 Hz `BKB1` beacons with `BKQ1` op-pull and `BKN1` chunk NACK; (2) Dynamic mid-flight admission (`OP_FLAG_JOIN`, Tier-2 `ML-DSA-44`) using pre-authorized/out-of-band identity keys; (3) Compromise detection and permanent ban (`OP_FLAG_REVOKE`, Tier-2 `ML-DSA-44`) achieving 0-op PCS on traffic keys and converged `reunion_auth_key`; and (4) Post-ban enforcement blocking revoked senders, slot-overwrite joins, and structural downgrade attacks.*

1. *Discovery Handshake (`BKB1`, `BKQ1`, `BKN1`):* Drones broadcast a 1 Hz `Ed25519`-signed `BKB1` beacon (96–144 B, single frame) with wire order `(group_id, sender_leaf, n_heads, lamport, active_mask, revoked_mask, heads[1..4], sig[64])`. Receivers reject beacons from revoked leaves. To dampen multipath flapping, `SwarmPartitionTracker` marks a peer `absent` after 4,000 ms of silence and marks it merge-eligible after three consecutive valid beacons whose 3/4-weighted exponential moving average (EMA) RSSI (initialized at $-50$ dBm) reaches at least $-82$ dBm. An unknown head triggers a 24-byte `BKQ1` pull. Under `esp32dev_espnow`, when a partial multi-chunk frame's elapsed age since chunk 0 reaches $\ge 120$ ms (rate-limited every 150 ms), the receiver emits a 16-byte `BKN1` NACK (`"BKN1" || gid || frame_tag || total_chunks || missing_mask[8B]`) so peers retransmit only missing 250-byte fragments.
2. *Dynamic Mid-Flight Join (`OP_FLAG_JOIN`):* Reinforcement UAVs occupy blank capacity slots (`in_group = false`, `has_reunion_key = false`), pre-tagging their own leaf seed with deterministic `join_leaf_init_op_id = SHA-256("BEEKEM-JOIN-LEAF" || gid || join_leaf)[0..16]`. When an active sponsor admits UAV $j$ (supplied with $j$'s pre-authorized/out-of-band public keys; no separate join-request wire protocol is implemented in `main.cpp`), it calls `create_join_op()` to broadcast a Tier-2 `ML-DSA-44` `BKO1` carrying `BkJoinPayload` (`join_leaf`, `ed25519_pk`, `x25519_pk`, `mlkem_ek`, `mldsa_pk`; 2,177 B in `PQ-DualTier`) and encapsulates the fresh path secret directly to leaf $j$. Receivers enforce `(joined_mask & (1 << join_leaf)) == 0` so no join can overwrite an active member's keys. Prior DAG ops sync to $j$ with `NO_KEY` status; `Op_Join` unseals only the new epoch key.
3. *Compromise Revocation and Permanent Ban (`OP_FLAG_REVOKE`):* Upon detecting capture of UAV $r$, a sponsor sets `revoked_mask |= (1 << r)` (propagated monotonically by CRDT bitwise OR across DAG parents [58]), excludes $r$ from tree resolution, and signs with mandatory Tier-2 `ML-DSA-44`. Honest receivers verify `Ed25519` and `ML-DSA-44`, structurally prune old traffic keys (0-op PCS), and rotate `reunion_auth_key` from the new `ML-KEM-512` `root_secret` on converged operations (or wipe `reunion_auth_key` and set `reunion_dirty = true` if partitioned, Section IV-C). Receiving its own ban causes $r$ to wipe its KeyVault (`in_group = false`).
4. *Post-Ban Lockout, Anti-Ghosting, and Structural Anti-Downgrade:* Receivers drop `BKO1` ops and `BKB1` beacons from any leaf in `revoked_mask`, reject any non-absent active receiver omission from `ciphertexts` (anti-ghosting), and enforce Tier-2 `ML-DSA-44` structurally (`parents.len() > 1 || root_is_conflicted()`) rather than trusting the author's `OP_FLAG_MERGE` bit.

### C. Risk-Adaptive Dual-Tier Post-Quantum Authentication (`PQ-DualTier`)

Signing every routine split or merge with `ML-DSA-44` adds 2,420 B (+10 chunks on 250-B ESP-NOW v1), while classical `Ed25519` alone leaves membership changes exposed to an active quantum adversary. `PQ-DualTier` derives a 256-bit group authenticator $K_{\mathrm{reun}}$ (`reunion_auth_key` in code) from the `ML-KEM-512` root secret via salted HKDF-SHA256:

$$
\mathrm{PRK} = \mathrm{HKDF\text{-}Extract}\!\left(\text{"BEEKEM-REUN-SALT"},\; \mathrm{root\_secret}_{\mathrm{PQ}}\right), \quad K_{\mathrm{reun}} = \mathrm{HKDF\text{-}Expand}\!\left(\mathrm{PRK},\; \text{"BEEKEM-REUN-K1"} \parallel \mathrm{gid} \parallel \mathrm{OpId}\right),
$$

$$
\tau_{\mathrm{T1}} = \mathrm{HMAC\text{-}SHA256}\!\left(K_{\mathrm{reun}},\; \text{"BEEKEM-PQHMAC-V1"} \parallel \mathrm{BKO1\_body}\right).
$$

- *Tier 1 (`OP_FLAG_AUTH_PQ_HMAC`, +32 B, 0 extra chunks):* Used for routine updates, partition splits, and normal merges when `reunion_dirty == false`. At $N=8$, a Tier-1 split is 4,308 B (18 chunks) and a normal merge is 5,130 B (22 chunks), adding zero ESP-NOW frames over `PQ-Hybrid`.
- *Tier 2 (`OP_FLAG_AUTH_MLDSA`, +2,420 B):* Mandatory for every `OP_FLAG_REVOKE` (8,308 B / 35 chunks at $N=8$), `OP_FLAG_JOIN` (8,873 B / 37 chunks for a partitioned 2-ciphertext join; 9,679 B / 40 chunks at 3 ciphertexts), and `Post-Change Merge` (`reunion_dirty == true`). When a converged Tier-2 operation reaches all active joined members with zero root conflicts, every honest member (including newly joined UAVs that never saw `Op_0`) derives a fresh $K_{\mathrm{reun}}$ from `root_secret` in zero extra messages and clears `reunion_dirty`. When a revocation occurs while partitioned, local members wipe $K_{\mathrm{reun}}$ (`has_reunion_key = false`, `reunion_dirty = true`) and escalate their own authored operations to Tier-2; Section VII notes the resulting temporary verification trade-off on incoming foreign Tier-1 operations while `has_reunion_key == false`.

### D. Conflict-Key Resolution, Order-Independent Concurrent Joins, and Wire Trimming

PQ-BeeKEM maps $N \le 16$ slots onto even leaf indices $2i$ of a left-balanced binary tree ($2N - 1 \le 31$ nodes, depth $D = \log_2 N \le 4$, root node $N-1$) [9], [57]. Each node $x$ holds up to `MAX_CONFLICTS = 4` `NodeVersion` entries, and the deterministic SHA-256 `tree_hash` summarizes all node versions, `revoked_mask`, and (in `PQ-DualTier`) `joined_mask` plus `SHA-256(mldsa_pk)`. To guarantee order-independent `tree_hash` convergence when Partition $A$ admits UAV `#4` concurrently with Partition $B$ admitting UAV `#5`, the wire `absent_mask` encodes both partitioned peers and unjoined slots. Each operation's target set $T(\mathrm{Op}) = \mathrm{all\_leaves}(N) \setminus (\mathrm{Op.revoked\_mask} \cup \mathrm{Op.absent\_mask})$ is therefore self-contained and CRDT-commutative. Copath resolution accepts a single unconflicted version $(x, v)$ if and only if its coverage matches the required active subset of subtree $x$:

$$
\mathrm{resolve}(x, T) = \begin{cases} \emptyset, & \text{if } T \cap \mathrm{Sub}(x) = \emptyset, \\ \{(x, v)\}, & \text{if } |\mathcal{V}(x)| = 1 \text{ and } v.\mathrm{covered\_mask} = T \cap \mathrm{Sub}(x), \\ \emptyset, & \text{if } x \text{ is a leaf,} \\ \mathrm{resolve}(\ell(x), T) \cup \mathrm{resolve}(r(x), T), & \text{otherwise.} \end{cases}
$$

Fig. 3 traces an 8-slot tree initialized with Genesis `{0,1,2,3}` and blank slots `{4..7}` through RF split (`A={0,1}`, `B={2,3}`), concurrent mid-flight joins (`#4` in $A$, `#5` in $B$), conflict-root DAG sync (`NO_KEY`, preserving cross-partition and pre-join backward secrecy), and single-operation $O(\log N)$ reunification.

Two payload reductions shrink every `BKO1` frame while binding each wrapped secret to its recipient node: omitting the never-encapsulated root `mlkem_ek` saves 800 B/op, and reusing one 32-byte ephemeral `X25519` key across $m$ copath targets saves $32(m-1)$ B via a salted target-scoped HKDF combiner (`HKDF-Extract("BEEKEM-PQ-SALT01", ss_x || ss_pq)` expanded with `"BEEKEM-PQWRP1" || gid || node || op_prefix`, inspired by HPKE multi-recipient context binding [60]; Classical mode uses `"BEEKEM-WRAP-SALT"` / `"BEEKEM-WRAP01"`). For 250-byte broadcast links, the 8-byte `"SC"` chunker carries 242 payload bytes per frame (up to 64 chunks, or 15,488 B) tagged with an 8-bit FNV-1a `frame_tag`.

![PQ-BeeKEM partition split, concurrent mid-flight joins, conflict-tree sync, and single-op O(log N) Dual-Tier merge flow.](figures/beekem_split_merge_flow.svg)

*Fig. 3. Four-stage PQ-BeeKEM split-and-merge flow on an 8-slot binary tree (`Op_0` active `{0,1,2,3}`, blank `{4..7}`): (1) Unified Genesis swarm sharing $K(\mathrm{Op}_0)$ and `reunion_auth_key`; (2) RF split (>4 s silence) where $A=\{0,1\}$ and $B=\{2,3\}$ rekey via Tier-1 `PQ-HMAC` and concurrently admit `#4` and `#5` via Tier-2 `ML-DSA-44`; (3) Reunion sync (`BKB1` + `BKQ1`) forming a Root 7 conflict set (0 B PQ heap, `NO_KEY` backward secrecy, exact binary subtrees `N1`, `N5`, `L4`, `L5`, order-independent `tree_hash`); and (4) Single $O(\log N)$ merge staying on Tier-1 (5,130 B / 22 ch) when unchanged or escalating to Tier-2 `ML-DSA-44` when `reunion_dirty = 1`.*

---

## V. Embedded Memory Compression and Ten-Arena Seed Vaulting on ESP32

### A. Four-State `EkKind` Tree Storage and Flash DROM Rosters

Comparing equal swarm sizes, a naive static $N=8$ post-quantum conflict tree (15 nodes, 3 levels) holding `15 × 4 × 800 = 48,000` B of `mlkem_ek`, `3 × 4 × 1,632 = 19,584` B of cached `mlkem_dk`, and 3,676 B of `PublicNode`/identity metadata consumes 71,260 B (69.59 KiB) of DRAM (132,892 B / 129.78 KiB at $N=16$). `beekem_esp32.h` lowers active $N=8$ boot tree RAM to 6,972 B (6.81 KiB, -90.2%; rising to 12,572 B / 12.28 KiB, -82.4%, once all 7 peer leaves rotate off Flash DROM) and $N=16$ boot tree RAM to 16,508 B (16.12 KiB, -87.6%; 27.84 KiB all-rotated) using four `EkKind` classes (Fig. 4):

- `EK_NONE` (*Root, 0 B*): Root nodes omit `mlkem_ek`.
- `EK_DROM_800` (*Genesis Peer Leaves, 0 B DRAM*): All 16 pre-provisioned `ML-KEM-512` leaf keys (12.5 KiB) and 16 `ML-DSA-44` verifying keys (20.5 KiB) live in `const` SPI Flash `.rodata` mapped through ESP32 DROM [51]; leaves point to Flash and allocate heap only after key rotation or mid-flight join.
- `EK_HASH_32` (*Own Leaf and Direct Path, 32 B heap digest*): A UAV never encapsulates to its own path, needing own-path `mlkem_ek` values solely for Merkle `tree_hash` calculation. Hashing `SHA-256(mlkem_ek)` into a 32-byte heap allocation (`new uint8_t[32]`) and freeing the 800-byte key saves 768 B per level ($3 \times 32 = 96$ B at $N=8$).
- `EK_HEAP_800` (*Sibling Subtrees Only*): Dynamic 800-byte heap buffers are allocated strictly for non-root sibling nodes ($4 \times 800 = 3,200$ B at $N=8$ boot) and freed immediately when merges prune superseded versions.

![PQ-BeeKEM four-state EkKind memory compression and Flash DROM roster architecture cutting N=8 TreeRAM from 69.59 KiB to 6.81 KiB.](figures/beekem_memory_architecture.svg)

*Fig. 4. Same-$N$ memory compression on `ESP32-D0WD-V3` ($N=8$, `Leaf #3`): replacing a 69.59 KiB naive static $N=8$ PQ tree with four `EkKind` classes, zero-copy Flash DROM `ML-KEM`/`ML-DSA` rosters (33.0 KiB in Flash, 0 B DRAM), and Zero-Idle-DK/SK seed vaulting yields 6.81 KiB active TreeRAM at boot (-90.2%) and 12.28 KiB all-rotated (-82.4%).*

### B. Zero-Idle-DK/SK Ten-Arena Physical Memory Scattering

Our ten-arena vault is an experimental software Boolean-masking and multi-bank scattering layer, not a side-channel-resistant white-box cipher [30], [49]. `Arenas 0..3` use `Esp32WhiteBoxVault` (storing the 4-slot `key_id` traffic ring), whereas `Arenas 4..9` use `Esp32SeedVault` (`Arena 4` seals the 32-byte `Ed25519` seed, `Arenas 5..8` seal the four primary 32-byte direct-path seeds totaling 128 B with 0 B idle `mlkem_dk`, and `Arena 9` seals the 32-byte `ML-DSA-44` seed $\xi$ in `PQ-DualTier` mode with 0 B idle `mldsa_sk`). Each 32-bit secret word $K[w]$ is XOR-split across four stored shares [31] and a runtime binding word $S_{\mathrm{bind}}[w]$:

$$
K[w] = S_0[\pi(w)] \oplus S_1[\pi(w)] \oplus S_2[\pi(w)] \oplus S_3[\pi(w)] \oplus S_{\mathrm{bind}}[w].
$$

Each arena holds 1 live slot and 15 chaff slots [52] (512 B/arena; 5,120 B per active bank = 20,480 B active across `DRAM_SRAM2`, 32-bit word-only `IRAM_SRAM0` [51], `SRAM1_DMA`, and 62.5% of 8,192 B `RTC_SLOW_MEM` [17], plus a 5,120 B static DRAM fallback buffer `g_wb_bank2_fallback` = 25,600 B total bank reservation). On each access, the vault draws three `esp_random()` words [53] ($\Delta_3 = \Delta_0 \oplus \Delta_1 \oplus \Delta_2$), hops slots, and overwrites the retired slot with XOR-masked deltas. `ML-KEM-512` decapsulation (`PqDecapsBuf`, 2,432 B) and Tier-2 `ML-DSA-44` signing expand secret keys transiently on the heap to stay within the 8 KiB `loopTask` stack, then `volatile`-wipe them before returning. For symmetric data traffic, ChaCha20-Poly1305 avoids AES table cache-timing leakage [55] and preserves 256-bit symmetric keys against Grover search [56] (scoped within NIST Category 1/2 tactical missions alongside `ML-KEM-512`), subject to strict nonce uniqueness [24], [54]. Fig. 5 maps all ten arenas and their threat boundaries.

![Ten-arena physical memory scattering across DRAM, IRAM, SRAM1 DMA, and RTC_SLOW memory on ESP32-D0WD-V3 including Arena 9 ML-DSA-44 seed.](figures/esp32_key_protection.svg)

*Fig. 5. Ten-arena physical memory scattering across `DRAM_SRAM2`, `IRAM_SRAM0`, `SRAM1_DMA`, and `RTC_SLOW` on `ESP32-D0WD-V3` (20,480 B active + 5,120 B DRAM fallback), separating `Esp32WhiteBoxVault` (`Arenas 0..3`) and `Esp32SeedVault` (`Arenas 4..9`) with explicit prototype caveats.*

---

## VI. Experimental Evaluation

### A. Testbed, Firmware Footprint, and Measurement Provenance

We separate three validation tiers. First, physical `ESP32-D0WD-V3` (Rev 301 / rev 3.1, 240 MHz) runs over Wi-Fi UDP HIL enforcing 250-byte `"SC"` control chunks provide scaling, split/merge, and packet-loss timings (`logs/beekem_eval_phase2_pq.json`, `logs/beekem_eval_phase1.json`, timed via Arduino `micros()`), supplemented by on-silicon `ml_dsa_44.h` verify differentials logged on the same board in our predecessor SW-MLS harness (`logs/sw_mls_eval_2026-11-25.json`) and 1-to-1 SMEP AEAD microbenchmarks (`esp_timer_get_time()`). Second, compiled PlatformIO firmware builds (`pio run`, `MODE_PQ_DUAL_TIER` default) report exact static RAM and flash footprints (`esp32dev` defaults to $N=8$, `esp32dev_espnow` to $N=4$). Third, 58 Rust tests (including OpenSSL 4.0.3 FIPS 203/204 KATs, 3-way splits, and security regressions) and 7 C++17-to-Rust interop suites verify `PQ-DualTier`, Dynamic Join, anti-ghosting, structural anti-downgrade, and `BKN1` NACK parity. Table II lists the hardware setup and compiled footprints.

**TABLE II. Experimental Testbed and Compiled Dual-Transport Three-Mode `PQ-BeeKEM` Firmware Footprints**

| Parameter | Embedded UAV Leaf (`ESP32-D0WD-V3`) | Host Evaluation & Interop Harness |
| :--- | :--- | :--- |
| **Platform & CPU** | `ESP-WROOM-32` (`ESP32-D0WD-V3` Rev 301 / rev 3.1), dual Xtensa LX6 @ 240 MHz [17] | Apple Silicon Mac (`aarch64-apple-darwin`, 16 GB RAM) |
| **Toolchain** | PlatformIO `espressif32`, Arduino ESP32, Xtensa GCC `8.4.0` | `rustc 1.97.1` (`--release`), `clang++ -std=c++17 -O2` |
| **`esp32dev` (UDP HIL, 3-Mode, $N=8$)** | Static RAM: 77,056 / 327,680 B (23.5%); Flash: 860,205 / 1,310,720 B (65.6%) | Bundled `ML-KEM-512` + `ML-DSA-44` + `PQ-HMAC` + `BKN1` |
| **`esp32dev_espnow` (L2, 3-Mode, $N=4$)** | Static RAM: 78,576 / 327,680 B (24.0%); Flash: 857,197 / 1,310,720 B (65.4%) | `FF:FF:FF:FF:FF:FF` + promiscuous RSSI + `BKN1` tick |
| **Vault & Genesis Heap Headroom** | `RTC_SLOW`: 5,120 / 8,192 B (62.5%); Genesis Free Heap ($N=4..16$ PQ): 194.1–203.9 KiB | Full Dual-Tier + Join + `BKN1` + 16 DROM PKs: +112 B static DRAM |

Adding `ML-DSA-44`, Dynamic Join, `PQ-HMAC`, `BKN1`, and 16 Flash DROM `ML-DSA-44` public keys (20,992 B) increases static SRAM by 112 B (76,944 B to 77,056 B on `esp32dev`; 78,464 B to 78,576 B on `esp32dev_espnow`) and flash by ~33 KiB (<66% of the 1,280 KiB app partition).

### B. Data-Plane AEAD Microbenchmarks (1-to-1 SMEP Baseline)

Tables III and IV report 10,000-iteration host benchmarks (`src/main.rs`) and single-run 500-iteration physical `ESP32-D0WD-V3` timings (`SmepEngine::run_on_device_benchmark`, 28-byte payload, timed via `esp_timer_get_time()` including KeyVault reconstruction and zeroization). Note that these microbenchmarks measure the underlying 1-to-1 SMEP AEAD engine (16-B AAD, +29 B wire) rather than `Group SMEP-BK`'s 22-B AAD wrapper (+35 B, differing by 6 AAD bytes inside the same AEAD core).

**TABLE III. Rust Host AEAD Microbenchmarks (1-to-1 SMEP Baseline, Apple Silicon; 10,000 Iterations/Config)**

| MAVLink Message | Payload (B) | Cipher Suite | Encapsulate (µs) | Decode (µs) | Combined (µs) | Rate (iter/s) |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: |
| `Heartbeat` (Msg 0) | 9 | ChaCha20-Poly1305 / AES-128-GCM | 0.727 / 1.057 | 0.668 / 1.016 | 1.396 / 2.074 | 650k / 470k |
| `Attitude` (Msg 30) | 28 | ChaCha20-Poly1305 / AES-128-GCM | 0.723 / 1.241 | 0.680 / 1.190 | 1.403 / 2.430 | 641k / 403k |
| `GlobalPositionInt` (Msg 33) | 28 | ChaCha20-Poly1305 / AES-128-GCM | 0.529 / 1.160 | 0.613 / 1.133 | 1.143 / 2.293 | 810k / 427k |
| `CommandLong` (Msg 76) | 33 | ChaCha20-Poly1305 / AES-128-GCM | 0.486 / 1.347 | 0.444 / 1.321 | 0.930 / 2.668 | 990k / 368k |

**TABLE IV. Physical `ESP32-D0WD-V3` AEAD Microbenchmarks (1-to-1 SMEP Baseline, One Run of 500 Iterations, 28-B Payload)**

| Configuration | Encrypt (µs) | Decrypt (µs) | Combined (µs)* | Derived Rate (pairs/s)* | Encrypt Speedup vs. SW AES |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Software AES-128-GCM (Plain / KeyVault) | 660.4 / 666.8 | 661.4 / 667.6 | 1,321.7 / 1,334.4 | 757 / 749 | 1.00× / 0.99× |
| Hardware-Assisted AES-128-GCM | 146.7 | 148.2 | 294.9 | 3,391 | 4.50× |
| Software ChaCha20-Poly1305 (Plain / KeyVault) | 61.6 / 110.1 | 62.4 / 110.9 | 123.9 / 221.0 | 8,069 / 4,524 | 10.72× / 6.00× |
| Generic L2/L3 Envelope + ChaCha20 + KeyVault | 112.5 | 113.5 | 226.0 | 4,426 | 5.87× |

*\*Combined µs and pairs/s are computed from unrounded 500-iteration totals; Speedup reports `660.4 / Encrypt_µs`.*

Vaulted ChaCha20-Poly1305 encrypts a 28-byte payload in 110.1 µs (4,524 pairs/s, 90× a 50 Hz autopilot telemetry loop) and beats hardware AES-128-GCM (146.7 µs) because ESP32 evaluates $\mathrm{GF}(2^{128})$ `GHASH` in software [17].

### C. Swarm Scaling ($N = 4, 8, 16$), Split/Merge, Dual-Tier Costs, and Loss Resilience

Table V reports physical `ESP32-D0WD-V3` scaling (Campaign A: 20 live `BKO1` ops/point), where `Active TreeRAM` and `Genesis Free Heap` (converted in binary KiB from `logs/beekem_eval_phase2_pq.json`) reflect the post-`BK00` Genesis snapshot prior to live peer rotations or `raw_cache` fill. Table VI reports 2-way split/merge runs (Campaign B: 20 cycles/mode with ESP32 `Leaf #3` authoring the merge operation `Op_M`) alongside verified `PQ-DualTier` wire sizes and the sibling SW-MLS on-silicon `ml_dsa_44.h` verification differential (+51.8–52.2 ms, `logs/sw_mls_eval_2026-11-25.json`).

**TABLE V. Physical `ESP32-D0WD-V3` Swarm Scaling ($N = 4, 8, 16$; 20 Live Ops/Config; 0 B Idle `mlkem_dk`)**

| Mode & Size | Genesis `TreeRAM` | PQ `ek` Heap | Genesis Free Heap | `BKO1` Wire (Chunks) | `Ed25519` Verify | KEM + Path | Total ESP32 CPU | OTA RTT (Mean / p50) |
| :--- | ---: | ---: | ---: | :---: | :---: | :---: | :---: | :---: |
| `Classical` $N=4$ | 1,724 B (1.68 KiB) | 0 B | 203.93 KiB | 307 B (2 ch) | $97.1 \pm 1.3$ ms | $97.8 \pm 0.0$ ms | $197.5 \pm 1.3$ ms | 222.8 / 212.6 ms |
| `Classical` $N=8$ | 3,676 B (3.59 KiB) | 0 B | 203.93 KiB | 378 B (2 ch) | $97.0 \pm 1.5$ ms | $130.4 \pm 0.0$ ms | $231.1 \pm 1.5$ ms | 256.4 / 245.6 ms |
| `Classical` $N=16$ | 7,580 B (7.40 KiB) | 0 B | 203.93 KiB | 449 B (2 ch) | $96.9 \pm 1.1$ ms | $163.0 \pm 0.0$ ms | $265.2 \pm 1.1$ ms | 288.6 / 280.7 ms |
| **`PQ-Hybrid` $N=4$** | **2,588 B (2.53 KiB)** | **864 B** | **202.96 KiB** | **3,443 B (15 ch)** | **$97.8 \pm 1.4$ ms** | **$130.4 \pm 0.0$ ms** | **$233.8 \pm 1.4$ ms (+18.4%)** | **287.6 / 284.2 ms** |
| **`PQ-Hybrid` $N=8$** | **6,972 B (6.81 KiB)** | **3,296 B** | **200.52 KiB** | **5,082 B (21 ch)** | **$98.5 \pm 1.2$ ms** | **$178.2 \pm 0.1$ ms** | **$287.1 \pm 1.2$ ms (+24.2%)** | **364.2 / 356.5 ms** |
| **`PQ-Hybrid` $N=16$** | **16,508 B (16.12 KiB)** | **8,928 B** | **194.11 KiB** | **6,721 B (28 ch)** | **$99.5 \pm 1.2$ ms** | **$225.9 \pm 0.1$ ms** | **$344.7 \pm 1.2$ ms (+30.0%)** | **453.4 / 437.2 ms** |

Enabling `ML-KEM-512` adds 36.3–79.6 ms (+18.4%–30.0%) because NTT polynomial arithmetic over $\mathbb{Z}_{3329}[X]/(X^{256}+1)$ runs in ~15 ms/level on 32-bit Xtensa registers, whereas our Arduino `Curve25519`/`Ed25519` baseline spends ~32.6 ms per `X25519` scalar multiply and ~97 ms per `Ed25519` verify (an unoptimized denominator that makes the *percentage* PQ surcharge appear smaller than against an assembly-tuned classical library).

**TABLE VI. Split, Merge, and Dual-Tier Operation Costs ($N = 8$; Silicon Runs & Verified C++17/Rust Parity)**

| Operation & Auth Tier | Wire Size ($\le 250$-B Chunks) | Backward Secrecy & Convergence | ESP32 Compute / Verification Provenance |
| :--- | :---: | :---: | :--- |
| `Classical` Split / 2-Way Merge | 340 B (2 ch) / 394 B (2 ch) | 20 / 20 (100%) (silicon) | $325.76 \pm 0.02$ ms ESP32 create merge (measured) |
| `PQ-Hybrid` Split / 2-Way Merge | 4,276 B (18 ch) / 5,098 B (22 ch) | 20 / 20 (100%) (silicon) | $427.08 \pm 0.13$ ms ESP32 create merge (measured) |
| **`PQ-DualTier` Tier-1 Split / Normal Merge (+32 B HMAC)** | **4,308 B (18 ch) / 5,130 B (22 ch)** | **100% (58 Rust + 7 C++17 tests)** | **0 extra chunks; +32 B HMAC-SHA256** |
| **`PQ-DualTier` Tier-2 Leave/Ban (`ML-DSA-44`)** | **8,308 B (35 ch)** | **100% + Quarantine + 0-op PCS** | **+51.8–52.2 ms verify (sibling SW-MLS ESP32 log); sign unmeasured** |
| **`PQ-DualTier` Tier-2 Dynamic Join (`ML-DSA-44`)** | **8,873 B (37 ch, `n_cts=2`) / 9,679 B (40 ch, `n_cts=3`)** | **100% Pre-Join & Split Backward Secrecy** | **2,177-B `BkJoinPayload` + 2,420-B `ML-DSA-44` sig** |

Campaign C injected uniform independent per-chunk drops ($p \in \{0\%, 5\%, 10\%, 15\%\}$, $n=15$ live UDP HIL runs/point) comparing blind 1× TX against 2× jittered TX (Table VII and Fig. 6; Classical 2-chunk loss values are taken from Phase 1 `logs/beekem_eval_phase1.json`, pre-shared-ephemeral 442 B, while `PQ-Hybrid` 21-chunk runs come from Phase 2). At 5% chunk loss, 2× jittered broadcast lifts 21-chunk `PQ-Hybrid` delivery from 40.0% to 100.0% (15/15). At 10%–15% loss, blind 1× fails (0/15) and 2× falls to 53.3%–60.0% (the non-monotonic 10% vs. 15% point estimates reflect binomial variance at $n=15$ trials). Adding the 16-byte `BKN1` selective chunk-bitmap NACK recovers a 35-chunk Tier-2 `ML-DSA-44` Leave with 5 dropped chunks (14.3% loss) by resending only those 5 chunks (-85.7% retransmission airtime vs. a full 35-chunk `BKQ1` pull). Both Rust and C++17 `Reassembler` parity for `BKN1` are verified in `tests/beekem_tests.rs` and `tests/cpp_interop.rs`.

![PQ-BeeKEM quantitative evaluation on physical ESP32-D0WD-V3 across scaling, proportional active TreeRAM, merge CPU, and 250-byte broadcast loss.](figures/beekem_eval.svg)

*Fig. 6. Physical `ESP32-D0WD-V3` evaluation and `BKN1` loss bounds. (a) On-silicon scaling ($N \in \{4, 8, 16\}$, $n=20$) showing stacked `Ed25519` + KEM/Path CPU and OTA RTT, noting sibling SW-MLS `ML-DSA-44` verify overhead (+51.8–52.2 ms). (b) Strictly proportional same-$N$ active TreeRAM (6.81 KiB boot / 12.28 KiB all-rotated vs. 69.59 KiB naive at $N=8$; 16.12 KiB vs. 129.78 KiB at $N=16$) and measured ESP32-authored 2-way merge latency (325.8 ms vs. 427.1 ms). (c) Unacknowledged 250-B HIL broadcast delivery at 0%–15% injected drop rate alongside the analytical lossless-NACK `BKN1` lower bound.*

**TABLE VII. Physical `ESP32-D0WD-V3` $\le 250$-B Broadcast Loss ($N = 8$, $n = 15$ HIL Runs/Pt) & Ideal `BKN1` Lower Bound**

| Drop Rate $p$ | `Classical` (Phase 1, 2 ch) 1× / 2× Jitter | `PQ-Hybrid` (21 ch) 1× TX | `PQ-Hybrid` (21 ch) 2× Jitter | Analytical Lossless-NACK `BKN1` Bound (Expected Resent Chunks)* |
| :---: | :---: | :---: | :---: | :---: |
| **0%** | 100.0% / 100.0% | 100.0% | 100.0% (15/15) | 0 chunks resent |
| **5%** | 100.0% / 100.0% | 40.0% (6/15) | 100.0% (15/15) | ~1.1 ch (21-ch Tier-1) / ~1.8 ch (35-ch Tier-2) |
| **10%** | 46.7% / 100.0% | 0.0% (0/15) | 53.3% (8/15) | ~2.1 ch (21-ch Tier-1) / ~3.5 ch (35-ch Tier-2) |
| **15%** | 86.7% / 100.0% | 0.0% (0/15) | 60.0% (9/15) | ~3.2 ch (21-ch Tier-1) / ~5.3 ch (35-ch Tier-2; 5/35 verified in C++/Rust) |

*\*Single-responder analytical lower bound ($p \times \text{chunks}$), assuming the 16-B `BKN1` frame arrives intact without multi-responder broadcast collisions.*

---

## VII. Residual Security Risks, Engineering Trade-Offs, and Unsolved Deployment Problems

Table VIII catalogs PQ-BeeKEM's residual security risks and engineering gaps, distinguishing threats mitigated by the prototype from open problems requiring production changes before field flights.

**TABLE VIII. Residual Security Risks, Engineering Trade-Offs, and Unsolved Deployment Problems**

| Risk / Limitation | Root Cause & Concrete Failure Scenario | Current Prototype Status | Unsolved Gap / Required Production Fix |
| :--- | :--- | :--- | :--- |
| **1. Tier-1 Quantum Fallback & Stateful `reunion_dirty` Race** | An active cryptographically relevant quantum computer (CRQC) holding a non-revoked insider's `reunion_auth_key` could forge Tier-1 Splits; worse, when `has_reunion_key == false` (after partitioned `Revoke` or on a pre-merge newcomer), `verify_op_auth` skips HMAC and falls back to `Ed25519` alone. Single-slot `(reunion_auth_key, reunion_dirty)` can also deadlock if a concurrent branch rotates keys or merges before seeing a sibling `Join`/`Revoke`. | Structural `is_merge` blocks `OP_FLAG_MERGE`-omission downgrades; Tier-2 `ML-DSA-44` protects `Join`/`Revoke`/`Post-Change Merge`; converged revocations reset `reunion_auth_key` in 0 ops. | **Unsolved:** Key `reunion_auth_key` and `reunion_dirty` per causal DAG frontier (or sign all ops with `ML-DSA-44` over ESP-NOW v2's 1,470-B MTU). |
| **2. Unilateral Insider Mass-Revocation & Quarantine Deadlock** | Any active leaf can sign a valid Tier-2 `OP_FLAG_REVOKE` banning honest teammates. Conversely, dropping `is_revoked(author)` ops prior to DAG insertion can stall honest descendants authored in a sibling partition before revocation propagated. | Revoked-author quarantine stops post-ban DAG forks and `BKB1` beacon spam; slot-overwrite joins (`joined_mask` check) and silent ghosting are rejected. | **Unsolved:** Require $t$-of-$m$ quorum witness signatures for permanent bans, and store revoked ancestors as stripped DAG tombstones (preserving parent links without installing keys). |
| **3. Unauthenticated `BKN1`/`BKQ1`/`"SC"` DoS, Amplification & Jamming** | Unauthenticated 16-B `BKN1` with `missing_mask = ~0` forces all $N$ caching peers to rebroadcast 8,873 B (up to $554\times N$ amplification). Single-slot `"SC"` `Reassembler` can be reset by one spoofed 10-B chunk every 50 ms; plaintext `total_chunks`/`op_flags` let a reactive jammer target only 35–37 ch Tier-2 bursts; replayable `BKB1` beacons (without per-MAC RSSI filtering) can suppress splits or saturate CPU at 11 beacons/s. | `BKN1` cuts random-loss retransmissions ~85%; `Ed25519` runs before `ML-DSA-44`/`ML-KEM-512`; `esp32dev_espnow` keeps `WiFi.setSleep(false)` for TRNG entropy. | **Unsolved:** Authenticate/rate-limit `BKN1`/`BKQ1` with randomized backoff; use multi-slot LRU reassembly, monotonic `BKB1` nonces, ESP-IDF v5 per-packet `rx_ctrl->rssi`, and ESP-NOW v2 (1,470-B MTU) or FHSS PHY. |
| **4. Peak Transient Heap (75.2 KiB), Unmeasured Sign CPU & Bounded Horizon** | `MlDsa44::VerifyWork` allocates 16.12 KiB, while ESP32 Tier-2 signing (`SignWork` 52.68 KiB + `DsaBuf` 3.87 KiB + `CreateScratch` 3.66 KiB + `out` 15.49 KiB) peaks at 75.16 KiB heap with unmeasured blocking single-core sign latency (risking `RX_Q_CAP = 16` overflow and heap fragmentation). Hard limits (`MAX_CHUNKS = 64` = 15,488 B, `MAX_CACHED_RAW = 4`, `MAX_DAG_OPS = 64`, fixed 16 non-reclaimable slots) overflow on dense $N=16$ Tier-2 ops or $\ge 5$-op isolated partitions. | Core `BKO1` scaling (233.8–344.7 ms), merge (427.1 ms), and `ml_dsa_44.h` verify (+51.8–52.2 ms) verified on silicon with `0` stack overflows. | **Unsolved:** Measure on-silicon `ML-DSA-44` sign latency; replace dynamic `new[]`/`delete[]` with a static scratch slab; use hedged FIPS 204 signing (`esp_fill_random` instead of `zero_rnd`); add snapshot sync and slot reclamation; offload crypto to Core 0. |
| **5. Vault DRAM Caveats, Brownout Nonce Reuse & Shared-Key Data Plane** | `Esp32WhiteBoxVault` keeps both `aes_rk_share0/1` in DRAM; `reunion_auth_key` (32 B) and sibling `extra_seed` (up to 384 B) sit unvaulted in DRAM; retired slots write XOR-masked deltas; prototype seeds sit in `.rodata` with `mldsa_seed` derived from `ed25519_seed`. Shared-key `Group SMEP-BK` provides group auth only (an insider can spoof `sender_leaf`/`SYSID` or poison replay windows) and lacks an intra-epoch ratchet; brownouts reset volatile RAM counters [24], [54]. | 0 B idle `mlkem_dk`/`mldsa_sk`; 4-bank scattering raises single-bank scraping cost; 32-bit `key_id` collides negligibly inside the 4-slot ring. | **Unsolved:** Vault `reunion_auth_key`/`extra_seed`, remove `aes_rk` DRAM co-location, provision independent seeds in Flash-Encrypted NVS, burn `JTAG_DISABLE`/Secure Boot v2 eFuses (plus external secure element, SE, for DPA [49]), persist NVS monotonic counters, and add per-sender key chains for insider data-plane auth. |
| **6. Pre-Join Provisioning, Asymmetric RF & Single-Board HIL Scope** | Prototype outside reinforcements still receive `initial_secret` in test setup (violating strict pre-join BS unless provisioned with public Genesis keys only); `SwarmPartitionTracker` ignores peer `active_mask` on asymmetric RF links; Campaigns A–C ran on one physical `ESP32-D0WD-V3` over Wi-Fi UDP HIL, with `PQ-DualTier`, Join, and `BKN1` verified in C++17/Rust interop rather than multi-board flights. | 58 Rust tests, 7 bit-exact C++17 interop tests, and compiled 3-mode `esp32dev_espnow` firmware (24.0% RAM) verify wire and crypto parity. | **Open validation gap:** Provision public-only Genesis trees to reinforcements with receiver-verified CA certificates, check bidirectional `active_mask` on beacons, run outdoor multi-UAV ESP-NOW v2 flights, and formalize backward secrecy in Tamarin/ProVerif. |

Two deployment assumptions also require enforcement outside the cryptographic core. First, Dynamic Mid-Flight Join assumes every receiver can validate a reinforcement's admission credential (e.g., a pre-mission CA signature inside `BkJoinPayload`) so a rogue sponsor cannot inject arbitrary keys. Second, our hybrid KEM combiner (`"BEEKEM-PQWRP1"`) hashes `(ss_x || ss_pq)` with target metadata without binding full ciphertext transcripts; aligning it with CFRG/HPKE full-transcript hybrid combiners [60] is straightforward in a protocol revision.

---

## VIII. Conclusion

PQ-BeeKEM demonstrates that partition-tolerant post-quantum continuous group key agreement can run within the SRAM, flash, and 250-byte framing constraints of an `ESP32-D0WD-V3`. Combining conflict-key trees over a causal DAG, order-independent subtree covered-mask resolution, monotonic CRDT revocations, and `PQ-DualTier` authentication lets disconnected UAV sub-swarms rekey, admit mid-flight reinforcements, ban captured members, preserve cross-partition backward secrecy, and reunite in one $O(\log N)$ broadcast merge while reserving 2,420-byte `ML-DSA-44` signatures for high-stakes membership transitions. Four-state `EkKind` storage with zero-copy Flash DROM `ML-KEM-512`/`ML-DSA-44` rosters and four-bank seed vaulting cut active same-$N$ boot tree SRAM by 90.2% at $N=8$ (6.81 KiB) and 87.6% at $N=16$ (16.12 KiB) with zero idle plaintext lattice secret keys in DRAM.

Remaining work for field deployment centers on closing the gaps identified in Section VII: quorum-signed revocations and DAG tombstones, per-frontier Tier-1 authentication state, authenticated rate-limited `BKN1`/multi-slot reassembly, static scratch-slab allocators with hedged on-silicon `ML-DSA-44` signing benchmarks, NVS counter persistence with eFuse lockdown, outdoor multi-UAV ESP-NOW v2 flight trials, and mechanized Tamarin/ProVerif proofs.

## Data and Code Availability

Physical `ESP32-D0WD-V3` logs (`logs/beekem_eval_phase2_pq.json`, `logs/beekem_eval_phase1.json`, `logs/sw_mls_eval_2026-11-25.json`, `logs/smep_v2_validation_manifest.json`), Rust sources (`src/crypto/beekem.rs`, `src/crypto/ml_kem.rs`, `src/crypto/ml_dsa.rs`, `src/bin/beekem_keygen.rs`), dual-transport ESP32 firmware (`esp32_mavlink/include/beekem_esp32.h`, `esp32_mavlink/include/ml_dsa_44.h`, `esp32_mavlink/include/esp32_whitebox_vault.h`, `esp32_mavlink/src/main.cpp`), and cross-language test suites (`tests/beekem_tests.rs`, `tests/cpp_interop.rs`, `tests/esp32_hardware.rs`) are maintained in the repository. Public archival URL and permanent DOI: NEED_INFO.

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

**[58]** M. Shapiro, N. Preguiça, C. Baquero, and M. Zawirski, "Conflict-free replicated data types," in *Proc. 13th Int. Symp. Stabilization, Safety, and Security of Distributed Systems (SSS)*, Lecture Notes in Computer Science, vol. 6976, Oct. 2011, pp. 386–400, doi: [10.1007/978-3-662-24550-3_29](https://doi.org/10.1007/978-3-662-24550-3_29).

**[59]** L. Lamport, "Time, clocks, and the ordering of events in a distributed system," *Communications of the ACM*, vol. 21, no. 7, pp. 558–565, Jul. 1978, doi: [10.1145/359545.359563](https://doi.org/10.1145/359545.359563).

**[60]** R. Barnes, K. Bhargavan, B. Lipp, and C. A. Wood, "Hybrid public key encryption," Internet Engineering Task Force (IETF), RFC 9180, Feb. 2022, doi: [10.17487/RFC9180](https://doi.org/10.17487/RFC9180).
