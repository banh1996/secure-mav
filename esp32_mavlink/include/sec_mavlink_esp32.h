#pragma once

#include "sec_L2_L3_core.h"

#define MAVLINK_COMM_NUM_BUFFERS 2
#include <common/mavlink.h>

// ============================================================================
// SECURE-MAVLINK ENVELOPE PROTOCOL (SMEP) CONSTANTS — 100% RUST-COMPATIBLE
// ============================================================================
static const uint8_t  SMEP_MAGIC_V2             = 0xFD;
static const uint8_t  SMEP_INCOMPAT_FLAG_SECURE = 0x80;
static const uint32_t SMEP_CONTAINER_MSG_ID     = 0x00FE00;
static const size_t   SMEP_AAD_LEN              = 16;
static const size_t   SMEP_TAG_LEN              = SEC_CORE_TAG_LEN;
static const size_t   SMEP_SEC_HEADER_LEN       = SEC_CORE_HEADER_LEN; // session_id (2B BE) + counter (8B BE)

// Custom MAVLink command sent from GCS to switch Software / White-Box / Hardware mode on ESP32
static const uint16_t MAV_CMD_SMEP_CONFIG = 31010;

// ============================================================================
// LAYER-7 MAVLINK V2 ADAPTER INHERITING FROM PROTOCOL-AGNOSTIC SecProtocolCore
// ============================================================================
// Because SmepEngine inherits from SecProtocolCore (sec_L2_L3_core.h), the entire
// 6-Layer Dynamic RAM White-Box Key Vault, AEAD engines (ChaCha20-Poly1305 and
// AES-128-GCM), and 64-packet Anti-Replay Window are completely decoupled from
// MAVLink. Lower-layer protocols at Layer 2 (Ethernet / IEEE 802.11 / ESP-NOW /
// LoRa MAC) or Layer 3 (IPv4 / IPv6 / 6LoWPAN / Swarm Mesh) invoke
// wrap_l2_l3_frame() and unwrap_l2_l3_frame() directly on SecProtocolCore.
class SmepEngine : public SecProtocolCore {
public:
    uint8_t tx_seq = 0;

    SmepEngine() : SecProtocolCore() {
        // Default boot configuration: 6-Layer Hardened RAM White-Box Vault + AES-128-GCM
        exec_mode    = CRYPTO_EXEC_WHITEBOX;
        cipher_suite = SMEP_CIPHER_AES_128_GCM;
    }

    static void construct_aad(
        uint8_t incompat_flags,
        uint8_t compat_flags,
        uint8_t seq,
        uint8_t sysid,
        uint8_t compid,
        uint16_t sess_id,
        uint64_t counter,
        uint8_t aad[16]
    ) {
        aad[0] = SMEP_MAGIC_V2;
        aad[1] = incompat_flags;
        aad[2] = compat_flags;
        aad[3] = seq;
        aad[4] = sysid;
        aad[5] = compid;
        aad[6] = (uint8_t)((sess_id >> 8) & 0xFF);
        aad[7] = (uint8_t)(sess_id & 0xFF);
        for (int i = 0; i < 8; i++) {
            aad[8 + i] = (uint8_t)((counter >> ((7 - i) * 8)) & 0xFF);
        }
    }

    bool aead_encrypt(
        uint64_t counter,
        const uint8_t aad[16],
        const uint8_t* plaintext,
        size_t pt_len,
        uint8_t* ciphertext_and_tag
    ) {
        return aead_encrypt_any(counter, aad, SMEP_AAD_LEN, plaintext, pt_len, ciphertext_and_tag);
    }

    bool aead_decrypt(
        uint64_t counter,
        const uint8_t aad[16],
        const uint8_t* ciphertext_and_tag,
        size_t ct_and_tag_len,
        uint8_t* plaintext_out,
        size_t* pt_len_out
    ) {
        return aead_decrypt_any(counter, aad, SMEP_AAD_LEN, ciphertext_and_tag, ct_and_tag_len, plaintext_out, pt_len_out);
    }

    size_t encrypt_mavlink_to_wire(
        uint8_t sysid,
        uint8_t compid,
        uint32_t inner_msgid,
        const uint8_t* inner_payload,
        uint8_t inner_payload_len,
        uint8_t* wire_buf
    ) {
        if (!session_active || tx_counter == UINT64_MAX || inner_payload_len > 226) return 0;
        tx_counter++;
        uint8_t seq = tx_seq++;

        uint8_t inner_pt[260];
        inner_pt[0] = (uint8_t)(inner_msgid & 0xFF);
        inner_pt[1] = (uint8_t)((inner_msgid >> 8) & 0xFF);
        inner_pt[2] = (uint8_t)((inner_msgid >> 16) & 0xFF);
        memcpy(&inner_pt[3], inner_payload, inner_payload_len);
        size_t inner_pt_len = 3 + inner_payload_len;

        uint8_t aad[16];
        construct_aad(SMEP_INCOMPAT_FLAG_SECURE, 0, seq, sysid, compid, session_id, tx_counter, aad);

        uint8_t ct_and_tag[280];
        if (!aead_encrypt(tx_counter, aad, inner_pt, inner_pt_len, ct_and_tag)) {
            return 0;
        }
        size_t ct_and_tag_len = inner_pt_len + SMEP_TAG_LEN;
        uint8_t sec_payload_len = (uint8_t)(SMEP_SEC_HEADER_LEN + ct_and_tag_len);

        wire_buf[0] = SMEP_MAGIC_V2;
        wire_buf[1] = sec_payload_len;
        wire_buf[2] = SMEP_INCOMPAT_FLAG_SECURE;
        wire_buf[3] = 0;
        wire_buf[4] = seq;
        wire_buf[5] = sysid;
        wire_buf[6] = compid;
        wire_buf[7] = (uint8_t)(SMEP_CONTAINER_MSG_ID & 0xFF);
        wire_buf[8] = (uint8_t)((SMEP_CONTAINER_MSG_ID >> 8) & 0xFF);
        wire_buf[9] = (uint8_t)((SMEP_CONTAINER_MSG_ID >> 16) & 0xFF);

        wire_buf[10] = (uint8_t)((session_id >> 8) & 0xFF);
        wire_buf[11] = (uint8_t)(session_id & 0xFF);
        for (int i = 0; i < 8; i++) {
            wire_buf[12 + i] = (uint8_t)((tx_counter >> ((7 - i) * 8)) & 0xFF);
        }

        memcpy(&wire_buf[20], ct_and_tag, ct_and_tag_len);

        uint16_t crc = 0xFFFF;
        size_t total_before_crc = 10 + sec_payload_len;
        for (size_t i = 1; i < total_before_crc; i++) {
            crc_accumulate(wire_buf[i], &crc);
        }
        wire_buf[total_before_crc]     = (uint8_t)(crc & 0xFF);
        wire_buf[total_before_crc + 1] = (uint8_t)((crc >> 8) & 0xFF);

        return total_before_crc + 2;
    }

    bool decrypt_wire_to_mavlink(
        const uint8_t* wire_buf,
        size_t wire_len,
        uint8_t* out_sysid,
        uint8_t* out_compid,
        uint64_t* out_counter,
        uint32_t* out_inner_msgid,
        uint8_t* out_inner_payload,
        size_t* out_inner_payload_len
    ) {
        if (wire_len < 38 || wire_buf[0] != SMEP_MAGIC_V2) return false;
        size_t sec_payload_len = wire_buf[1];
        size_t expected_len = 10 + sec_payload_len + 2;
        if (wire_len != expected_len || sec_payload_len < (SMEP_SEC_HEADER_LEN + SMEP_TAG_LEN + 3)) {
            return false;
        }

        uint8_t incompat_flags = wire_buf[2];
        uint8_t compat_flags   = wire_buf[3];
        uint8_t seq            = wire_buf[4];
        uint8_t sysid          = wire_buf[5];
        uint8_t compid         = wire_buf[6];
        uint32_t outer_msgid   = (uint32_t)wire_buf[7] |
                                 ((uint32_t)wire_buf[8] << 8) |
                                 ((uint32_t)wire_buf[9] << 16);

        if (outer_msgid != SMEP_CONTAINER_MSG_ID || (incompat_flags & SMEP_INCOMPAT_FLAG_SECURE) == 0) {
            return false;
        }

        uint16_t expected_crc = (uint16_t)wire_buf[10 + sec_payload_len] |
                                ((uint16_t)wire_buf[10 + sec_payload_len + 1] << 8);
        uint16_t calc_crc = 0xFFFF;
        for (size_t i = 1; i < 10 + sec_payload_len; i++) {
            crc_accumulate(wire_buf[i], &calc_crc);
        }
        if (calc_crc != expected_crc) return false;

        uint16_t rx_sess_id = ((uint16_t)wire_buf[10] << 8) | (uint16_t)wire_buf[11];
        uint64_t rx_counter = 0;
        for (int i = 0; i < 8; i++) {
            rx_counter = (rx_counter << 8) | wire_buf[12 + i];
        }

        if (!session_active || rx_sess_id != session_id || !rx_replay_filter.check(rx_counter)) {
            Serial.printf("  [!] SECURITY ALERT: Replay attack blocked (duplicate Counter=%llu)!\r\n", rx_counter);
            return false;
        }

        uint8_t aad[16];
        construct_aad(incompat_flags, compat_flags, seq, sysid, compid, rx_sess_id, rx_counter, aad);

        uint8_t pt_buf[260];
        size_t pt_len = 0;
        size_t ct_and_tag_len = sec_payload_len - SMEP_SEC_HEADER_LEN;
        if (!aead_decrypt(rx_counter, aad, &wire_buf[20], ct_and_tag_len, pt_buf, &pt_len)) {
            Serial.println("  [!] SECURITY ALERT: AEAD Tag verification FAILED (forged/tampered frame dropped)!");
            return false;
        }

        if (pt_len < 3) return false;
        if (!rx_replay_filter.check_and_update(rx_counter)) return false;

        *out_sysid   = sysid;
        *out_compid  = compid;
        *out_counter = rx_counter;
        *out_inner_msgid = (uint32_t)pt_buf[0] |
                           ((uint32_t)pt_buf[1] << 8) |
                           ((uint32_t)pt_buf[2] << 16);

        size_t payload_len = pt_len - 3;
        memset(out_inner_payload, 0, 255);
        memcpy(out_inner_payload, &pt_buf[3], payload_len);
        *out_inner_payload_len = payload_len;
        return true;
    }

    // ========================================================================
    // ON-SILICON 6-LAYER WHITE-BOX VAULT & L2/L3 MULTI-PROTOCOL SELF-TESTS
    // ========================================================================
    void run_whitebox_and_l2_l3_self_tests() {
        Serial.println("\r\n================================================================================");
        Serial.println("   6-LAYER RAM WHITE-BOX VAULT & LAYER-2 / LAYER-3 SECURITY VERIFICATION SUITE");
        Serial.println("================================================================================");

        if (session_active && !benchmark_only) {
            Serial.println("Self-test refused during an active network session."); return;
        }
        bool standalone = !benchmark_only;
        if (standalone) begin_benchmark();

        // 1. Verify Cross-Bank Physical Memory Scattering across 4 distinct ESP32 SRAM/RTC domains
        uintptr_t addr_b0 = (uintptr_t)&g_wb_bank0_dram[0][0][0];
        uintptr_t addr_b1 = (uintptr_t)&g_wb_bank1_iram[0][0][0];
        uintptr_t addr_b2 = (uintptr_t)&g_wb_bank2_sram1_heap[0];
        uintptr_t addr_b3 = (uintptr_t)&g_wb_bank3_rtc_slow[0][0][0];
        uintptr_t addr_fn = (uintptr_t)&wb_silicon_code_anchor;

        Serial.printf("  [TEST 1] Cross-Bank Physical Memory Scattering (d=4 Shares + 16x Honeypot):\r\n");
        Serial.printf("    + Bank 0 (DRAM_SRAM2)    : 0x%08X (Active Slot: %2u/16) [Static Data Bus]\r\n", (uint32_t)addr_b0, wb_vault.active_slot[0]);
        Serial.printf("    + Bank 1 (IRAM_SRAM0)    : 0x%08X (Active Slot: %2u/16) [32-bit Word-Only Bus]\r\n", (uint32_t)addr_b1, wb_vault.active_slot[1]);
        Serial.printf("    + Bank 2 (SRAM1_DMA_HEAP): 0x%08X (Active Slot: %2u/16) [Dynamic DMA Pool]\r\n", (uint32_t)addr_b2, wb_vault.active_slot[2]);
        Serial.printf("    + Bank 3 (RTC_SLOW_MEM)  : 0x%08X (Active Slot: %2u/16) [ULP Coprocessor Bus]\r\n", (uint32_t)addr_b3, wb_vault.active_slot[3]);
        Serial.printf("    + Silicon Code Anchor    : 0x%08X (eFuse ID: 0x%08X_%08X)\r\n",
                      (uint32_t)addr_fn, REG_READ(EFUSE_BLK0_RDATA2_REG), REG_READ(EFUSE_BLK0_RDATA1_REG));

        // Functional scan of the TX arena only, not a full-memory leakage claim.
        uint8_t test_key[32]; wb_vault.export_key(test_key);
        bool found_word = false;
        for (size_t w = 0; w < WB_KEY_WORDS; ++w) {
            uint32_t word = uint32_t(test_key[w*4]) | (uint32_t(test_key[w*4+1])<<8) |
                (uint32_t(test_key[w*4+2])<<16) | (uint32_t(test_key[w*4+3])<<24);
            for (size_t slot=0;slot<WB_ARENA_SLOTS;++slot) {
                found_word |= g_wb_bank0_dram[0][slot][w] == word || g_wb_bank1_iram[0][slot][w] == word ||
                    wb_vault.bank2_at(slot,w) == word || g_wb_bank3_rtc_slow[0][slot][w] == word;
            }
        }
        mbedtls_platform_zeroize(test_key,sizeof(test_key));
        Serial.printf("  [TEST 2] Matching raw-key word in TX arena: %s (not a full-memory security test)\r\n",
                      found_word ? "FOUND" : "NOT FOUND");

        uint32_t before_s0 = g_wb_bank0_dram[0][wb_vault.active_slot[0]][0];
        uint8_t  before_slot0 = wb_vault.active_slot[0];

        uint8_t test_aad[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
        uint8_t test_pt[32]  = "WhiteBox-CrossCheck-Payload-32B";
        uint8_t ct_wb[48], dec_std[32];
        size_t dec_len = 0;

        CryptoExecMode saved_mode = exec_mode;
        SmepCipherSuite saved_cipher = cipher_suite;

        // Encrypt via 6-Layer White-Box ChaCha20-Poly1305 -> Decrypt via Standard RFC 8439 ChaCha20
        exec_mode = CRYPTO_EXEC_WHITEBOX;
        cipher_suite = SMEP_CIPHER_CHACHA20_POLY1305;
        aead_encrypt_any(1001, test_aad, 16, test_pt, 32, ct_wb);

        uint32_t after_s0 = g_wb_bank0_dram[0][wb_vault.active_slot[0]][0];
        uint8_t  after_slot0 = wb_vault.active_slot[0];

        exec_mode = CRYPTO_EXEC_SOFTWARE;
        bool chacha_cross_ok = aead_decrypt_any(1001, test_aad, 16, ct_wb, 48, dec_std, &dec_len) &&
                               (memcmp(test_pt, dec_std, 32) == 0);

        // Encrypt via 6-Layer White-Box AES-128-GCM -> Decrypt via ESP32 Hardware DPORT_AES Engine!
        exec_mode = CRYPTO_EXEC_WHITEBOX;
        cipher_suite = SMEP_CIPHER_AES_128_GCM;
        aead_encrypt_any(1002, test_aad, 16, test_pt, 32, ct_wb);

        exec_mode = CRYPTO_EXEC_HARDWARE;
        memset(dec_std, 0, sizeof(dec_std));
        bool aes_cross_ok = aead_decrypt_any(1002, test_aad, 16, ct_wb, 48, dec_std, &dec_len) &&
                            (memcmp(test_pt, dec_std, 32) == 0);

        Serial.printf("  [TEST 3] Per-Packet TRNG Mutation (Slot %u->%u, Share 0x%08X->0x%08X) : %s\r\n",
                      before_slot0, after_slot0, before_s0, after_s0,
                      (before_s0 != after_s0 && before_slot0 != after_slot0) ? "PASS" : "FAIL");
        Serial.printf("  [TEST 4] RFC Bit-Exactness (WhiteBox ChaCha20->Std & WhiteBox AES->HW) : %s\r\n",
                      (chacha_cross_ok && aes_cross_ok) ? "PASS (100% Bit-Exact)" : "FAIL");

        // 4. Verify silent key self-corruption upon IRAM code breakpoint/patch or QEMU eFuse mismatch
        exec_mode = CRYPTO_EXEC_WHITEBOX;
        cipher_suite = SMEP_CIPHER_CHACHA20_POLY1305;
        wb_vault.tamper_test_delta = 0x00000001U; // Simulate 1-bit IRAM instruction patch or eFuse clone
        uint8_t ct_tampered[48];
        aead_encrypt_any(1003, test_aad, 16, test_pt, 32, ct_tampered);
        wb_vault.tamper_test_delta = 0; // Restore clean state
        exec_mode = CRYPTO_EXEC_SOFTWARE;
        bool rejected_tampered = !aead_decrypt_any(1003, test_aad, 16, ct_tampered, 48, dec_std, &dec_len);
        Serial.printf("  [TEST 5] Silicon eFuse & IRAM Code-Hash Anti-Tamper Self-Corruption   : %s\r\n",
                      rejected_tampered ? "PASS (Tampered key auto-corrupted)" : "FAIL");

        // 5. Verify Protocol-Agnostic Layer-2 (Ethernet/ESP-NOW MAC) & Layer-3 (Swarm Mesh IP) Framing
        exec_mode = CRYPTO_EXEC_WHITEBOX;
        cipher_suite = SMEP_CIPHER_CHACHA20_POLY1305;
        rx_replay_filter.reset();

        // 5A. Layer-2 Frame: 14-byte IEEE 802.3 / ESP-NOW MAC Header [DstMAC(6) | SrcMAC(6) | EtherType(2)=0x88B5]
        uint8_t l2_mac_hdr[14] = {
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // Dst MAC
            0x40, 0x22, 0xD8, 0x5D, 0x47, 0x18, // Src MAC (ESP32)
            0x88, 0xB5                          // IEEE 802.1 Local Experimental EtherType
        };
        const char* l2_pdu_in = "L2-Raw-Ethernet-And-ESPNOW-Payload-Protected-By-SecProtocolCore";
        size_t l2_pdu_len = strlen(l2_pdu_in);
        uint8_t l2_wire[128];
        uint8_t l2_pdu_out[128] = {0};
        size_t l2_out_len = 0;
        uint16_t rx_sid = 0;
        uint64_t rx_cnt = 0;

        size_t l2_wire_len = wrap_l2_l3_frame(l2_mac_hdr, 14, (const uint8_t*)l2_pdu_in, l2_pdu_len, l2_wire);
        bool l2_ok = unwrap_l2_l3_frame(l2_wire, l2_wire_len, 14, &rx_sid, &rx_cnt, l2_pdu_out, &l2_out_len) &&
                     (l2_out_len == l2_pdu_len) &&
                     (memcmp(l2_pdu_in, l2_pdu_out, l2_pdu_len) == 0);

        // Flip 1 bit in Layer-2 Source MAC address (Cleartext AAD) -> Must be rejected by AEAD!
        l2_wire[6] ^= 0x01;
        rx_replay_filter.reset();
        bool l2_tamper_blocked = !unwrap_l2_l3_frame(l2_wire, l2_wire_len, 14, &rx_sid, &rx_cnt, l2_pdu_out, &l2_out_len);

        // 5B. Layer-3 Frame: 8-byte UAV Swarm Mesh Routing Header [NetID(2) | SrcNode(2) | DstNode(2) | TTL(1) | NextHdr(1)]
        uint8_t l3_mesh_hdr[8] = {0x53, 0x4D, 0x00, 0x01, 0x00, 0xFE, 0x10, 0x99};
        const char* l3_pdu_in = "L3-Swarm-Mesh-Routing-Packet-Independent-Of-MAVLink";
        size_t l3_pdu_len = strlen(l3_pdu_in);
        uint8_t l3_wire[128];
        uint8_t l3_pdu_out[128] = {0};
        size_t l3_out_len = 0;

        size_t l3_wire_len = wrap_l2_l3_frame(l3_mesh_hdr, 8, (const uint8_t*)l3_pdu_in, l3_pdu_len, l3_wire);
        bool l3_ok = unwrap_l2_l3_frame(l3_wire, l3_wire_len, 8, &rx_sid, &rx_cnt, l3_pdu_out, &l3_out_len) &&
                     (l3_out_len == l3_pdu_len) &&
                     (memcmp(l3_pdu_in, l3_pdu_out, l3_pdu_len) == 0);

        Serial.printf("  [TEST 6] Protocol-Agnostic Layer-2 (MAC) & Layer-3 (Mesh IP) Framing   : %s\r\n",
                      (l2_ok && l2_tamper_blocked && l3_ok) ? "PASS (L2+L3 Verified)" : "FAIL");

        exec_mode = saved_mode;
        cipher_suite = saved_cipher;
        rx_replay_filter.reset();
        if (standalone) { clear_session(); benchmark_only = false; }
    }

    // ========================================================================
    // COMPREHENSIVE 6-MODE ON-DEVICE BENCHMARK ON ESP32-D0WD-V3 (240 MHz)
    // ========================================================================
    void run_on_device_benchmark(uint32_t iterations = 500) {
        if (session_active) { Serial.println("Benchmark refused during an active session."); return; }
        begin_benchmark();
        run_whitebox_and_l2_l3_self_tests();

        Serial.println("\r\n================================================================================");
        Serial.printf("   ESP32-D0WD-V3 (240 MHz) BENCHMARK: STANDARD vs WHITE-BOX vs HW (%u iters)\r\n", iterations);
        Serial.println("================================================================================");

        uint8_t sample_payload[28] = {0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0};
        uint8_t wire[128];
        uint8_t out_payload[255];
        uint8_t sysid, compid;
        uint64_t cnt;
        uint32_t msgid;
        size_t out_len;

        CryptoExecMode saved_mode = exec_mode;
        SmepCipherSuite saved_cipher = cipher_suite;

        struct TestConfig {
            const char* label;
            CryptoExecMode mode;
            SmepCipherSuite cipher;
            bool is_raw_l2_l3;
        } configs[6] = {
            {"1. AES-128-GCM [SW Standard RAM Key]",       CRYPTO_EXEC_SOFTWARE, SMEP_CIPHER_AES_128_GCM,       false},
            {"2. AES-128-GCM [SW 6-Layer White-Box]",      CRYPTO_EXEC_WHITEBOX, SMEP_CIPHER_AES_128_GCM,       false},
            {"3. AES-128-GCM [HW ESP32 DPORT_AES Engine]", CRYPTO_EXEC_HARDWARE, SMEP_CIPHER_AES_128_GCM,       false},
            {"4. ChaCha20-Poly1305 [SW Standard RAM Key]", CRYPTO_EXEC_SOFTWARE, SMEP_CIPHER_CHACHA20_POLY1305, false},
            {"5. ChaCha20-Poly1305 [SW 6-Layer White-Box]",CRYPTO_EXEC_WHITEBOX, SMEP_CIPHER_CHACHA20_POLY1305, false},
            {"6. Layer-2/3 Generic Frame [ChaCha20+WB]",   CRYPTO_EXEC_WHITEBOX, SMEP_CIPHER_CHACHA20_POLY1305, true}
        };

        uint8_t l2_hdr[14] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0x40,0x22,0xD8,0x5D,0x47,0x18, 0x88,0xB5};
        uint16_t rx_sid = 0;

        for (int c = 0; c < 6; c++) {
            exec_mode = configs[c].mode;
            cipher_suite = configs[c].cipher;
            begin_benchmark(); // Fresh key/salt for each local configuration.

            uint64_t total_enc_us = 0;
            uint64_t total_dec_us = 0;

            for (uint32_t i = 0; i < iterations; i++) {
                if (!configs[c].is_raw_l2_l3) {
                    size_t wlen = encrypt_mavlink_to_wire(1, 1, 30, sample_payload, 28, wire);
                    total_enc_us += last_encrypt_us;

                    decrypt_wire_to_mavlink(wire, wlen, &sysid, &compid, &cnt, &msgid, out_payload, &out_len);
                    total_dec_us += last_decrypt_us;
                } else {
                    size_t wlen = wrap_l2_l3_frame(l2_hdr, 14, sample_payload, 28, wire);
                    total_enc_us += last_encrypt_us;

                    unwrap_l2_l3_frame(wire, wlen, 14, &rx_sid, &cnt, out_payload, &out_len);
                    total_dec_us += last_decrypt_us;
                }
            }

            float avg_enc = (float)total_enc_us / iterations;
            float avg_dec = (float)total_dec_us / iterations;
            float avg_tot = avg_enc + avg_dec;
            float throughput = 1000000.0f / avg_tot;

            Serial.printf("  %-43s | Enc: %5.1f us | Dec: %5.1f us | Total: %6.1f us | %6.0f pkt/s\r\n",
                          configs[c].label, avg_enc, avg_dec, avg_tot, throughput);
        }
        Serial.println("================================================================================\r\n");

        exec_mode = saved_mode;
        cipher_suite = saved_cipher;
        clear_session();
        benchmark_only = false;
        rx_replay_filter.reset();
    }
};
