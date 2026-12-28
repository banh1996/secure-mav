#include <Arduino.h>
#include <WiFi.h>
#include <math.h>
#include "beekem_esp32.h"
#include "sec_mavlink_esp32.h"

#ifndef BEEKEM_TRANSPORT_ESPNOW
#define BEEKEM_TRANSPORT_ESPNOW 0
#endif

#if BEEKEM_TRANSPORT_ESPNOW
#include <esp_now.h>
#include <esp_wifi.h>
#ifndef BEEKEM_ESPNOW_CHANNEL
#define BEEKEM_ESPNOW_CHANNEL 1
#endif
#else
#include <WiFiUdp.h>
#endif

#if __has_include("beekem_mission.local.h")
#include "beekem_mission.local.h"
#define BEEKEM_PROVISIONED 1
#else
#define BEEKEM_PROVISIONED 0
#endif

#ifndef BEEKEM_DEFAULT_MODE
#define BEEKEM_DEFAULT_MODE 3
#endif
#ifndef BEEKEM_DEFAULT_LEAVES
#define BEEKEM_DEFAULT_LEAVES 8
#endif
#ifndef LED_BUILTIN
#if defined(CONFIG_IDF_TARGET_ESP32C3)
#define LED_BUILTIN 8
#elif defined(CONFIG_IDF_TARGET_ESP32S3)
#define LED_BUILTIN 48
#else
#define LED_BUILTIN 2
#endif
#endif

// ============================================================================
// 1. TRANSPORT CONFIGURATION (WI-FI UDP 250-B OR REAL ESP-NOW BROADCAST)
// ============================================================================
#if !BEEKEM_TRANSPORT_ESPNOW
#if __has_include("wifi_secrets.local.h")
#include "wifi_secrets.local.h"
const char* WIFI_SSID = LOCAL_WIFI_SSID;
const char* WIFI_PASS = LOCAL_WIFI_PASS;
#else
const char* WIFI_SSID = "YOUR_WIFI_SSID";
const char* WIFI_PASS = "YOUR_WIFI_PASSWORD";
#endif
const uint16_t LOCAL_UDP_PORT = 14555;
WiFiUDP udp;
bool wifi_connected = false;
static unsigned long last_wifi_check_ms = 0;
#else
static const uint8_t ESPNOW_BROADCAST_MAC[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
struct EspNowRxPacket {
    uint8_t data[250];
    uint16_t len;
    int8_t rssi;
};
static constexpr size_t RX_Q_CAP = 16;
static EspNowRxPacket rx_ring[RX_Q_CAP];
static volatile size_t rx_q_head = 0;
static volatile size_t rx_q_tail = 0;
static volatile int8_t last_promisc_rssi = -55;
static portMUX_TYPE rx_mux = portMUX_INITIALIZER_UNLOCKED;

static void IRAM_ATTR on_promisc_rx(void* buf, wifi_promiscuous_pkt_type_t type) {
    if (type == WIFI_PKT_MGMT && buf) {
        const wifi_promiscuous_pkt_t* pkt = static_cast<const wifi_promiscuous_pkt_t*>(buf);
        last_promisc_rssi = static_cast<int8_t>(pkt->rx_ctrl.rssi);
    }
}

static void on_espnow_recv(const uint8_t* /*mac*/, const uint8_t* data, int len) {
    if (!data || len <= 0 || len > 250) return;
    portENTER_CRITICAL_ISR(&rx_mux);
    size_t next = (rx_q_head + 1) % RX_Q_CAP;
    if (next != rx_q_tail) {
        memcpy(rx_ring[rx_q_head].data, data, (size_t)len);
        rx_ring[rx_q_head].len = (uint16_t)len;
        rx_ring[rx_q_head].rssi = last_promisc_rssi;
        rx_q_head = next;
    }
    portEXIT_CRITICAL_ISR(&rx_mux);
}
#endif

// ============================================================================
// 2. BEEKEM LEAF ENGINE (SEED-ONLY EXPANSION) + PARTITION HYSTERESIS TRACKER
// ============================================================================
static BeeKem::BeeKemLeaf            bk_leaf;
static BeeKem::Reassembler           bk_reasm;
static BeeKem::SwarmPartitionTracker bk_tracker;
static SmepEngine                    bench_engine;

static uint8_t rx_buf[1024];
static uint8_t tx_chunk_buf[250];
static uint32_t rx_ok_count = 0;
static uint32_t tx_ok_count = 0;
static unsigned long last_beacon_ms = 0;
static unsigned long last_telem_ms  = 0;
static unsigned long last_tick_ms   = 0;
static unsigned long last_nack_ms   = 0;
static unsigned long pending_merge_at_ms = 0;

// ============================================================================
// 3. TRANSPORT SEND HELPERS (UNIFIED FOR UDP & ESP-NOW BROADCAST)
// ============================================================================
#if !BEEKEM_TRANSPORT_ESPNOW
void send_raw(const IPAddress& ip, uint16_t port, const uint8_t* data, size_t len) {
    udp.beginPacket(ip, port);
    udp.write(data, len);
    udp.endPacket();
}

void send_bk_chunked(const IPAddress& ip, uint16_t port, const uint8_t* frame, size_t len,
                     const BeeKem::SwarmFilterSlot& flt) {
    size_t n = BeeKem::chunk_count(len);
    for (size_t i = 0; i < n; ++i) {
        size_t plen = BeeKem::build_chunk_filtered(frame, len, i, flt, tx_chunk_buf);
        if (plen > 0) {
            send_raw(ip, port, tx_chunk_buf, plen);
            if (n > 1 && i + 1 < n) delay(2);
        }
    }
}

// 48-byte BKA9 out-of-band evaluation telemetry ACK (Wi-Fi UDP testbench only)
void send_bka9_ack(const IPAddress& ip, uint16_t port, uint8_t status,
                   uint32_t total_us, uint32_t verify_us, uint32_t kem_us) {
    uint8_t ack[48];
    memcpy(ack, "BKA9", 4);
    BeeKem::put_u16_be(ack + 4, bk_leaf.group_id);
    ack[6] = status;
    ack[7] = bk_leaf.in_group ? 1 : 0;
    ack[8] = bk_leaf.num_heads;
    ack[9] = bk_leaf.root_is_conflicted() ? 1 : 0;
    BeeKem::put_u16_be(ack + 10, bk_leaf.revoked_mask);
    BeeKem::put_u32_be(ack + 12, bk_leaf.lamport);
    BeeKem::put_u32_be(ack + 16, (uint32_t)ESP.getFreeHeap());
    BeeKem::put_u32_be(ack + 20, (uint32_t)bk_leaf.active_tree_ram_bytes());
    BeeKem::put_u32_be(ack + 24, total_us);
    BeeKem::put_u32_be(ack + 28, verify_us);
    BeeKem::put_u32_be(ack + 32, kem_us);
    BeeKem::put_u32_be(ack + 36, bk_leaf.total_key_rotations());
    memcpy(ack + 40, bk_leaf.cached_tree_hash, 8);
    send_raw(ip, port, ack, sizeof(ack));
}
#else
void send_espnow_raw(const uint8_t* data, size_t len) {
    if (len == 0 || len > 250) return;
    esp_err_t err = esp_now_send(ESPNOW_BROADCAST_MAC, data, len);
    if (err != ESP_OK) {
        Serial.printf("[ESPNOW TX ERR] err=%d len=%u\r\n", (int)err, (unsigned)len);
    }
}

// 2x Jittered Broadcast Repetition for unacknowledged ESP-NOW control frames!
void send_espnow_chunked(const uint8_t* frame, size_t len, const BeeKem::SwarmFilterSlot& flt,
                         uint8_t repeats = 2) {
    size_t n = BeeKem::chunk_count(len);
    for (uint8_t rep = 0; rep < repeats; ++rep) {
        for (size_t i = 0; i < n; ++i) {
            size_t plen = BeeKem::build_chunk_filtered(frame, len, i, flt, tx_chunk_buf);
            if (plen > 0) {
                send_espnow_raw(tx_chunk_buf, plen);
                if (n > 1 && i + 1 < n) delay(3);
            }
        }
        if (rep + 1 < repeats) {
            delay(15 + (esp_random() % 16)); // 15-30 ms anti-collision jitter
        }
    }
}
#endif

// ============================================================================
// 4. BEEKEM INITIALIZATION & GROUP TELEMETRY HELPER
// ============================================================================
#if BEEKEM_PROVISIONED
bool boot_init_beekem(uint16_t gid, size_t n_leaves, size_t my_leaf,
                      BeeKem::Mode mode, SmepCipherSuite suite) {
    bk_reasm.reset();
    if (my_leaf >= n_leaves) my_leaf = n_leaves - 1;
    bool ok = bk_leaf.init_from_public_roster(
        gid, n_leaves, my_leaf, mode, suite,
        BEEKEM_MY_ED25519_SEED,
        BEEKEM_MY_LEAF_SEED,
        BEEKEM_ROSTER_ED25519_PKS,
        BEEKEM_ROSTER_X25519_PKS,
        BEEKEM_INITIAL_GROUP_SECRET,
        BeeKem::mode_is_pq(mode) ? BEEKEM_ROSTER_MLKEM_EKS : nullptr,
        BeeKem::mode_is_dual_tier(mode) ? BEEKEM_ROSTER_MLDSA_PKS : nullptr
    );
    bk_tracker.reset(my_leaf, n_leaves, millis());
    pending_merge_at_ms = 0;
    if (ok) {
        const char* mstr = (bk_leaf.mode == BeeKem::MODE_PQ_DUAL_TIER)
                               ? "PQ-DualTier(ML-KEM-512+ML-DSA-44/HMAC)"
                               : ((bk_leaf.mode == BeeKem::MODE_PQ_HYBRID)
                                      ? "PQ-Hybrid(ML-KEM-512+X25519)"
                                      : "Classical(X25519)");
        Serial.printf(
            "[BEEKEM INIT] N=%u Leaf=#%u Mode=%s | TreeRAM=%u B (PQ_EK=%u B, IdleDK=0 B) | Init=%.2f ms | KeyRot=#%u | FreeHeap=%u B\r\n",
            (unsigned)bk_leaf.num_leaves, (unsigned)bk_leaf.leaf_idx,
            mstr,
            (unsigned)bk_leaf.active_tree_ram_bytes(),
            (unsigned)bk_leaf.active_pq_ek_bytes(),
            bk_leaf.last_init_us / 1000.0f,
            bk_leaf.total_key_rotations(),
            (unsigned)ESP.getFreeHeap()
        );
    } else {
        Serial.println("[BEEKEM ERROR] Failed to initialize BeeKEM Ratchet Tree!");
    }
    return ok;
}

size_t build_heartbeat_wire(uint8_t wire[280]) {
    mavlink_heartbeat_t hb = {};
    hb.type = MAV_TYPE_QUADROTOR;
    hb.autopilot = MAV_AUTOPILOT_ARDUPILOTMEGA;
    hb.base_mode = MAV_MODE_FLAG_CUSTOM_MODE_ENABLED | MAV_MODE_FLAG_SAFETY_ARMED;
    hb.system_status = MAV_STATE_ACTIVE;
    hb.mavlink_version = 3;
    return bk_leaf.encrypt_group_mavlink(
        (uint8_t)(100 + bk_leaf.leaf_idx), MAV_COMP_ID_AUTOPILOT1,
        MAVLINK_MSG_ID_HEARTBEAT, (const uint8_t*)&hb, sizeof(hb), wire
    );
}
#endif

// ============================================================================
// 5. UNIFIED PACKET DISPATCHER (UDP TESTBENCH & ESP-NOW BROADCAST)
// ============================================================================
#if BEEKEM_PROVISIONED
void handle_beekem_control(
#if !BEEKEM_TRANSPORT_ESPNOW
    const IPAddress& ip, uint16_t port,
#else
    int8_t rssi_dbm,
#endif
    const uint8_t* frame, size_t len
) {
    if (len < 4) return;

#if !BEEKEM_TRANSPORT_ESPNOW
    // BK00: Signed Testbench Reconfiguration (76 B)
    if (len == 76 && memcmp(frame, "BK00", 4) == 0) {
        uint8_t dig[32];
        BeeKem::sha256_two((const uint8_t*)"BEEKEM-RECFG", 12, frame, 12, dig);
        if (!Ed25519::verify(frame + 12, BEEKEM_ROSTER_ED25519_PKS[0], dig, 32)) {
            send_bka9_ack(ip, port, 0, 0, 0, 0);
            return;
        }
        uint16_t gid = BeeKem::get_u16_be(frame + 4);
        size_t n_leaves = frame[6];
        BeeKem::Mode m = BeeKem::Mode(frame[7]);
        SmepCipherSuite suite = SmepCipherSuite(frame[8]);
        size_t target_leaf = frame[9];
        bool ok = boot_init_beekem(gid, n_leaves, target_leaf, m, suite);
        send_bka9_ack(ip, port, ok ? 1 : 0, bk_leaf.last_init_us, 0, 0);
        return;
    }

    // BK07: Request ESP32 to send a Group SMEP-BK MAVLink v2 frame at its active TX key_id
    if (len == 8 && memcmp(frame, "BK07", 4) == 0) {
        uint8_t wire[280];
        size_t n = build_heartbeat_wire(wire);
        if (n > 0) {
            send_raw(ip, port, wire, n);
            tx_ok_count++;
        } else {
            send_bka9_ack(ip, port, 4, 0, 0, 0);
        }
        return;
    }

    // BK08: Trigger ESP32 to author a BeeKEM Update / Split / Revoke / Merge BKO1!
    if (len == 8 && memcmp(frame, "BK08", 4) == 0) {
        uint16_t abs_m = BeeKem::get_u16_be(frame + 4);
        uint16_t rev_m = BeeKem::get_u16_be(frame + 6);
        uint8_t rseed[32];
        esp_fill_random(rseed, sizeof(rseed));
        uint8_t* out = new (std::nothrow) uint8_t[BeeKem::MAX_OP_BYTES];
        if (!out) { send_bka9_ack(ip, port, 0, 0, 0, 0); return; }
        size_t n = bk_leaf.create_update(abs_m, rev_m, rseed, out, BeeKem::MAX_OP_BYTES);
        BeeKem::wipe(rseed, sizeof(rseed));
        if (n > 0) {
            Serial.printf("[BEEKEM CREATE] abs=0x%04X rev=0x%04X | %u B (%u ch) | CPU=%.2f ms | Heads=%u\r\n",
                          abs_m, rev_m, (unsigned)n, (unsigned)BeeKem::chunk_count(n),
                          bk_leaf.last_create_op_us / 1000.0f, (unsigned)bk_leaf.num_heads);
            send_bk_chunked(ip, port, out, n, bk_leaf.last_op_tx_filter);
            send_bka9_ack(ip, port, 1, bk_leaf.last_create_op_us, 0, 0);
        } else {
            send_bka9_ack(ip, port, 0, 0, 0, 0);
        }
        delete[] out;
        return;
    }
#endif

    // BKO1: Signed BeeKEM Causal Op (Update / Split / Merge / Revoke)
    if (memcmp(frame, "BKO1", 4) == 0) {
        uint8_t oid[BeeKem::OP_ID_LEN] = {};
        BeeKem::ApplyStatus st = bk_leaf.process_op(frame, len, oid);
        if (st == BeeKem::APPLY_OK_DECRYPTED || st == BeeKem::APPLY_OK_NO_KEY) {
            Serial.printf(
                "[BEEKEM OP] %s | Lamp=%u Heads=%u Conf=%u Rev=0x%04X | V=%.2f ms K=%.2f ms Tot=%.2f ms | TreeHash=%02X%02X%02X%02X%02X%02X%02X%02X | KeyRot=#%u\r\n",
                (st == BeeKem::APPLY_OK_DECRYPTED) ? "DECRYPTED" : "CROSS_PART_NO_KEY",
                bk_leaf.lamport, (unsigned)bk_leaf.num_heads,
                bk_leaf.root_is_conflicted() ? 1 : 0,
                bk_leaf.revoked_mask,
                bk_leaf.last_op_verify_us / 1000.0f,
                bk_leaf.last_op_kem_us / 1000.0f,
                bk_leaf.last_op_total_us / 1000.0f,
                bk_leaf.cached_tree_hash[0], bk_leaf.cached_tree_hash[1],
                bk_leaf.cached_tree_hash[2], bk_leaf.cached_tree_hash[3],
                bk_leaf.cached_tree_hash[4], bk_leaf.cached_tree_hash[5],
                bk_leaf.cached_tree_hash[6], bk_leaf.cached_tree_hash[7],
                bk_leaf.total_key_rotations()
            );
#if !BEEKEM_TRANSPORT_ESPNOW
            send_bka9_ack(ip, port, (st == BeeKem::APPLY_OK_DECRYPTED) ? 1 : 2,
                          bk_leaf.last_op_total_us, bk_leaf.last_op_verify_us, bk_leaf.last_op_kem_us);
#else
            // Immediately synchronize reachability for the verified op author before sponsor election
            // to prevent dual-sponsor merge races after long pauses.
            bk_tracker.observe_verified_op(bk_leaf.last_op_author, millis());
            // If we now observe >1 causal heads and are the elected sponsor, schedule jittered Merge!
            if (bk_leaf.num_heads > 1 && pending_merge_at_ms == 0) {
                uint8_t sp = bk_tracker.elect_sponsor(bk_leaf.num_leaves, bk_leaf.revoked_mask);
                uint32_t delay_ms = (sp == bk_leaf.leaf_idx) ? (40 + (esp_random() % 60))
                                                             : (450 + (esp_random() % 250));
                pending_merge_at_ms = millis() + delay_ms;
            }
#endif
        } else if (st == BeeKem::APPLY_MISSING_PARENTS) {
            Serial.printf("[BEEKEM MISSING_PARENT] Buffering op -> Sending %u BKQ1 sync req(s)\r\n",
                          (unsigned)bk_leaf.last_missing_count);
            for (uint8_t i = 0; i < bk_leaf.last_missing_count; ++i) {
                uint8_t req[BeeKem::SYNC_REQ_LEN];
                bk_leaf.build_sync_request(bk_leaf.last_missing_parents[i], req);
#if !BEEKEM_TRANSPORT_ESPNOW
                send_raw(ip, port, req, sizeof(req));
#else
                send_espnow_raw(req, sizeof(req));
#endif
            }
#if !BEEKEM_TRANSPORT_ESPNOW
            send_bka9_ack(ip, port, 3, bk_leaf.last_op_total_us, bk_leaf.last_op_verify_us, 0);
#endif
        } else if (st == BeeKem::APPLY_REVOKED_SELF) {
            Serial.println("[BEEKEM REVOKED] Permanent CRDT revocation -> Group Key Slots ZEROIZED!");
#if !BEEKEM_TRANSPORT_ESPNOW
            send_bka9_ack(ip, port, 4, bk_leaf.last_op_total_us, bk_leaf.last_op_verify_us, 0);
#endif
        } else if (st == BeeKem::APPLY_DUPLICATE) {
#if !BEEKEM_TRANSPORT_ESPNOW
            send_bka9_ack(ip, port, 5, bk_leaf.last_op_total_us, 0, 0);
#endif
        } else {
#if !BEEKEM_TRANSPORT_ESPNOW
            send_bka9_ack(ip, port, 0, 0, 0, 0);
#endif
        }
        return;
    }

    // BKB1: Signed Swarm Beacon (100..148 B, rolling wire_gid + 4-B fast-reject HMAC)
    if (memcmp(frame, "BKB1", 4) == 0) {
        uint8_t sender = 0, unk_cnt = 0;
        uint32_t plamp = 0;
        uint16_t pact = 0, prev = 0;
        uint8_t unk_heads[BeeKem::MAX_PARENTS][BeeKem::OP_ID_LEN];
        if (bk_leaf.process_beacon(frame, len, &sender, &plamp, &pact, &prev, unk_heads, &unk_cnt)) {
#if BEEKEM_TRANSPORT_ESPNOW
            bool merged_peer = bk_tracker.observe_beacon(sender, rssi_dbm, millis());
            if (merged_peer) {
                Serial.printf("[ESPNOW HYSTERESIS] Peer #%u re-entered (RSSI=%d dBm)!\r\n",
                              (unsigned)sender, (int)rssi_dbm);
            }
#endif
            for (uint8_t i = 0; i < unk_cnt; ++i) {
                uint8_t req[BeeKem::SYNC_REQ_LEN];
                if (bk_leaf.build_sync_request(unk_heads[i], req) == BeeKem::SYNC_REQ_LEN) {
#if !BEEKEM_TRANSPORT_ESPNOW
                    send_raw(ip, port, req, sizeof(req));
#else
                    send_espnow_raw(req, sizeof(req));
#endif
                }
            }
#if !BEEKEM_TRANSPORT_ESPNOW
            send_bka9_ack(ip, port, 1, 0, 0, 0);
#endif
        } else {
#if !BEEKEM_TRANSPORT_ESPNOW
            send_bka9_ack(ip, port, 0, bk_leaf.last_filter_reject_us, 0, 0);
#endif
        }
        return;
    }

    // BKQ1: Authenticated 28-Byte Missing-Op Sync Request -> Serve cached raw BKO1 using matched filter slot
    if (len == BeeKem::SYNC_REQ_LEN && memcmp(frame, "BKQ1", 4) == 0) {
        BeeKem::SwarmFilterSlot matched_flt;
        uint8_t req_leaf = 0;
        uint8_t wanted[BeeKem::OP_ID_LEN] = {};
        if (bk_leaf.verify_sync_request(frame, len, &matched_flt, &req_leaf, wanted)) {
            size_t clen = 0;
            const uint8_t* cached = bk_leaf.get_cached_op(wanted, &clen);
            if (cached && clen > 0) {
#if !BEEKEM_TRANSPORT_ESPNOW
                send_bk_chunked(ip, port, cached, clen, matched_flt);
#else
                send_espnow_chunked(cached, clen, matched_flt, 1);
#endif
            }
        } else {
#if !BEEKEM_TRANSPORT_ESPNOW
            send_bka9_ack(ip, port, 0, bk_leaf.last_filter_reject_us, 0, 0);
#endif
        }
        return;
    }

    // BKN1: Authenticated 20-Byte Selective Chunk-Bitmap NACK -> Retransmit ONLY missing "SC" chunks!
    if (len == BeeKem::NACK_LEN && memcmp(frame, "BKN1", 4) == 0) {
        BeeKem::SwarmFilterSlot matched_flt;
        uint8_t ftag = 0, total = 0;
        uint64_t miss_mask = 0;
        if (bk_leaf.verify_chunk_nack(frame, len, &matched_flt, &ftag, &total, &miss_mask)) {
            size_t clen = 0;
            const uint8_t* cached = bk_leaf.get_cached_op_by_frame_tag(ftag, total, &clen);
            if (cached && clen > 0) {
                for (uint8_t idx = 0; idx < total; ++idx) {
                    if ((miss_mask & (1ULL << idx)) != 0) {
                        size_t plen = BeeKem::build_chunk_filtered(cached, clen, idx, matched_flt, tx_chunk_buf);
                        if (plen > 0) {
#if !BEEKEM_TRANSPORT_ESPNOW
                            send_raw(ip, port, tx_chunk_buf, plen);
#else
                            send_espnow_raw(tx_chunk_buf, plen);
#endif
                            delay(2);
                        }
                    }
                }
            }
        } else {
#if !BEEKEM_TRANSPORT_ESPNOW
            send_bka9_ack(ip, port, 0, bk_leaf.last_filter_reject_us, 0, 0);
#endif
        }
        return;
    }
}

void handle_incoming_frame(
#if !BEEKEM_TRANSPORT_ESPNOW
    const IPAddress& ip, uint16_t port,
#else
    int8_t rssi_dbm,
#endif
    const uint8_t* data, size_t len
) {
    if (len < 4) return;

    // 1. Authenticated 12-B "SC" 250-B chunk reassembly (2-slot LRU + ~25 us HMAC fast-reject)
    if (len > BeeKem::CHUNK_HEADER_LEN && data[0] == 'S' && data[1] == 'C') {
        size_t full_len = 0;
        const uint8_t* full = bk_reasm.feed_chunk_filtered(
            data, len, millis(),
            bk_leaf.cur_filter, bk_leaf.prev_filter,
            bk_leaf.strict_l2_filter_enabled(), &full_len
        );
        if (full) {
#if !BEEKEM_TRANSPORT_ESPNOW
            handle_beekem_control(ip, port, full, full_len);
#else
            handle_beekem_control(rssi_dbm, full, full_len);
#endif
        }
        return;
    }

    // 2. Unchunked BeeKEM control frames (BK00/BK07/BK08/BKO1/BKB1/BKQ1)
    if (memcmp(data, "BK", 2) == 0) {
#if !BEEKEM_TRANSPORT_ESPNOW
        handle_beekem_control(ip, port, data, len);
#else
        handle_beekem_control(rssi_dbm, data, len);
#endif
        return;
    }

    // 3. Group SMEP-BK MAVLink v2 encrypted telemetry (0xFD)
    if (data[0] == BeeKem::SMEP_MAGIC_V2) {
        uint8_t sender = 0, kid[4] = {}, sys = 0, comp = 0, out_pl[255] = {};
        uint64_t cnt = 0; uint32_t mid = 0; size_t plen = 0;
        auto code = bk_leaf.decrypt_group_mavlink(
            data, len, &sender, kid, &sys, &comp, &cnt, &mid, out_pl, &plen
        );
        if (code == BeeKem::DEC_OK) {
            rx_ok_count++;
            Serial.printf("[BEEKEM RX] From=#%u KeyID=%02X%02X%02X%02X MsgID=%u Dec=%u us | KeyRot=#%u\r\n",
                          sender, kid[0], kid[1], kid[2], kid[3], mid,
                          bk_leaf.last_decrypt_us, bk_leaf.total_key_rotations());
#if !BEEKEM_TRANSPORT_ESPNOW
            uint8_t reply[280];
            size_t rn = build_heartbeat_wire(reply);
            if (rn > 0) { send_raw(ip, port, reply, rn); tx_ok_count++; }
            send_bka9_ack(ip, port, 1, bk_leaf.last_decrypt_us, 0, bk_leaf.last_encrypt_us);
#endif
        } else if (code == BeeKem::DEC_UNKNOWN_KEY) {
            Serial.printf("[BEEKEM UNKNOWN_KEY] From=#%u KeyID=%02X%02X%02X%02X (cross-partition/backward-secret!)\r\n",
                          sender, kid[0], kid[1], kid[2], kid[3]);
#if !BEEKEM_TRANSPORT_ESPNOW
            send_bka9_ack(ip, port, 2, 0, 0, 0);
#endif
        } else {
#if !BEEKEM_TRANSPORT_ESPNOW
            send_bka9_ack(ip, port, 0, 0, 0, 0);
#endif
        }
    }
}
#endif

// ============================================================================
// 6. STATUS BANNER & SERIAL HOTKEYS
// ============================================================================
void print_status() {
    Serial.println("\r\n================================================================================");
    Serial.println("   ESP32/C3/S3 EMBEDDED PQ-BEEKEM (ML-KEM-512 + ML-DSA-44 + SEED-ONLY RAM)");
    Serial.println("================================================================================");
    Serial.printf("  * Silicon / Clock    : %s rev %u @ %u MHz (Cores: %u)\r\n",
                  ESP.getChipModel(), ESP.getChipRevision(), ESP.getCpuFreqMHz(), ESP.getChipCores());
#if BEEKEM_TRANSPORT_ESPNOW
    Serial.printf("  * Transport          : NATIVE ESP-NOW BROADCAST (Ch=%u, MAC=%s)\r\n",
                  (unsigned)BEEKEM_ESPNOW_CHANNEL, WiFi.macAddress().c_str());
#else
    Serial.printf("  * ESP32 UDP Endpoint : %s:%u (MAC: %s)\r\n",
                  WiFi.localIP().toString().c_str(), LOCAL_UDP_PORT, WiFi.macAddress().c_str());
#endif
    Serial.printf("  * BeeKEM Mode        : %s | Idle dk/sk: 0 B (Seed-Only Expansion)\r\n",
                  (bk_leaf.mode == BeeKem::MODE_PQ_DUAL_TIER)
                      ? "PQ-DualTier (ML-KEM-512 + Tier-1 PQ-HMAC / Tier-2 ML-DSA-44)"
                      : ((bk_leaf.mode == BeeKem::MODE_PQ_HYBRID)
                             ? "PQ-Hybrid (ML-KEM-512 + X25519 + Rootless ek)"
                             : "Classical (X25519 + Ed25519)"));
    Serial.printf("  * BeeKEM Group       : GID=0x%04X | N=%u | Leaf=#%u | InGroup=%s | Lamp=%u\r\n",
                  bk_leaf.group_id, (unsigned)bk_leaf.num_leaves, (unsigned)bk_leaf.leaf_idx,
                  bk_leaf.in_group ? "YES" : "REVOKED", bk_leaf.lamport);
    Serial.printf("  * Causal DAG / Tree  : Heads=%u | RootConflict=%s | RevMask=0x%04X | TreeRAM=%u B (PQ_EK=%u B)\r\n",
                  (unsigned)bk_leaf.num_heads, bk_leaf.root_is_conflicted() ? "YES" : "NO",
                  bk_leaf.revoked_mask, (unsigned)bk_leaf.active_tree_ram_bytes(),
                  (unsigned)bk_leaf.active_pq_ek_bytes());
    Serial.printf("  * TreeHash / KeyID   : TreeHash=%02X%02X%02X%02X%02X%02X%02X%02X | TxKeyID=%02X%02X%02X%02X | RxOK=%u TxOK=%u\r\n",
                  bk_leaf.cached_tree_hash[0], bk_leaf.cached_tree_hash[1],
                  bk_leaf.cached_tree_hash[2], bk_leaf.cached_tree_hash[3],
                  bk_leaf.cached_tree_hash[4], bk_leaf.cached_tree_hash[5],
                  bk_leaf.cached_tree_hash[6], bk_leaf.cached_tree_hash[7],
                  bk_leaf.active_tx_op_id[0], bk_leaf.active_tx_op_id[1],
                  bk_leaf.active_tx_op_id[2], bk_leaf.active_tx_op_id[3],
                  rx_ok_count, tx_ok_count);
    Serial.printf("  * KeySlots / Heap    : Seed-Only (0 B idle dk/sk) | KeyRot=#%u | FreeHeap=%u B (Min=%u B)\r\n",
                  bk_leaf.total_key_rotations(), (unsigned)ESP.getFreeHeap(),
                  (unsigned)ESP.getMinFreeHeap());
    Serial.println("  * Serial Hotkeys     : [i]=Info [p]=Snapshot [q]=PQ Bench [b]=AEAD Bench [u]=T1-Upd [r]=T2-Ban#3 [k]=T2-Ban#1 [f]=Fork [x]=Reset");
    Serial.println("================================================================================\r\n");
}

void run_pq_crypto_microbench() {
    Serial.printf("\r\n[PQ BENCH START] Chip=%s @ %u MHz | FreeHeap=%u B\r\n",
                  ESP.getChipModel(), ESP.getCpuFreqMHz(), (unsigned)ESP.getFreeHeap());
    const int ITERS = 5;
    uint8_t msg[32];
    esp_fill_random(msg, sizeof(msg));

    // 1. ML-KEM-512 KeyGen, Encaps, Decaps
    {
        uint8_t seed64[MlKem512::SEED_BYTES], m32[32];
        esp_fill_random(seed64, sizeof(seed64));
        esp_fill_random(m32, sizeof(m32));
        uint8_t* ek = new (std::nothrow) uint8_t[MlKem512::EK_BYTES];
        uint8_t* dk = new (std::nothrow) uint8_t[MlKem512::DK_BYTES];
        uint8_t* ct = new (std::nothrow) uint8_t[MlKem512::CT_BYTES];
        uint8_t ss1[32] = {}, ss2[32] = {};
        if (ek && dk && ct) {
            uint64_t t_kg = 0, t_enc = 0, t_dec = 0;
            bool all_ok = true;
            for (int i = 0; i < ITERS; ++i) {
                seed64[0] ^= (uint8_t)i;
                m32[0] ^= (uint8_t)i;
                uint64_t t0 = esp_timer_get_time();
                all_ok &= MlKem512::keygen_from_seed(seed64, ek, dk);
                uint64_t t1 = esp_timer_get_time();
                all_ok &= MlKem512::encaps_deterministic(ek, m32, ct, ss1);
                uint64_t t2 = esp_timer_get_time();
                all_ok &= MlKem512::decaps(dk, ct, ss2);
                uint64_t t3 = esp_timer_get_time();
                all_ok &= (memcmp(ss1, ss2, 32) == 0);
                t_kg += (t1 - t0);
                t_enc += (t2 - t1);
                t_dec += (t3 - t2);
                yield();
            }
            Serial.printf("  [ML-KEM-512] (%d iters, ok=%d) KeyGen=%.2f ms | Encaps=%.2f ms | Decaps=%.2f ms | MinHeap=%u B\r\n",
                          ITERS, all_ok ? 1 : 0,
                          (t_kg / (float)ITERS) / 1000.0f,
                          (t_enc / (float)ITERS) / 1000.0f,
                          (t_dec / (float)ITERS) / 1000.0f,
                          (unsigned)ESP.getMinFreeHeap());
        }
        delete[] ek; delete[] dk; delete[] ct;
    }

    // 2. ML-DSA-44 KeyGen, Sign (deterministic + seed-only expand+sign), Verify
    {
        uint8_t xi[MlDsa44::SEED_BYTES], zero_rnd[32] = {};
        esp_fill_random(xi, sizeof(xi));
        uint8_t* pk = new (std::nothrow) uint8_t[MlDsa44::PK_BYTES];
        uint8_t* sk = new (std::nothrow) uint8_t[MlDsa44::SK_BYTES];
        uint8_t* sig = new (std::nothrow) uint8_t[MlDsa44::SIG_BYTES];
        if (pk && sk && sig) {
            uint64_t t_kg = 0, t_sign = 0, t_ver = 0;
            bool all_ok = true;
            for (int i = 0; i < ITERS; ++i) {
                msg[0] = (uint8_t)(0xA0 + i);
                uint64_t t0 = esp_timer_get_time();
                all_ok &= MlDsa44::keygen_from_seed(xi, pk, sk);
                uint64_t t1 = esp_timer_get_time();
                all_ok &= MlDsa44::sign_with_rnd(sk, msg, sizeof(msg), zero_rnd, sig);
                uint64_t t2 = esp_timer_get_time();
                all_ok &= MlDsa44::verify(pk, msg, sizeof(msg), sig);
                uint64_t t3 = esp_timer_get_time();
                t_kg += (t1 - t0);
                t_sign += (t2 - t1);
                t_ver += (t3 - t2);
                yield();
            }
            Serial.printf("  [ML-DSA-44 ] (%d iters, ok=%d) KeyGen=%.2f ms | Sign=%.2f ms | SeedExpand+Sign=%.2f ms | Verify=%.2f ms | MinHeap=%u B\r\n",
                          ITERS, all_ok ? 1 : 0,
                          (t_kg / (float)ITERS) / 1000.0f,
                          (t_sign / (float)ITERS) / 1000.0f,
                          ((t_kg + t_sign) / (float)ITERS) / 1000.0f,
                          (t_ver / (float)ITERS) / 1000.0f,
                          (unsigned)ESP.getMinFreeHeap());
        } else {
            Serial.println("  [ML-DSA-44 ] OOM allocating pk/sk/sig!");
        }
        delete[] pk; delete[] sk; delete[] sig;
    }

    // 3. Ed25519 Sign & Verify
    {
        uint8_t sk[32], pk[32], sig[64];
        esp_fill_random(sk, sizeof(sk));
        Ed25519::derivePublicKey(pk, sk);
        uint64_t t_sign = 0, t_ver = 0;
        bool all_ok = true;
        for (int i = 0; i < ITERS; ++i) {
            msg[0] = (uint8_t)(0x50 + i);
            uint64_t t0 = esp_timer_get_time();
            Ed25519::sign(sig, sk, pk, msg, sizeof(msg));
            uint64_t t1 = esp_timer_get_time();
            all_ok &= Ed25519::verify(sig, pk, msg, sizeof(msg));
            uint64_t t2 = esp_timer_get_time();
            t_sign += (t1 - t0);
            t_ver += (t2 - t1);
            yield();
        }
        Serial.printf("  [Ed25519   ] (%d iters, ok=%d) Sign=%.2f ms | Verify=%.2f ms\r\n",
                      ITERS, all_ok ? 1 : 0,
                      (t_sign / (float)ITERS) / 1000.0f,
                      (t_ver / (float)ITERS) / 1000.0f);
    }
    Serial.printf("[PQ BENCH END] FreeHeap=%u B | MinFreeHeap=%u B\r\n\r\n",
                  (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMinFreeHeap());
}

void poll_serial() {
    while (Serial.available() > 0) {
        char c = (char)Serial.read();
        if (c == 'i' || c == 'I' || c == '?') {
            print_status();
        } else if (c == 'p' || c == 'P') {
            Serial.printf(
                "[SNAP] Chip=%s Leaf=#%u Mode=%u InGrp=%u Lamp=%u Heads=%u Conf=%u Rev=0x%04X TreeRAM=%u FreeHeap=%u MinHeap=%u TreeHash=%02X%02X%02X%02X%02X%02X%02X%02X KeyID=%02X%02X%02X%02X RxOK=%u TxOK=%u KeyRot=#%u\r\n",
                ESP.getChipModel(), (unsigned)bk_leaf.leaf_idx, (unsigned)bk_leaf.mode,
                bk_leaf.in_group ? 1 : 0, bk_leaf.lamport, (unsigned)bk_leaf.num_heads,
                bk_leaf.root_is_conflicted() ? 1 : 0, bk_leaf.revoked_mask,
                (unsigned)bk_leaf.active_tree_ram_bytes(),
                (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMinFreeHeap(),
                bk_leaf.cached_tree_hash[0], bk_leaf.cached_tree_hash[1],
                bk_leaf.cached_tree_hash[2], bk_leaf.cached_tree_hash[3],
                bk_leaf.cached_tree_hash[4], bk_leaf.cached_tree_hash[5],
                bk_leaf.cached_tree_hash[6], bk_leaf.cached_tree_hash[7],
                bk_leaf.active_tx_op_id[0], bk_leaf.active_tx_op_id[1],
                bk_leaf.active_tx_op_id[2], bk_leaf.active_tx_op_id[3],
                rx_ok_count, tx_ok_count, bk_leaf.total_key_rotations()
            );
        } else if (c == 'q' || c == 'Q') {
            run_pq_crypto_microbench();
        } else if (c == 'm' || c == 'M') {
#if BEEKEM_PROVISIONED
            BeeKem::Mode next_mode = (bk_leaf.mode == BeeKem::MODE_CLASSICAL)
                                         ? BeeKem::MODE_PQ_HYBRID
                                         : ((bk_leaf.mode == BeeKem::MODE_PQ_HYBRID)
                                                ? BeeKem::MODE_PQ_DUAL_TIER
                                                : BeeKem::MODE_CLASSICAL);
            boot_init_beekem(bk_leaf.group_id, bk_leaf.num_leaves, bk_leaf.leaf_idx,
                             next_mode, bk_leaf.cipher_suite);
            print_status();
#endif
        } else if (c == 'x' || c == 'X') {
#if BEEKEM_PROVISIONED
            rx_ok_count = 0;
            tx_ok_count = 0;
            boot_init_beekem(bk_leaf.group_id, bk_leaf.num_leaves, bk_leaf.leaf_idx,
                             bk_leaf.mode, bk_leaf.cipher_suite);
#endif
        } else if (c == 'u' || c == 'U' || c == 'r' || c == 'R' || c == 'k' || c == 'K' || c == 'f' || c == 'F') {
#if BEEKEM_PROVISIONED && BEEKEM_TRANSPORT_ESPNOW
            uint16_t abs_m = bk_tracker.absent_mask(bk_leaf.num_leaves, bk_leaf.revoked_mask);
            uint16_t rev_m = 0;
            bool broadcast_now = true;
            const char* label = "T1-UPDATE";
            if (c == 'r' || c == 'R') {
                rev_m = (uint16_t)(1u << 3);
                label = "T2-REVOKE#3";
            } else if (c == 'k' || c == 'K') {
                rev_m = (uint16_t)(1u << 1);
                label = "T2-REVOKE#1";
            } else if (c == 'f' || c == 'F') {
                // Force isolated partition fork: mark all other leaves absent & do NOT send BKO1 now;
                // 1 Hz BKB1 beacon will advertise the diverged head -> BKQ1 pull -> Conflict -> Auto-Merge!
                uint16_t all_m = (uint16_t)((1u << bk_leaf.num_leaves) - 1u);
                abs_m = (uint16_t)(all_m & ~(uint16_t)(1u << bk_leaf.leaf_idx));
                broadcast_now = false;
                label = "LOCAL-FORK";
            }
            uint8_t rseed[32];
            esp_fill_random(rseed, sizeof(rseed));
            uint8_t* out = new (std::nothrow) uint8_t[BeeKem::MAX_OP_BYTES];
            if (out) {
                size_t n = bk_leaf.create_update(abs_m, rev_m, rseed, out, BeeKem::MAX_OP_BYTES);
                if (n > 0) {
                    Serial.printf(
                        "[TEST %s] Leaf=#%u | %u B (%u ch) | CreateCPU=%.2f ms | Lamp=%u Heads=%u Rev=0x%04X | TreeHash=%02X%02X%02X%02X%02X%02X%02X%02X | FreeHeap=%u B\r\n",
                        label, (unsigned)bk_leaf.leaf_idx, (unsigned)n, (unsigned)BeeKem::chunk_count(n),
                        bk_leaf.last_create_op_us / 1000.0f, bk_leaf.lamport, (unsigned)bk_leaf.num_heads,
                        bk_leaf.revoked_mask,
                        bk_leaf.cached_tree_hash[0], bk_leaf.cached_tree_hash[1],
                        bk_leaf.cached_tree_hash[2], bk_leaf.cached_tree_hash[3],
                        bk_leaf.cached_tree_hash[4], bk_leaf.cached_tree_hash[5],
                        bk_leaf.cached_tree_hash[6], bk_leaf.cached_tree_hash[7],
                        (unsigned)ESP.getFreeHeap()
                    );
                    if (broadcast_now) {
                        send_espnow_chunked(out, n, bk_leaf.last_op_tx_filter, 2);
                    }
                } else {
                    Serial.printf("[TEST %s] FAILED (n=0, FreeHeap=%u B)\r\n", label, (unsigned)ESP.getFreeHeap());
                }
                delete[] out;
            }
            BeeKem::wipe(rseed, sizeof(rseed));
#endif
        } else if (c == 'b' || c == 'B') {
            bench_engine.clear_session();
            bench_engine.run_on_device_benchmark(500);
            bench_engine.clear_session();
#if BEEKEM_PROVISIONED
            boot_init_beekem(bk_leaf.group_id, bk_leaf.num_leaves, bk_leaf.leaf_idx,
                             bk_leaf.mode, bk_leaf.cipher_suite);
#endif
        }
    }
}

// ============================================================================
// 7. SETUP & MAIN LOOP
// ============================================================================
void setup() {
    pinMode(LED_BUILTIN, OUTPUT);
    Serial.begin(115200);
    delay(400);

#if BEEKEM_TRANSPORT_ESPNOW
    WiFi.mode(WIFI_STA);
    WiFi.setSleep(false); // Keep RF hardware TRNG & ESP-NOW RX responsive
#if defined(CONFIG_IDF_TARGET_ESP32C3)
    // ESP32-C3 SuperMini ceramic antenna + tiny LDO needs 8.5 dBm TX power to avoid RF distortion/droop.
    WiFi.setTxPower(WIFI_POWER_8_5dBm);
#endif
    WiFi.disconnect(false, true);
    esp_wifi_set_channel(BEEKEM_ESPNOW_CHANNEL, WIFI_SECOND_CHAN_NONE);
    esp_wifi_set_promiscuous(true);
    esp_wifi_set_promiscuous_rx_cb(&on_promisc_rx);
    if (esp_now_init() == ESP_OK) {
        esp_now_register_recv_cb(on_espnow_recv);
        esp_now_peer_info_t peer = {};
        memcpy(peer.peer_addr, ESPNOW_BROADCAST_MAC, 6);
        peer.channel = BEEKEM_ESPNOW_CHANNEL;
        peer.ifidx = WIFI_IF_STA;
        peer.encrypt = false; // Broadcast encryption handled by BeeKEM Group SMEP-BK!
        esp_now_add_peer(&peer);
        Serial.println("[ESPNOW] Initialized Native Broadcast (FF:FF:FF:FF:FF:FF) + RSSI Promiscuous Hook");
    } else {
        Serial.println("[ESPNOW ERROR] esp_now_init() failed!");
    }
#else
    Serial.printf("[WIFI] Connecting to \"%s\" ", WIFI_SSID);
    WiFi.disconnect(true, true);
    delay(200);
    WiFi.mode(WIFI_STA);
    WiFi.setSleep(false); // Keep RF hardware TRNG & ESP-NOW RX responsive
    WiFi.begin(WIFI_SSID, WIFI_PASS);
    int attempts = 0;
    while (WiFi.status() != WL_CONNECTED && attempts < 50) {
        delay(500);
        Serial.print(".");
        digitalWrite(LED_BUILTIN, !digitalRead(LED_BUILTIN));
        attempts++;
    }
    Serial.println();
    if (WiFi.status() == WL_CONNECTED) {
        wifi_connected = true;
        udp.begin(LOCAL_UDP_PORT);
        Serial.printf("  + ESP32 IP Address   : %s:%u (MAC: %s)\r\n",
                      WiFi.localIP().toString().c_str(), LOCAL_UDP_PORT, WiFi.macAddress().c_str());
    }
#endif

#if BEEKEM_PROVISIONED
    boot_init_beekem(
        BEEKEM_PROVISIONED_GROUP_ID,
        BEEKEM_DEFAULT_LEAVES,
        BEEKEM_PROVISIONED_ESP32_LEAF,
        BeeKem::Mode(BEEKEM_DEFAULT_MODE),
        SMEP_CIPHER_CHACHA20_POLY1305
    );
#else
    Serial.println("[BEEKEM] Missing beekem_mission.local.h! Run beekem_keygen first.");
#endif
    print_status();
}

void loop() {
    unsigned long now = millis();

#if !BEEKEM_TRANSPORT_ESPNOW
    if (now - last_wifi_check_ms >= 15000) {
        last_wifi_check_ms = now;
        if (WiFi.status() != WL_CONNECTED) {
            if (wifi_connected) { udp.stop(); wifi_connected = false; }
            WiFi.disconnect(false, false);
            WiFi.begin(WIFI_SSID, WIFI_PASS);
        } else if (!wifi_connected) {
            wifi_connected = true;
            udp.begin(LOCAL_UDP_PORT);
            Serial.printf("  + ESP32 IP Address   : %s:%u (MAC: %s)\r\n",
                          WiFi.localIP().toString().c_str(), LOCAL_UDP_PORT, WiFi.macAddress().c_str());
        }
    }
    if (wifi_connected) {
        int pkt_size = udp.parsePacket();
        if (pkt_size > 0 && pkt_size <= (int)sizeof(rx_buf)) {
            int len = udp.read(rx_buf, sizeof(rx_buf));
            if (len > 0) {
#if BEEKEM_PROVISIONED
                handle_incoming_frame(udp.remoteIP(), udp.remotePort(), rx_buf, (size_t)len);
#endif
            }
        }
    }
#else
    // Drain ESP-NOW Broadcast RX ring buffer cleanly in loopTask
    while (true) {
        EspNowRxPacket pkt;
        bool has_pkt = false;
        portENTER_CRITICAL(&rx_mux);
        if (rx_q_tail != rx_q_head) {
            pkt = rx_ring[rx_q_tail];
            rx_q_tail = (rx_q_tail + 1) % RX_Q_CAP;
            has_pkt = true;
        }
        portEXIT_CRITICAL(&rx_mux);
        if (!has_pkt) break;
#if BEEKEM_PROVISIONED
        handle_incoming_frame(pkt.rssi, pkt.data, pkt.len);
#endif
    }

#if BEEKEM_PROVISIONED
    if (bk_leaf.in_group) {
        // 1. Periodic 1 Hz signed BKB1 Swarm Beacon over ESP-NOW Broadcast
        if (now - last_beacon_ms >= 1000) {
            last_beacon_ms = now;
            uint8_t b_pkt[250];
            size_t bn = bk_leaf.create_beacon(bk_tracker.active_mask(bk_leaf.num_leaves), b_pkt);
            if (bn > 0) send_espnow_raw(b_pkt, bn);
        }

        // 2. Hysteresis Partition Timeout Tick (autonomous Split if peers silent > 4 s)
        if (now - last_tick_ms >= 500) {
            last_tick_ms = now;
            if (bk_tracker.tick(bk_leaf.leaf_idx, bk_leaf.num_leaves, now)) {
                uint8_t sp = bk_tracker.elect_sponsor(bk_leaf.num_leaves, bk_leaf.revoked_mask);
                if (sp == bk_leaf.leaf_idx) {
                    uint16_t abs_m = bk_tracker.absent_mask(bk_leaf.num_leaves, bk_leaf.revoked_mask);
                    uint8_t rseed[32];
                    esp_fill_random(rseed, sizeof(rseed));
                    uint8_t* out = new (std::nothrow) uint8_t[BeeKem::MAX_OP_BYTES];
                    if (out) {
                        size_t n = bk_leaf.create_update(abs_m, 0, rseed, out, BeeKem::MAX_OP_BYTES);
                        if (n > 0) {
                            Serial.printf("[ESPNOW AUTO-SPLIT] absent=0x%04X -> Broadcast %u B (2x jittered)\r\n",
                                          abs_m, (unsigned)n);
                            send_espnow_chunked(out, n, bk_leaf.last_op_tx_filter, 2);
                        }
                        delete[] out;
                    }
                    BeeKem::wipe(rseed, sizeof(rseed));
                }
            }
        }

        // 3. Autonomous Jittered Merge Execution when causal heads diverged (> 1 head)
        if (pending_merge_at_ms > 0 && now >= pending_merge_at_ms) {
            pending_merge_at_ms = 0;
            if (bk_leaf.num_heads > 1) {
                uint16_t abs_m = bk_tracker.absent_mask(bk_leaf.num_leaves, bk_leaf.revoked_mask);
                uint8_t rseed[32];
                esp_fill_random(rseed, sizeof(rseed));
                uint8_t* out = new (std::nothrow) uint8_t[BeeKem::MAX_OP_BYTES];
                if (out) {
                    size_t n = bk_leaf.create_update(abs_m, 0, rseed, out, BeeKem::MAX_OP_BYTES);
                    if (n > 0) {
                        Serial.printf(
                            "[ESPNOW AUTO-MERGE] Collapsed -> Heads=%u | %u B (%u ch) | CreateCPU=%.2f ms | TreeHash=%02X%02X%02X%02X%02X%02X%02X%02X (2x jittered)\r\n",
                            (unsigned)bk_leaf.num_heads, (unsigned)n, (unsigned)BeeKem::chunk_count(n),
                            bk_leaf.last_create_op_us / 1000.0f,
                            bk_leaf.cached_tree_hash[0], bk_leaf.cached_tree_hash[1],
                            bk_leaf.cached_tree_hash[2], bk_leaf.cached_tree_hash[3],
                            bk_leaf.cached_tree_hash[4], bk_leaf.cached_tree_hash[5],
                            bk_leaf.cached_tree_hash[6], bk_leaf.cached_tree_hash[7]
                        );
                        send_espnow_chunked(out, n, bk_leaf.last_op_tx_filter, 2);
                    }
                    delete[] out;
                }
                BeeKem::wipe(rseed, sizeof(rseed));
            }
        }

        // 4. Selective 20-Byte Authenticated BKN1 Chunk-Bitmap NACK when an incoming op stalls (> 120 ms)
        if (bk_reasm.is_incomplete() && bk_reasm.age_ms(now) >= 120 && (now - last_nack_ms) >= 150) {
            uint8_t nack[BeeKem::NACK_LEN];
            if (bk_reasm.build_chunk_nack(now, nack) == BeeKem::NACK_LEN) {
                send_espnow_raw(nack, sizeof(nack));
                last_nack_ms = now;
            }
        }

        // 5. Periodic 2 Hz encrypted Group SMEP-BK MAVLink v2 Broadcast Telemetry
        if (now - last_telem_ms >= 500) {
            last_telem_ms = now;
            uint8_t wire[280];
            size_t wn = build_heartbeat_wire(wire);
            if (wn > 0 && wn <= 250) {
                send_espnow_raw(wire, wn);
                tx_ok_count++;
            }
        }
    }
#endif
#endif

    poll_serial();
}
