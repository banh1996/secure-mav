#pragma once

#include <Arduino.h>
#include <stdint.h>
#include <string.h>
#include "esp_system.h"
#include "esp_heap_caps.h"
#include "soc/efuse_reg.h"
#include "soc/soc.h"

#ifndef DR_REG_RNG_BASE
#define DR_REG_RNG_BASE 0x3FF75144
#endif

// ============================================================================
// LAYER 0: CROSS-BANK PHYSICAL MEMORY SCATTERING + HONEYPOT DECOY ARENA
// ============================================================================
// Each physical memory bank allocates 16 slots (16 Slots x 8 32-bit Words = 512 Bytes).
// Only 1 active slot per bank (continuously hopping via hardware TRNG after each operation)
// holds the real Boolean share; the remaining 15 slots are Honeypot Chaff Keys (~7.99 b/B).
// 10 Arenas (5,120 B / 8,192 B RTC_SLOW_MEM = 62.5%):
//   Arenas 0..2 : Sliding-Window Group Epoch Traffic Keys (W = 3: K_e, K_{e-1}, K_{e-2})
//   Arena  3    : Long-Term Leaf Ed25519 Identity Seed (32 B)
//   Arenas 4..7 : Seed-Vaulted TreeKEM Direct-Path Private Seeds (node_seed[0..3], N <= 16)
//   Arena  8    : MLS Epoch init_secret Chain Seed (32 B)
//   Arena  9    : Long-Term Leaf NIST FIPS 204 ML-DSA-44 Signing Seed xi (32 B)
static const size_t WB_NUM_ARENAS  = 10;
static const size_t WB_ARENA_SLOTS = 16;
static const size_t WB_KEY_WORDS   = 8; // 8 x 32-bit = 256-bit Secret / Symmetric Key

// 1. Bank 0: DRAM_SRAM2 (Internal SRAM2 Static Data Bus — 0x3FFC_xxxx)
DRAM_ATTR static volatile uint32_t g_wb_bank0_dram[WB_NUM_ARENAS][WB_ARENA_SLOTS][WB_KEY_WORDS];

// 2. Bank 1: IRAM_SRAM0 (Internal SRAM0 Instruction Bus — 0x4008_xxxx)
// HARDWARE ANTI-DUMPING TRAP: The Xtensa LX6 instruction bus strictly requires 32-bit
// word-aligned loads/stores (l32i/s32i). Any byte-oriented memory scanner (uint8_t* / memcpy)
// immediately triggers a fatal hardware LoadStoreAlignmentCause exception!
IRAM_ATTR static volatile uint32_t g_wb_bank1_iram[WB_NUM_ARENAS][WB_ARENA_SLOTS][WB_KEY_WORDS];

// 3. Bank 2: SRAM1_DMA_HEAP (Upper Internal SRAM1 Dynamic DMA Pool — 0x3FFB_xxxx / 0x3FFE_xxxx)
static volatile uint32_t* g_wb_bank2_sram1_heap = nullptr;
static volatile uint32_t  g_wb_bank2_fallback[WB_NUM_ARENAS * WB_ARENA_SLOTS * WB_KEY_WORDS];

// 4. Bank 3: RTC_SLOW_MEM (ULP Coprocessor Domain — 0x5000_xxxx, 4,608 B of 8 KB RTC_SLOW)
RTC_DATA_ATTR static volatile uint32_t g_wb_bank3_rtc_slow[WB_NUM_ARENAS][WB_ARENA_SLOTS][WB_KEY_WORDS];

// ============================================================================
// IRAM EXECUTABLE CODE ANCHOR FOR RUNTIME SELF-INTEGRITY HASHING
// ============================================================================
// Placed in IRAM (0x4008_xxxx). If an attacker sets a software breakpoint (overwriting
// an instruction with BREAK) or patches even 1 bit of code, the runtime FNV-1a digest
// read directly over these 32-bit machine instructions mutates -> Silent Self-Corruption!
IRAM_ATTR __attribute__((noinline)) static uint32_t wb_silicon_code_anchor(uint32_t seed) {
    uint32_t x = seed ^ 0xA56329EFU;
    x = ((x << 13) | (x >> 19)) + 0x9E3779B9U;
    x ^= 0x7F4A7C15U;
    x = ((x << 7) | (x >> 25)) ^ 0x6C8E9CF5U;
    return x;
}

// ============================================================================
// 6-LAYER HARDWARE-ASSISTED DYNAMIC RAM WHITE-BOX KEY VAULT (HSM REPLACEMENT)
// ============================================================================
class Esp32WhiteBoxVault {
public:
    // Active real-share slot index (0..15) per physical memory bank
    uint8_t active_slot[4];

    // Dynamic Word-Order Bijection: logical word (0..7) -> physical slot word (0..7)
    uint8_t word_perm[WB_KEY_WORDS];

    // Monotonic counter tracking per-packet TRNG re-masking generations
    uint32_t remask_generation = 0;

    // Tamper simulation offset (used by the automated anti-tamper self-test)
    uint32_t tamper_test_delta = 0;

    // ------------------------------------------------------------------------
    // 2-Share Boolean Masked AES-128 Round Keys & Dynamic Masked S-Box in RAM
    // Enables Zero-Reconstruction AES-128-GCM without ever forming raw key K!
    // ------------------------------------------------------------------------
    alignas(4) uint8_t aes_rk_share0[176]; // Round-Key Share 0: RK^(0)
    alignas(4) uint8_t aes_rk_share1[176]; // Round-Key Share 1: RK^(1), RK^(0) ^ RK^(1) = RK
    alignas(4) uint8_t masked_sbox[256];   // Dynamic RAM S-Box: MSBOX[x ^ m_in] = SBOX[x] ^ m_out
    uint8_t sbox_mask_in  = 0;
    uint8_t sbox_mask_out = 0;

    const uint8_t arena_id;
    explicit Esp32WhiteBoxVault(uint8_t arena = 0) : arena_id(arena) {
        ensure_bank2_allocated();
        memset(active_slot, 0, sizeof(active_slot));
        for (uint8_t i = 0; i < WB_KEY_WORDS; i++) word_perm[i] = i;
    }

    static inline void ensure_bank2_allocated() {
        if (g_wb_bank2_sram1_heap == nullptr) {
            void* ptr = heap_caps_malloc(WB_NUM_ARENAS * WB_ARENA_SLOTS * WB_KEY_WORDS * sizeof(uint32_t),
                                         MALLOC_CAP_DMA | MALLOC_CAP_32BIT);
            if (ptr != nullptr) {
                g_wb_bank2_sram1_heap = (volatile uint32_t*)ptr;
            } else {
                g_wb_bank2_sram1_heap = g_wb_bank2_fallback;
            }
        }
    }

    inline volatile uint32_t& bank2_at(size_t slot, size_t word) const {
        return g_wb_bank2_sram1_heap[(arena_id * WB_ARENA_SLOTS + slot) * WB_KEY_WORDS + word];
    }

    // Call only while an ESP-IDF hardware entropy source is enabled.
    static inline uint32_t hw_trng_u32() { return esp_random(); }

    // Transient extraction for baseline software / hardware AES modes only.
    // The caller must wipe the output immediately after the operation.
    void export_key(uint8_t out[32]) const {
        for (uint8_t w = 0; w < 8; ++w) {
            uint32_t word = get_share_word(0,w) ^ get_share_word(1,w) ^
                get_share_word(2,w) ^ get_share_word(3,w) ^ compute_silicon_and_code_binding_word(w);
            for (int b = 0; b < 4; ++b) out[w*4+b] = uint8_t(word >> (8*b));
        }
    }
    void clear() {
        for (size_t s = 0; s < WB_ARENA_SLOTS; ++s) for (size_t w = 0; w < WB_KEY_WORDS; ++w) {
            g_wb_bank0_dram[arena_id][s][w] = 0;
            g_wb_bank1_iram[arena_id][s][w] = 0;
            bank2_at(s,w) = 0;
            g_wb_bank3_rtc_slow[arena_id][s][w] = 0;
        }
        volatile uint8_t* a = aes_rk_share0;
        volatile uint8_t* b = aes_rk_share1;
        for (size_t i=0;i<176;++i) { a[i]=0; b[i]=0; }
        volatile uint8_t* box = masked_sbox;
        for (size_t i=0;i<256;++i) box[i]=0;
        remask_generation = 0;
    }

    // Hardware-TRNG-driven Fisher-Yates 8-element permutation shuffle
    static inline void trng_shuffle_8(uint8_t arr[8]) {
        uint32_t rnd = hw_trng_u32();
        for (int i = 7; i > 0; i--) {
            uint8_t j = (uint8_t)((rnd & 0x0F) % (i + 1));
            rnd = (rnd >> 4) | (rnd << 28);
            uint8_t tmp = arr[i];
            arr[i] = arr[j];
            arr[j] = tmp;
        }
    }

    // ========================================================================
    // LAYER 4: SILICON FINGERPRINT (eFUSE) & IRAM CODE SELF-INTEGRITY BINDING
    // ========================================================================
    // Computes the implicit 5th share base on-the-fly (never stored in RAM).
    inline uint32_t compute_silicon_and_code_base() const {
        uint32_t efuse_lo = REG_READ(EFUSE_BLK0_RDATA1_REG);
        uint32_t efuse_hi = REG_READ(EFUSE_BLK0_RDATA2_REG);

        uintptr_t fn_addr = ((uintptr_t)&wb_silicon_code_anchor) & ~((uintptr_t)0x3);
        const volatile uint32_t* iram_code_ptr = (const volatile uint32_t*)fn_addr;
        uint32_t code_hash = 0x811C9DC5U; // FNV-1a 32-bit offset basis
        for (int i = 0; i < 8; i++) {
            code_hash ^= iram_code_ptr[i];
            code_hash *= 0x01000193U;
        }
        uint32_t anchor_val = wb_silicon_code_anchor(efuse_lo ^ code_hash);
        return efuse_lo ^ (efuse_hi << 7) ^ code_hash ^ anchor_val ^ tamper_test_delta;
    }

    static inline uint32_t derive_word_binding(uint32_t base_hw, uint8_t word_idx) {
        uint32_t x = base_hw ^ ((uint32_t)word_idx * 0x45D9F3BU);
        return ((x << 11) | (x >> 21)) ^ 0x9E3779B9U;
    }

    inline uint32_t compute_silicon_and_code_binding_word(uint8_t word_idx) const {
        return derive_word_binding(compute_silicon_and_code_base(), word_idx);
    }

    // ========================================================================
    // SEAL 32-BYTE SECRET (IDENTITY / CERT SEED) WITHOUT AES SCHEDULE
    // ========================================================================
    void seal_secret_only(const uint8_t raw_secret[32]) {
        ensure_bank2_allocated();
        tamper_test_delta = 0;

        for (size_t s = 0; s < WB_ARENA_SLOTS; s++) {
            for (size_t w = 0; w < WB_KEY_WORDS; w++) {
                g_wb_bank0_dram[arena_id][s][w]     = hw_trng_u32();
                g_wb_bank1_iram[arena_id][s][w]     = hw_trng_u32();
                bank2_at(s, w)                      = hw_trng_u32();
                g_wb_bank3_rtc_slow[arena_id][s][w] = hw_trng_u32();
            }
        }

        uint32_t sr = hw_trng_u32();
        for (int b = 0; b < 4; b++) {
            active_slot[b] = (uint8_t)((sr >> (b * 8)) % WB_ARENA_SLOTS);
        }

        for (uint8_t i = 0; i < WB_KEY_WORDS; i++) word_perm[i] = i;
        trng_shuffle_8(word_perm);

        uint32_t base_hw = compute_silicon_and_code_base();
        for (uint8_t w = 0; w < WB_KEY_WORDS; w++) {
            uint32_t kw = (uint32_t)raw_secret[w * 4 + 0] |
                          ((uint32_t)raw_secret[w * 4 + 1] << 8) |
                          ((uint32_t)raw_secret[w * 4 + 2] << 16) |
                          ((uint32_t)raw_secret[w * 4 + 3] << 24);

            uint32_t m0 = hw_trng_u32();
            uint32_t m1 = hw_trng_u32();
            uint32_t m2 = hw_trng_u32();
            uint32_t s_hw = derive_word_binding(base_hw, w);
            uint32_t m3 = kw ^ m0 ^ m1 ^ m2 ^ s_hw;

            uint8_t p = word_perm[w];
            g_wb_bank0_dram[arena_id][active_slot[0]][p]     = m0;
            g_wb_bank1_iram[arena_id][active_slot[1]][p]     = m1;
            bank2_at(active_slot[2], p)                      = m2;
            g_wb_bank3_rtc_slow[arena_id][active_slot[3]][p] = m3;
        }
        remask_generation = 1;
    }

    // Transiently extract a vaulted identity seed and immediately re-mask + hop slots.
    // Caller MUST volatile-wipe `out` immediately after use.
    void extract_and_remask(uint8_t out[32]) {
        export_key(out);
        remask_key_shares_fast();
    }

    // ========================================================================
    // INITIALIZE & SCATTER KEY ACROSS 4 PHYSICAL BANKS + 60 HONEYPOT SLOTS
    // ========================================================================
    void seal_key(const uint8_t raw_key[32], const uint8_t sbox_ref[256], const uint8_t rcon_ref[11]) {
        seal_secret_only(raw_key);
        // Step 5: Derive 2-share masked AES-128 round keys & dynamic RAM S-Box
        init_masked_aes128_schedule(sbox_ref, rcon_ref);
    }

    // ========================================================================
    // LAYER 5: CONTINUOUS PER-PACKET HARDWARE TRNG RE-MASKING & SLOT HOPPING
    // ========================================================================
    inline void remask_key_shares_fast() {
        uint32_t r_slot = hw_trng_u32();
        uint8_t new_slot[4];
        for (int b = 0; b < 4; b++) {
            uint8_t step = (uint8_t)(((r_slot >> (b * 4)) % (WB_ARENA_SLOTS - 1)) + 1);
            new_slot[b] = (uint8_t)((active_slot[b] + step) & (WB_ARENA_SLOTS - 1));
        }

        uint8_t new_perm[WB_KEY_WORDS] = {0, 1, 2, 3, 4, 5, 6, 7};
        trng_shuffle_8(new_perm);

        for (uint8_t w = 0; w < WB_KEY_WORDS; w++) {
            uint8_t old_p = word_perm[w];
            uint8_t new_p = new_perm[w];

            uint32_t d0 = hw_trng_u32();
            uint32_t d1 = hw_trng_u32();
            uint32_t d2 = hw_trng_u32();
            uint32_t d3 = d0 ^ d1 ^ d2; // Zero-sum XOR invariant: d0 ^ d1 ^ d2 ^ d3 = 0

            g_wb_bank0_dram[arena_id][new_slot[0]][new_p]     = g_wb_bank0_dram[arena_id][active_slot[0]][old_p] ^ d0;
            g_wb_bank1_iram[arena_id][new_slot[1]][new_p]     = g_wb_bank1_iram[arena_id][active_slot[1]][old_p] ^ d1;
            bank2_at(new_slot[2], new_p)            = bank2_at(active_slot[2], old_p) ^ d2;
            g_wb_bank3_rtc_slow[arena_id][new_slot[3]][new_p] = g_wb_bank3_rtc_slow[arena_id][active_slot[3]][old_p] ^ d3;

            // Overwrite retired slots with fresh Honeypot chaff noise
            g_wb_bank0_dram[arena_id][active_slot[0]][old_p]     = d1 ^ 0xA5A5A5A5U;
            g_wb_bank1_iram[arena_id][active_slot[1]][old_p]     = d2 ^ 0x5A5A5A5AU;
            bank2_at(active_slot[2], old_p)            = d0 ^ 0x3C3C3C3CU;
            g_wb_bank3_rtc_slow[arena_id][active_slot[3]][old_p] = d3 ^ 0xC3C3C3C3U;
        }

        for (int b = 0; b < 4; b++) active_slot[b] = new_slot[b];
        memcpy(word_perm, new_perm, sizeof(word_perm));
        remask_generation++;
    }

    inline void remask_aes_and_shares(const uint8_t sbox_ref[256]) {
        remask_key_shares_fast();
        refresh_masked_aes_tables(sbox_ref);
    }

    inline uint32_t get_share_word(uint8_t bank, uint8_t w) const {
        uint8_t p = word_perm[w];
        switch (bank & 3) {
            case 0:  return g_wb_bank0_dram[arena_id][active_slot[0]][p];
            case 1:  return g_wb_bank1_iram[arena_id][active_slot[1]][p];
            case 2:  return bank2_at(active_slot[2], p);
            default: return g_wb_bank3_rtc_slow[arena_id][active_slot[3]][p];
        }
    }

    inline uint8_t get_share_byte(uint8_t bank, uint8_t byte_idx) const {
        uint32_t w = get_share_word(bank, byte_idx >> 2);
        return (uint8_t)((w >> ((byte_idx & 3) * 8)) & 0xFF);
    }

    inline uint8_t get_hw_binding_byte(uint8_t byte_idx) const {
        uint32_t w = compute_silicon_and_code_binding_word(byte_idx >> 2);
        return (uint8_t)((w >> ((byte_idx & 3) * 8)) & 0xFF);
    }

    // ========================================================================
    // MASKED AES-128 KEY SCHEDULE & DYNAMIC RAM S-BOX INITIALIZATION
    // ========================================================================
    void init_masked_aes128_schedule(const uint8_t sbox_ref[256], const uint8_t rcon_ref[11]) {
        for (uint8_t i = 0; i < 16; i++) {
            uint8_t s0 = get_share_byte(0, i) ^ get_share_byte(2, i);
            uint8_t s1 = get_share_byte(1, i) ^ get_share_byte(3, i) ^ get_hw_binding_byte(i);
            uint8_t fresh = (uint8_t)(hw_trng_u32() & 0xFF);
            aes_rk_share0[i] = s0 ^ fresh;
            aes_rk_share1[i] = s1 ^ fresh;
        }

        for (int i = 4; i < 44; i++) {
            uint8_t t0[4], t1[4];
            for (int j = 0; j < 4; j++) {
                t0[j] = aes_rk_share0[(i - 1) * 4 + j];
                t1[j] = aes_rk_share1[(i - 1) * 4 + j];
            }
            if (i % 4 == 0) {
                uint8_t m_in  = (uint8_t)(hw_trng_u32() & 0xFF);
                uint8_t m_out = (uint8_t)(hw_trng_u32() & 0xFF);
                uint8_t temp_msbox[256];
                for (int k = 0; k < 256; k++) {
                    temp_msbox[k ^ m_in] = sbox_ref[k] ^ m_out;
                }
                uint8_t rot_idx[4] = {1, 2, 3, 0};
                uint8_t sub0[4], sub1[4];
                for (int j = 0; j < 4; j++) {
                    uint8_t idx_masked = (t0[rot_idx[j]] ^ m_in) ^ t1[rot_idx[j]];
                    sub0[j] = temp_msbox[idx_masked];
                    sub1[j] = m_out;
                }
                sub0[0] ^= rcon_ref[i / 4];
                for (int j = 0; j < 4; j++) {
                    t0[j] = sub0[j];
                    t1[j] = sub1[j];
                }
            }
            for (int j = 0; j < 4; j++) {
                uint8_t re_mask = (uint8_t)(hw_trng_u32() & 0xFF);
                aes_rk_share0[i * 4 + j] = aes_rk_share0[(i - 4) * 4 + j] ^ t0[j] ^ re_mask;
                aes_rk_share1[i * 4 + j] = aes_rk_share1[(i - 4) * 4 + j] ^ t1[j] ^ re_mask;
            }
        }

        uint32_t sm = hw_trng_u32();
        sbox_mask_in  = (uint8_t)((sm & 0xFF) | 0x01);
        sbox_mask_out = (uint8_t)(((sm >> 8) & 0xFF) | 0x02);
        for (int x = 0; x < 256; x++) {
            masked_sbox[x ^ sbox_mask_in] = sbox_ref[x] ^ sbox_mask_out;
        }
    }

    inline void refresh_masked_aes_tables(const uint8_t sbox_ref[256]) {
        uint32_t* rk0_w = (uint32_t*)aes_rk_share0;
        uint32_t* rk1_w = (uint32_t*)aes_rk_share1;
        uint32_t r = hw_trng_u32();
        for (int w = 0; w < 44; w++) {
            r = (r << 5) ^ (r >> 27) ^ (w * 0x9E3779B9U);
            rk0_w[w] ^= r;
            rk1_w[w] ^= r;
        }

        uint32_t sm = hw_trng_u32();
        sbox_mask_in  = (uint8_t)((sm & 0xFF) | 0x01);
        sbox_mask_out = (uint8_t)(((sm >> 8) & 0xFF) | 0x02);
        for (int x = 0; x < 256; x++) {
            masked_sbox[x ^ sbox_mask_in] = sbox_ref[x] ^ sbox_mask_out;
        }
    }
};

// ============================================================================
// LIGHTWEIGHT 32-BYTE SEED VAULT (ARENAS 3..8, ZERO UNUSED AES S-BOX BLOAT)
// Uses the exact same 4 physical memory banks (DRAM, IRAM alignment-trap,
// SRAM1 DMA, RTC_SLOW) + 60 TRNG honeypot slots + eFuse/IRAM code binding +
// per-extraction TRNG slot-hopping, without allocating 608 B of AES tables.
// ============================================================================
class Esp32SeedVault {
public:
    uint8_t  active_slot[4];
    uint8_t  word_perm[WB_KEY_WORDS];
    uint32_t remask_generation = 0;
    uint32_t tamper_test_delta = 0;
    bool     sealed            = false;
    const uint8_t arena_id;

    explicit Esp32SeedVault(uint8_t arena) : arena_id(arena) {
        Esp32WhiteBoxVault::ensure_bank2_allocated();
        memset(active_slot, 0, sizeof(active_slot));
        for (uint8_t i = 0; i < WB_KEY_WORDS; i++) word_perm[i] = i;
    }

    inline volatile uint32_t& bank2_at(size_t slot, size_t word) const {
        return g_wb_bank2_sram1_heap[(arena_id * WB_ARENA_SLOTS + slot) * WB_KEY_WORDS + word];
    }

    inline uint32_t compute_silicon_and_code_base() const {
        uint32_t efuse_lo = REG_READ(EFUSE_BLK0_RDATA1_REG);
        uint32_t efuse_hi = REG_READ(EFUSE_BLK0_RDATA2_REG);
        uintptr_t fn_addr = ((uintptr_t)&wb_silicon_code_anchor) & ~((uintptr_t)0x3);
        const volatile uint32_t* iram_code_ptr = (const volatile uint32_t*)fn_addr;
        uint32_t code_hash = 0x811C9DC5U;
        for (int i = 0; i < 8; i++) {
            code_hash ^= iram_code_ptr[i];
            code_hash *= 0x01000193U;
        }
        uint32_t anchor_val = wb_silicon_code_anchor(efuse_lo ^ code_hash);
        return efuse_lo ^ (efuse_hi << 7) ^ code_hash ^ anchor_val ^ tamper_test_delta;
    }

    inline uint32_t get_share_word(uint8_t bank, uint8_t w) const {
        uint8_t p = word_perm[w];
        switch (bank & 3) {
            case 0:  return g_wb_bank0_dram[arena_id][active_slot[0]][p];
            case 1:  return g_wb_bank1_iram[arena_id][active_slot[1]][p];
            case 2:  return bank2_at(active_slot[2], p);
            default: return g_wb_bank3_rtc_slow[arena_id][active_slot[3]][p];
        }
    }

    void seal(const uint8_t raw_secret[32]) {
        Esp32WhiteBoxVault::ensure_bank2_allocated();
        tamper_test_delta = 0;
        for (size_t s = 0; s < WB_ARENA_SLOTS; s++) {
            for (size_t w = 0; w < WB_KEY_WORDS; w++) {
                g_wb_bank0_dram[arena_id][s][w]     = Esp32WhiteBoxVault::hw_trng_u32();
                g_wb_bank1_iram[arena_id][s][w]     = Esp32WhiteBoxVault::hw_trng_u32();
                bank2_at(s, w)                      = Esp32WhiteBoxVault::hw_trng_u32();
                g_wb_bank3_rtc_slow[arena_id][s][w] = Esp32WhiteBoxVault::hw_trng_u32();
            }
        }
        uint32_t sr = Esp32WhiteBoxVault::hw_trng_u32();
        for (int b = 0; b < 4; b++) {
            active_slot[b] = (uint8_t)((sr >> (b * 8)) % WB_ARENA_SLOTS);
        }
        for (uint8_t i = 0; i < WB_KEY_WORDS; i++) word_perm[i] = i;
        Esp32WhiteBoxVault::trng_shuffle_8(word_perm);

        uint32_t base_hw = compute_silicon_and_code_base();
        for (uint8_t w = 0; w < WB_KEY_WORDS; w++) {
            uint32_t kw = (uint32_t)raw_secret[w * 4 + 0] |
                          ((uint32_t)raw_secret[w * 4 + 1] << 8) |
                          ((uint32_t)raw_secret[w * 4 + 2] << 16) |
                          ((uint32_t)raw_secret[w * 4 + 3] << 24);
            uint32_t m0 = Esp32WhiteBoxVault::hw_trng_u32();
            uint32_t m1 = Esp32WhiteBoxVault::hw_trng_u32();
            uint32_t m2 = Esp32WhiteBoxVault::hw_trng_u32();
            uint32_t s_hw = Esp32WhiteBoxVault::derive_word_binding(base_hw, w);
            uint32_t m3 = kw ^ m0 ^ m1 ^ m2 ^ s_hw;

            uint8_t p = word_perm[w];
            g_wb_bank0_dram[arena_id][active_slot[0]][p]     = m0;
            g_wb_bank1_iram[arena_id][active_slot[1]][p]     = m1;
            bank2_at(active_slot[2], p)                      = m2;
            g_wb_bank3_rtc_slow[arena_id][active_slot[3]][p] = m3;
        }
        remask_generation++;
        sealed = true;
    }

    void export_seed(uint8_t out[32]) const {
        uint32_t base_hw = compute_silicon_and_code_base();
        for (uint8_t w = 0; w < 8; ++w) {
            uint32_t word = get_share_word(0, w) ^ get_share_word(1, w) ^
                            get_share_word(2, w) ^ get_share_word(3, w) ^
                            Esp32WhiteBoxVault::derive_word_binding(base_hw, w);
            for (int b = 0; b < 4; ++b) out[w * 4 + b] = uint8_t(word >> (8 * b));
        }
    }

    void remask_and_hop() {
        uint32_t r_slot = Esp32WhiteBoxVault::hw_trng_u32();
        uint8_t new_slot[4];
        for (int b = 0; b < 4; b++) {
            uint8_t step = (uint8_t)(((r_slot >> (b * 4)) % (WB_ARENA_SLOTS - 1)) + 1);
            new_slot[b] = (uint8_t)((active_slot[b] + step) & (WB_ARENA_SLOTS - 1));
        }
        uint8_t new_perm[WB_KEY_WORDS] = {0, 1, 2, 3, 4, 5, 6, 7};
        Esp32WhiteBoxVault::trng_shuffle_8(new_perm);

        for (uint8_t w = 0; w < WB_KEY_WORDS; w++) {
            uint8_t old_p = word_perm[w];
            uint8_t new_p = new_perm[w];
            uint32_t d0 = Esp32WhiteBoxVault::hw_trng_u32();
            uint32_t d1 = Esp32WhiteBoxVault::hw_trng_u32();
            uint32_t d2 = Esp32WhiteBoxVault::hw_trng_u32();
            uint32_t d3 = d0 ^ d1 ^ d2;

            g_wb_bank0_dram[arena_id][new_slot[0]][new_p]     = g_wb_bank0_dram[arena_id][active_slot[0]][old_p] ^ d0;
            g_wb_bank1_iram[arena_id][new_slot[1]][new_p]     = g_wb_bank1_iram[arena_id][active_slot[1]][old_p] ^ d1;
            bank2_at(new_slot[2], new_p)                      = bank2_at(active_slot[2], old_p) ^ d2;
            g_wb_bank3_rtc_slow[arena_id][new_slot[3]][new_p] = g_wb_bank3_rtc_slow[arena_id][active_slot[3]][old_p] ^ d3;

            g_wb_bank0_dram[arena_id][active_slot[0]][old_p]     = d1 ^ 0xA5A5A5A5U;
            g_wb_bank1_iram[arena_id][active_slot[1]][old_p]     = d2 ^ 0x5A5A5A5AU;
            bank2_at(active_slot[2], old_p)                      = d0 ^ 0x3C3C3C3CU;
            g_wb_bank3_rtc_slow[arena_id][active_slot[3]][old_p] = d3 ^ 0xC3C3C3C3U;
        }
        for (int b = 0; b < 4; b++) active_slot[b] = new_slot[b];
        memcpy(word_perm, new_perm, sizeof(word_perm));
        remask_generation++;
    }

    bool extract_and_remask(uint8_t out[32]) {
        if (!sealed) return false;
        export_seed(out);
        remask_and_hop();
        return true;
    }

    void clear() {
        for (size_t s = 0; s < WB_ARENA_SLOTS; ++s) {
            for (size_t w = 0; w < WB_KEY_WORDS; ++w) {
                g_wb_bank0_dram[arena_id][s][w]     = 0;
                g_wb_bank1_iram[arena_id][s][w]     = 0;
                bank2_at(s, w)                      = 0;
                g_wb_bank3_rtc_slow[arena_id][s][w] = 0;
            }
        }
        sealed = false;
    }
};

// ============================================================================
// SEED-VAULTED TREEKEM & IDENTITY MANAGER (ARENAS 3..9)
// Protects:
//   - Arena 3    : Long-Term Leaf Ed25519 Signing Seed (32 B)
//   - Arenas 4..7: TreeKEM Direct-Path Private Seeds node_seed[0..3] (N <= 16)
//   - Arena 8    : MLS Epoch init_secret Chain Seed (32 B)
//   - Arena 9    : Long-Term Leaf NIST FIPS 204 ML-DSA-44 Signing Seed xi (32 B)
// ZERO idle plaintext ML-KEM-512 dk (6,528 B) or ML-DSA-44 sk (2,560 B) = 9,088 B eliminated!
// ============================================================================
class Esp32TreeKemVault {
public:
    static constexpr size_t MAX_PATH_LEVELS = 4; // Leaf (0) + up to 3 internal ancestors (N <= 16)

    Esp32SeedVault ed25519_vault;         // Arena 3
    Esp32SeedVault path_seed_vault[4];    // Arenas 4, 5, 6, 7
    Esp32SeedVault init_secret_vault;     // Arena 8
    Esp32SeedVault mldsa_vault;           // Arena 9

    Esp32TreeKemVault()
        : ed25519_vault(3),
          path_seed_vault{Esp32SeedVault(4), Esp32SeedVault(5), Esp32SeedVault(6), Esp32SeedVault(7)},
          init_secret_vault(8),
          mldsa_vault(9) {}

    void seal_ed25519(const uint8_t seed[32]) { ed25519_vault.seal(seed); }
    bool extract_ed25519(uint8_t out[32]) { return ed25519_vault.extract_and_remask(out); }

    void seal_mldsa(const uint8_t seed[32]) { mldsa_vault.seal(seed); }
    bool extract_mldsa(uint8_t out[32]) { return mldsa_vault.extract_and_remask(out); }

    void seal_path_seed(size_t level, const uint8_t seed[32]) {
        if (level < MAX_PATH_LEVELS) path_seed_vault[level].seal(seed);
    }
    void clear_path_seed(size_t level) {
        if (level < MAX_PATH_LEVELS) path_seed_vault[level].clear();
    }
    bool has_path_seed(size_t level) const {
        return level < MAX_PATH_LEVELS && path_seed_vault[level].sealed;
    }
    bool extract_path_seed(size_t level, uint8_t out[32]) {
        if (level >= MAX_PATH_LEVELS) return false;
        return path_seed_vault[level].extract_and_remask(out);
    }

    void seal_init_secret(const uint8_t secret[32]) { init_secret_vault.seal(secret); }
    bool extract_init_secret(uint8_t out[32]) { return init_secret_vault.extract_and_remask(out); }

    uint32_t total_generations() const {
        uint32_t sum = ed25519_vault.remask_generation
                     + init_secret_vault.remask_generation
                     + mldsa_vault.remask_generation;
        for (size_t i = 0; i < MAX_PATH_LEVELS; ++i) sum += path_seed_vault[i].remask_generation;
        return sum;
    }

    void clear_group_state() {
        for (size_t i = 0; i < MAX_PATH_LEVELS; ++i) path_seed_vault[i].clear();
        init_secret_vault.clear();
    }

    void clear_all() {
        ed25519_vault.clear();
        mldsa_vault.clear();
        clear_group_state();
    }
};
