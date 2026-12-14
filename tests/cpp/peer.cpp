#include <iostream>
#include <string>
#include <vector>
#include <cassert>
#include <cstdlib>
#include <RNG.h>
#include "beekem_esp32.h"
#include "sec_mavlink_esp32.h"

RNGClass RNG;
RNGClass::RNGClass() {}
RNGClass::~RNGClass() {}
void RNGClass::rand(uint8_t*, size_t) { std::abort(); }

std::vector<uint8_t> unhex(const std::string& s) {
    assert(s.size() % 2 == 0);
    std::vector<uint8_t> b;
    for (size_t i = 0; i < s.size(); i += 2) {
        b.push_back(uint8_t(std::stoul(s.substr(i, 2), nullptr, 16)));
    }
    return b;
}

void hex(const uint8_t* b, size_t n) {
    const char* h = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) std::cout << h[b[i] >> 4] << h[b[i] & 15];
}

int main() {
    BeeKem::BeeKemLeaf leaf;
    BeeKem::Reassembler reasm;
    SmepEngine l2_engine;
    uint32_t now_ms = 0;
    std::string cmd, data;

    while (std::cin >> cmd) {
        std::cin >> data;
        auto bytes = unhex(data);

        if (cmd == "BK_INIT") {
            // [gid_hi, gid_lo, n_leaves, my_leaf, mode, cipher]
            assert(bytes.size() == 6);
            uint16_t gid = (uint16_t(bytes[0]) << 8) | bytes[1];
            size_t n_leaves = bytes[2];
            size_t my_leaf  = bytes[3];
            BeeKem::Mode m  = BeeKem::Mode(bytes[4]);
            SmepCipherSuite suite = SmepCipherSuite(bytes[5]);

            uint8_t ed_seeds[BeeKem::MAX_LEAVES][32] = {};
            uint8_t ed_pks[BeeKem::MAX_LEAVES][32] = {};
            uint8_t leaf_seeds[BeeKem::MAX_LEAVES][32] = {};
            uint8_t x_pks[BeeKem::MAX_LEAVES][32] = {};
            static uint8_t pq_eks_drom[BeeKem::MAX_LEAVES][MlKem512::EK_BYTES] = {};
            for (size_t i = 0; i < n_leaves; ++i) {
                ed_seeds[i][0]   = uint8_t(0x10 + i);
                ed_seeds[i][31]  = uint8_t(0xA0 + i);
                leaf_seeds[i][0] = uint8_t(0x40 + i);
                leaf_seeds[i][31] = uint8_t(0xD0 + i);
                Ed25519::derivePublicKey(ed_pks[i], ed_seeds[i]);
                uint8_t sk_u[32];
                BeeKem::derive_x25519_from_seed(leaf_seeds[i], sk_u, x_pks[i]);
                if (m == BeeKem::MODE_PQ_HYBRID) {
                    bool ek_ok = BeeKem::derive_mlkem_ek_from_seed(leaf_seeds[i], pq_eks_drom[i]);
                    assert(ek_ok);
                }
            }
            uint8_t init_sec[32];
            memset(init_sec, 0x77, 32);

            bool ok = leaf.init_from_public_roster(
                gid, n_leaves, my_leaf, m, suite,
                ed_seeds[my_leaf], leaf_seeds[my_leaf], ed_pks, x_pks, init_sec,
                (m == BeeKem::MODE_PQ_HYBRID) ? pq_eks_drom : nullptr
            );
            reasm.reset();
            if (ok) {
                hex(leaf.cached_tree_hash, 32);
            } else {
                std::cout << "ERR";
            }
        } else if (cmd == "BK_MEM") {
            // Prints: <active_tree_ram_bytes> <active_pq_ek_bytes> <sizeof_BeeKemLeaf>
            std::cout << leaf.active_tree_ram_bytes() << " "
                      << leaf.active_pq_ek_bytes() << " "
                      << sizeof(BeeKem::BeeKemLeaf);
        } else if (cmd == "BK_STATE") {
            // Prints: <in_group> <num_heads> <conflicted> <lamport> <revoked_mask> <vault_gen> <tree_hash_hex>
            std::cout << (leaf.in_group ? 1 : 0) << " "
                      << (unsigned)leaf.num_heads << " "
                      << (leaf.root_is_conflicted() ? 1 : 0) << " "
                      << leaf.lamport << " "
                      << leaf.revoked_mask << " "
                      << leaf.total_vault_generations() << " ";
            hex(leaf.cached_tree_hash, 32);
        } else if (cmd == "BK_OP_CHUNK") {
            now_ms += 5;
            size_t full_len = 0;
            const uint8_t* full = nullptr;
            if (bytes.size() >= 2 && bytes[0] == 'S' && bytes[1] == 'C') {
                full = reasm.feed_chunk(bytes.data(), bytes.size(), now_ms, &full_len);
                if (!full) {
                    std::cout << "MORE" << std::endl;
                    continue;
                }
            } else {
                full = bytes.data();
                full_len = bytes.size();
            }
            uint8_t oid[BeeKem::OP_ID_LEN] = {};
            BeeKem::ApplyStatus st = leaf.process_op(full, full_len, oid);
            if (st == BeeKem::APPLY_OK_DECRYPTED) {
                std::cout << "DECRYPTED ";
                hex(leaf.cached_tree_hash, 32);
            } else if (st == BeeKem::APPLY_OK_NO_KEY) {
                std::cout << "NO_KEY ";
                hex(leaf.cached_tree_hash, 32);
            } else if (st == BeeKem::APPLY_DUPLICATE) {
                std::cout << "DUP";
            } else if (st == BeeKem::APPLY_MISSING_PARENTS) {
                std::cout << "MISSING ";
                hex(leaf.last_missing_parents[0], BeeKem::OP_ID_LEN);
            } else if (st == BeeKem::APPLY_REVOKED_SELF) {
                std::cout << "REVOKED_SELF";
            } else {
                std::cout << "ERR";
            }
        } else if (cmd == "BK_CREATE_UPDATE") {
            // [abs_hi, abs_lo, rev_hi, rev_lo, rand_seed[32]]
            assert(bytes.size() == 36);
            uint16_t abs_m = (uint16_t(bytes[0]) << 8) | bytes[1];
            uint16_t rev_m = (uint16_t(bytes[2]) << 8) | bytes[3];
            std::vector<uint8_t> out(BeeKem::MAX_OP_BYTES);
            size_t n = leaf.create_update(abs_m, rev_m, bytes.data() + 4, out.data(), out.size());
            if (n > 0) hex(out.data(), n);
            else std::cout << "ERR";
        } else if (cmd == "BK_BEACON") {
            assert(bytes.size() == 2);
            uint16_t act = (uint16_t(bytes[0]) << 8) | bytes[1];
            uint8_t pkt[250];
            size_t n = leaf.create_beacon(act, pkt);
            if (n > 0) hex(pkt, n);
            else std::cout << "ERR";
        } else if (cmd == "BK_TX") {
            uint8_t wire[300];
            size_t n = leaf.encrypt_group_mavlink(
                uint8_t(100 + leaf.leaf_idx), 1, 0, bytes.data(), bytes.size(), wire
            );
            if (n > 0) hex(wire, n);
            else std::cout << "ERR";
        } else if (cmd == "BK_RX") {
            uint8_t sender = 0, kid[4] = {}, sys = 0, comp = 0, out_pl[255] = {};
            uint64_t cnt = 0; uint32_t mid = 0; size_t plen = 0;
            auto code = leaf.decrypt_group_mavlink(
                bytes.data(), bytes.size(), &sender, kid, &sys, &comp, &cnt, &mid, out_pl, &plen
            );
            if (code == BeeKem::DEC_OK) {
                std::cout << "OK " << (unsigned)sender << " ";
                hex(out_pl, plen);
            } else if (code == BeeKem::DEC_UNKNOWN_KEY) {
                std::cout << "UNKNOWN_KEY";
            } else {
                std::cout << "REJECT";
            }
        } else if (cmd == "L2_INSTALL") {
            assert(bytes.size() == 69);
            uint32_t salt = (uint32_t(bytes[64]) << 24) | (uint32_t(bytes[65]) << 16) |
                            (uint32_t(bytes[66]) << 8) | bytes[67];
            l2_engine.install_session(bytes.data() + 32, bytes.data(), 42, salt,
                                      bytes[68] ? SMEP_CIPHER_CHACHA20_POLY1305 : SMEP_CIPHER_AES_128_GCM);
            std::cout << "OK";
        } else if (cmd == "L2_RX") {
            uint8_t out_pt[255];
            size_t out_len = 0; uint16_t sid = 0; uint64_t ctr = 0;
            if (l2_engine.unwrap_l2_l3_frame(bytes.data(), bytes.size(), 14, &sid, &ctr, out_pt, &out_len)) {
                hex(out_pt, out_len);
            } else {
                std::cout << "REJECT";
            }
        } else {
            std::cout << "UNKNOWN";
        }
        std::cout << std::endl;
    }
    return 0;
}
