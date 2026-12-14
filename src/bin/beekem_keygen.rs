//! BeeKEM Pre-Flight Mission Roster Provisioning Tool.
//! Generates fresh Ed25519 identity seeds + BeeKEM X25519 leaf seeds for up to 16 UAVs:
//!   - `secrets/beekem_swarm.json` (gitignored, host coordinator / multi-board flash source)
//!   - `esp32_mavlink/include/beekem_mission.local.h` (gitignored, ONLY the target ESP32
//!     leaf's own private seeds + public peer keys — zero peer secrets in flash!)
//!
//! To flash multiple physical ESP32 boards for native ESP-NOW broadcast:
//!   1. Run once without `--from-json` to generate `secrets/beekem_swarm.json` & leaf 0 header.
//!   2. Re-run with `--from-json secrets/beekem_swarm.json --esp32-leaf <1..N-1>` before
//!      flashing each additional ESP32 board!

use clap::Parser;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rand::RngCore;
use sec_mavlink::crypto::beekem::{
    derive_mldsa_from_seed, derive_mlkem_from_seed, derive_x25519_from_seed, hex_decode,
    hex_encode, BeeKemProvisioningConfig, MAX_LEAVES,
};
use std::fmt::Write as FmtWrite;
use std::fs;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "beekem_keygen")]
struct Args {
    #[arg(long, default_value_t = 0xBEE1)]
    group_id: u16,
    #[arg(long, default_value_t = 16)]
    max_leaves: usize,
    #[arg(long, default_value_t = 3)]
    esp32_leaf: usize,
    /// Optional existing swarm JSON to reuse keys when flashing board #0, #1, #2, #3...
    #[arg(long)]
    from_json: Option<PathBuf>,
    #[arg(long, default_value = "secrets/beekem_swarm.json")]
    out_json: PathBuf,
    #[arg(long, default_value = "esp32_mavlink/include/beekem_mission.local.h")]
    out_header: PathBuf,
}

fn fmt_c_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 6);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push_str(", ");
        }
        let _ = write!(s, "0x{:02X}", b);
    }
    s
}

fn main() {
    let args = Args::parse();
    assert!(args.max_leaves == 2 || args.max_leaves == 4 || args.max_leaves == 8 || args.max_leaves == 16);
    assert!(args.esp32_leaf < args.max_leaves && args.max_leaves <= MAX_LEAVES);

    let cfg = if let Some(ref existing) = args.from_json {
        let mut loaded: BeeKemProvisioningConfig =
            serde_json::from_str(&fs::read_to_string(existing).expect("Read existing JSON"))
                .expect("Parse swarm JSON");
        loaded.esp32_leaf_idx = args.esp32_leaf;
        loaded
    } else {
        let mut init_secret = [0u8; 32];
        OsRng.fill_bytes(&mut init_secret);
        let mut ed_seeds_hex = Vec::with_capacity(args.max_leaves);
        let mut leaf_seeds_hex = Vec::with_capacity(args.max_leaves);
        for _ in 0..args.max_leaves {
            let mut es = [0u8; 32];
            let mut ls = [0u8; 32];
            OsRng.fill_bytes(&mut es);
            OsRng.fill_bytes(&mut ls);
            ed_seeds_hex.push(hex_encode(&es));
            leaf_seeds_hex.push(hex_encode(&ls));
        }
        let c = BeeKemProvisioningConfig {
            group_id: args.group_id,
            max_leaves: args.max_leaves,
            esp32_leaf_idx: args.esp32_leaf,
            initial_group_secret_hex: hex_encode(&init_secret),
            member_ed25519_seeds_hex: ed_seeds_hex,
            member_leaf_seeds_hex: leaf_seeds_hex,
        };
        if let Some(parent) = args.out_json.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&args.out_json, serde_json::to_string_pretty(&c).unwrap()).unwrap();
        c
    };

    let init_secret = hex_decode(&cfg.initial_group_secret_hex).unwrap();
    let my_ed_seed = hex_decode(&cfg.member_ed25519_seeds_hex[cfg.esp32_leaf_idx]).unwrap();
    let my_leaf_seed = hex_decode(&cfg.member_leaf_seeds_hex[cfg.esp32_leaf_idx]).unwrap();

    let mut ed_pks = Vec::with_capacity(cfg.max_leaves);
    let mut x_pks = Vec::with_capacity(cfg.max_leaves);
    let mut mlkem_eks = Vec::with_capacity(cfg.max_leaves);
    let mut mldsa_pks = Vec::with_capacity(cfg.max_leaves);
    for i in 0..cfg.max_leaves {
        let es_v = hex_decode(&cfg.member_ed25519_seeds_hex[i]).unwrap();
        let ls_v = hex_decode(&cfg.member_leaf_seeds_hex[i]).unwrap();
        let mut es = [0u8; 32];
        let mut ls = [0u8; 32];
        es.copy_from_slice(&es_v);
        ls.copy_from_slice(&ls_v);
        let sk = SigningKey::from_bytes(&es);
        ed_pks.push(sk.verifying_key().to_bytes());
        let (_, xpk) = derive_x25519_from_seed(&ls);
        x_pks.push(xpk);
        mlkem_eks.push(*derive_mlkem_from_seed(&ls).encapsulation_key().as_bytes());
        mldsa_pks.push(*derive_mldsa_from_seed(&es).verifying_key().as_bytes());
    }

    let mut hdr = String::new();
    let _ = writeln!(hdr, "#pragma once");
    let _ = writeln!(hdr, "// Auto-generated local BeeKEM mission provisioning header (GITIGNORED).");
    let _ = writeln!(hdr, "// Contains ONLY this ESP32 leaf's own private seeds + public peer keys (Classical + ML-KEM-512).");
    let _ = writeln!(hdr, "#include <stdint.h>\n");
    let _ = writeln!(hdr, "#define BEEKEM_PROVISIONED 1");
    let _ = writeln!(hdr, "#define BEEKEM_PROVISIONED_GROUP_ID 0x{:04X}u", cfg.group_id);
    let _ = writeln!(hdr, "#define BEEKEM_PROVISIONED_MAX_LEAVES {}u", cfg.max_leaves);
    let _ = writeln!(hdr, "#define BEEKEM_PROVISIONED_ESP32_LEAF {}u\n", cfg.esp32_leaf_idx);

    let _ = writeln!(hdr, "static const uint8_t BEEKEM_MY_ED25519_SEED[32] = {{ {} }};", fmt_c_bytes(&my_ed_seed));
    let _ = writeln!(hdr, "static const uint8_t BEEKEM_MY_LEAF_SEED[32] = {{ {} }};", fmt_c_bytes(&my_leaf_seed));
    let _ = writeln!(hdr, "static const uint8_t BEEKEM_INITIAL_GROUP_SECRET[32] = {{ {} }};\n", fmt_c_bytes(&init_secret));

    let _ = writeln!(hdr, "static const uint8_t BEEKEM_ROSTER_ED25519_PKS[{}][32] = {{", cfg.max_leaves);
    for pk in &ed_pks {
        let _ = writeln!(hdr, "    {{ {} }},", fmt_c_bytes(pk));
    }
    let _ = writeln!(hdr, "}};\n");

    let _ = writeln!(hdr, "static const uint8_t BEEKEM_ROSTER_X25519_PKS[{}][32] = {{", cfg.max_leaves);
    for pk in &x_pks {
        let _ = writeln!(hdr, "    {{ {} }},", fmt_c_bytes(pk));
    }
    let _ = writeln!(hdr, "}};\n");

    let _ = writeln!(hdr, "// Stored in Flash DROM (0 B DRAM!) for instant PQ-Hybrid boot initialization:");
    let _ = writeln!(hdr, "static const uint8_t BEEKEM_ROSTER_MLKEM_EKS[{}][800] = {{", cfg.max_leaves);
    for ek in &mlkem_eks {
        let _ = writeln!(hdr, "    {{ {} }},", fmt_c_bytes(ek));
    }
    let _ = writeln!(hdr, "}};\n");

    let _ = writeln!(hdr, "// Stored in Flash DROM (0 B DRAM!) for Risk-Adaptive Dual-Tier ML-DSA-44 verification:");
    let _ = writeln!(hdr, "static const uint8_t BEEKEM_ROSTER_MLDSA_PKS[{}][1312] = {{", cfg.max_leaves);
    for pk in &mldsa_pks {
        let _ = writeln!(hdr, "    {{ {} }},", fmt_c_bytes(pk));
    }
    let _ = writeln!(hdr, "}};");

    if let Some(parent) = args.out_header.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&args.out_header, hdr).unwrap();
    println!(
        "[OK] Provisioned BeeKEM swarm (GID=0x{:04X}, MaxLeaves={}, ESP32 Leaf=#{})",
        cfg.group_id, cfg.max_leaves, cfg.esp32_leaf_idx
    );
    println!("  - Host JSON   : {}", args.out_json.display());
    println!("  - ESP32 Header: {}", args.out_header.display());
}
