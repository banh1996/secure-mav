//! Offline Mission-Briefing Swarm Provisioning Tool for SW-MLS (up to 16 UAVs).
//! Generates:
//!   - Host Coordinator config JSON (secrets/sw_mls_swarm.json)
//!   - Embedded ESP32 C++ mission header (esp32_mavlink/include/sw_mls_mission.local.h)
//!     containing STRICTLY PUBLIC keys for all 16 peer leaves and ONLY the ESP32's own private seeds.
//! Both files are gitignored; private seeds are sealed into ESP32's 9-Arena KeyVault at boot.

use clap::Parser;
use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use sec_mavlink::crypto::ml_dsa::MlDsaSigningKey;
use sec_mavlink::crypto::sw_mls::{
    derive_mldsa_seed, derive_node_keys, hex_encode, SwMlsMode, SwarmProvisioningConfig, MAX_LEAVES,
};
use std::fs;
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "Generate SW-MLS mission-briefing roster for Rust Coordinator and ESP32 UAV Leaf")]
struct Args {
    #[arg(long, default_value = "secrets/sw_mls_swarm.json")]
    host_out: PathBuf,
    #[arg(long, default_value = "esp32_mavlink/include/sw_mls_mission.local.h")]
    esp32_out: PathBuf,
    #[arg(long, default_value_t = 0x4201)]
    group_id: u16,
    #[arg(long, default_value_t = 8)]
    num_leaves: u8,
    #[arg(long, default_value_t = 3)]
    window_w: u8,
    #[arg(long, default_value_t = 3)]
    esp32_leaf: u8,
    #[arg(long, default_value = "pq-hybrid")]
    mode: String,
    #[arg(long, default_value = "chacha20")]
    cipher: String,
}

fn fmt_c_array(bytes: &[u8]) -> String {
    let items: Vec<String> = bytes.iter().map(|b| format!("0x{:02X}", b)).collect();
    format!("{{ {} }}", items.join(", "))
}

fn main() {
    let args = Args::parse();
    assert!(matches!(args.num_leaves, 2 | 4 | 8 | 16));
    assert!(args.esp32_leaf < args.num_leaves);

    let mut ed_seeds = Vec::with_capacity(MAX_LEAVES);
    let mut ed_pks = Vec::with_capacity(MAX_LEAVES);
    let mut mldsa_seeds = Vec::with_capacity(MAX_LEAVES);
    let mut mldsa_pks = Vec::with_capacity(MAX_LEAVES);
    let mut leaf_seeds = Vec::with_capacity(MAX_LEAVES);
    let mut leaf_x_pks = Vec::with_capacity(MAX_LEAVES);
    let mut leaf_ml_eks = Vec::with_capacity(MAX_LEAVES);

    for _ in 0..MAX_LEAVES {
        let mut es = [0u8; 32];
        let mut ls = [0u8; 32];
        OsRng.fill_bytes(&mut es);
        OsRng.fill_bytes(&mut ls);
        let sk = SigningKey::from_bytes(&es);
        ed_pks.push(sk.verifying_key().to_bytes());
        let ms = derive_mldsa_seed(&es);
        let msk = MlDsaSigningKey::from_seed(&ms);
        mldsa_pks.push(msk.verifying_key().as_bytes().to_vec());
        mldsa_seeds.push(ms);
        let (_, xpk, mlkp) = derive_node_keys(&ls, SwMlsMode::PqHybrid);
        leaf_x_pks.push(xpk);
        leaf_ml_eks.push(mlkp.unwrap().encapsulation_key().as_bytes().to_vec());
        ed_seeds.push(es);
        leaf_seeds.push(ls);
    }

    let mut init_group_secret = [0u8; 32];
    OsRng.fill_bytes(&mut init_group_secret);

    let cfg = SwarmProvisioningConfig {
        group_id: args.group_id,
        num_leaves: args.num_leaves,
        window_w: args.window_w,
        mode: args.mode.clone(),
        cipher: args.cipher.clone(),
        esp32_leaf_idx: args.esp32_leaf,
        initial_group_secret_hex: hex_encode(&init_group_secret),
        leader_ed25519_seed_hex: hex_encode(&ed_seeds[0]),
        member_ed25519_seeds_hex: ed_seeds.iter().map(|s| hex_encode(s)).collect(),
        member_leaf_seeds_hex: leaf_seeds.iter().map(|s| hex_encode(s)).collect(),
    };

    if let Some(p) = args.host_out.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(&args.host_out, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

    let mut hdr = String::new();
    hdr.push_str("#pragma once\n");
    hdr.push_str("// Auto-generated SW-MLS Mission-Briefing Roster (GITIGNORED — DO NOT COMMIT).\n");
    hdr.push_str("// Contains ONLY this ESP32 leaf's private seeds + strictly PUBLIC keys for peers.\n");
    hdr.push_str("#include <stdint.h>\n\n");
    hdr.push_str(&format!("static const uint16_t SWMLS_PROVISIONED_GROUP_ID   = 0x{:04X};\n", args.group_id));
    hdr.push_str(&format!("static const uint8_t  SWMLS_PROVISIONED_ESP32_LEAF = {};\n", args.esp32_leaf));
    hdr.push_str(&format!("static const uint8_t  SWMLS_INIT_GROUP_SECRET[32]  = {};\n\n", fmt_c_array(&init_group_secret)));
    hdr.push_str(&format!("static const uint8_t  SWMLS_MY_ED25519_SEED[32]    = {};\n", fmt_c_array(&ed_seeds[args.esp32_leaf as usize])));
    hdr.push_str(&format!("static const uint8_t  SWMLS_MY_MLDSA_SEED[32]      = {};\n", fmt_c_array(&mldsa_seeds[args.esp32_leaf as usize])));
    hdr.push_str(&format!("static const uint8_t  SWMLS_MY_LEAF_SEED[32]       = {};\n\n", fmt_c_array(&leaf_seeds[args.esp32_leaf as usize])));

    hdr.push_str("static const uint8_t SWMLS_ROSTER_ED25519_PKS[16][32] = {\n");
    for pk in &ed_pks {
        hdr.push_str(&format!("    {},\n", fmt_c_array(pk)));
    }
    hdr.push_str("};\n\n");

    hdr.push_str("static const uint8_t SWMLS_ROSTER_MLDSA_PKS[16][1312] = {\n");
    for pk in &mldsa_pks {
        hdr.push_str(&format!("    {},\n", fmt_c_array(pk)));
    }
    hdr.push_str("};\n\n");

    hdr.push_str("static const uint8_t SWMLS_ROSTER_X25519_PKS[16][32] = {\n");
    for pk in &leaf_x_pks {
        hdr.push_str(&format!("    {},\n", fmt_c_array(pk)));
    }
    hdr.push_str("};\n\n");

    hdr.push_str("static const uint8_t SWMLS_ROSTER_MLKEM_EKS[16][800] = {\n");
    for ek in &leaf_ml_eks {
        hdr.push_str(&format!("    {},\n", fmt_c_array(ek)));
    }
    hdr.push_str("};\n");

    if let Some(p) = args.esp32_out.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(&args.esp32_out, hdr).unwrap();
    println!(
        "[OK] Provisioned SW-MLS swarm (N={}, W={}, ESP32 leaf #{}, mode={}) -> {} & {}",
        args.num_leaves,
        args.window_w,
        args.esp32_leaf,
        args.mode,
        args.host_out.display(),
        args.esp32_out.display()
    );
}
