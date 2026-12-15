//! E20-S3's dependency rules (B14, B16; the brief's ruling (7)), read from
//! the manifests so a plain `cargo test` keeps them: larsal-web names only
//! larsal-core (LD-866), larsal-crypto, larsal-model, larsal-format and
//! larsal-proto, and of the
//! workspace's crates only larsal-crypto names the random crate (getrandom),
//! so `larsal_crypto::random` stays the only door. `cargo tree` shows the same
//! for the wasm target (the story's proof).

use std::path::Path;

fn manifest(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("Cargo.toml")).unwrap()
}

#[test]
fn e20_s3_b16_only_larsal_crypto_names_the_random_crate() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut naming = Vec::new();
    for entry in std::fs::read_dir(crates).unwrap() {
        let dir = entry.unwrap().path();
        if dir.join("Cargo.toml").is_file() && manifest(&dir).contains("getrandom") {
            naming.push(dir.file_name().unwrap().to_string_lossy().into_owned());
        }
    }
    naming.sort();
    assert_eq!(naming, ["larsal-crypto"]);
}

#[test]
fn e20_s3_b14_larsal_web_names_five_crates() {
    let text = manifest(Path::new(env!("CARGO_MANIFEST_DIR")));
    let deps: Vec<&str> = text
        .split("\n[dependencies]\n")
        .nth(1)
        .unwrap()
        .lines()
        .take_while(|l| !l.starts_with('['))
        .filter_map(|l| l.split_once('=').map(|(name, _)| name.trim()))
        .collect();
    assert_eq!(
        deps,
        [
            "larsal-core",
            "larsal-crypto",
            "larsal-model",
            "larsal-format",
            "larsal-proto"
        ]
    );
    // No other dependency table: no build, dev or per-target one.
    let tables: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with('[') && l.contains("dependencies"))
        .collect();
    assert_eq!(tables, ["[dependencies]"]);
}
