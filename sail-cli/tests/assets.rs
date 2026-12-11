//! The profile prepared by global options is the one whose assets are listed.
use std::process::Command;

mod common;
use common::TempDir;

const RULES: &str = "[Rule]\nIP-ASN,64512,DIRECT\nFINAL,DIRECT\n";

fn assert_lists_asn(dir: &TempDir, args: &[&str]) {
    let output = Command::new(env!("CARGO_BIN_EXE_sail"))
        .current_dir(&dir.0)
        .args(["--cache-dir", "."])
        .args(args)
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "{stdout} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("asn.mmdb"), "{stdout}");
}

#[test]
fn include_prefetch_and_assets_read_the_same_profile() {
    let dir = TempDir::new();
    std::fs::write(dir.0.join("selected.conf"), RULES).unwrap();
    assert_lists_asn(&dir, &["--fetch-includes", "assets", "selected.conf"]);
    assert_lists_asn(
        &dir,
        &[
            "-c",
            "unused.json",
            "--fetch-includes",
            "assets",
            "selected.conf",
        ],
    );
    assert_lists_asn(&dir, &["-c", "selected.conf", "--fetch-includes", "assets"]);
}

#[test]
fn managed_preparation_uses_the_profile_named_by_assets() {
    let dir = TempDir::new();
    let url = "https://example.invalid/profile";
    std::fs::write(
        dir.0.join("selected.conf"),
        format!("#!MANAGED-CONFIG {url}\n{RULES}"),
    )
    .unwrap();
    let updated = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let state = serde_json::json!({ "url": url, "updated": updated });
    std::fs::write(dir.0.join("managed-config.json"), state.to_string()).unwrap();
    assert_lists_asn(
        &dir,
        &[
            "-c",
            "unused.json",
            "--managed-update",
            "assets",
            "selected.conf",
        ],
    );
}
