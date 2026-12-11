//! Exit status of the CLI's outbound connectivity check.

use std::process::{Command, Stdio};

// The test helper uses a 64-bit counter on the machines that run CLI tests.
#[allow(clippy::disallowed_types)]
mod common;

#[test]
fn both_probes_failing_sets_an_unsuccessful_exit_status() {
    let dir = common::TempDir::new();
    let config = dir.0.join("config.json");
    std::fs::write(
        &config,
        r#"{"outbounds":[{"type":"block","tag":"offline"}]}"#,
    )
    .unwrap();
    let output = common::spawn(
        Command::new(env!("CARGO_BIN_EXE_sail"))
            .arg("-c")
            .arg(config)
            .args(["-t", "offline"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )
    .wait_with_output()
    .unwrap();

    let report = String::from_utf8(output.stdout).unwrap();
    assert!(report.contains("TCP failed:"), "{report}");
    assert!(report.contains("UDP failed:"), "{report}");
    assert_eq!(output.status.code(), Some(1));
}
