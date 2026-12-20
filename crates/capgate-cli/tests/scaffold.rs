//! Replace each scaffold expectation with real negative coverage as commands land.
use std::process::Command;

#[test]
fn unavailable_commands_cannot_signal_success() {
    for args in [
        &["verify-receipt", "missing.jsonl"][..],
        &["mcp-proxy"],
        &["gateway"],
        &["grant"],
        &["attenuate"],
        &["revoke"],
        &["keygen"],
        &["unknown"],
        &[],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_capgate"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty());
    }
}
