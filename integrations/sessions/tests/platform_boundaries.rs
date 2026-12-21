use capgate_protocol::EnforcementMode;
use capgate_session::platform::{PlatformPrerequisiteError, SessionPlatformReport};

#[test]
fn enforced_mode_fails_closed_on_non_linux_or_missing_fuse_without_fallback() {
    assert_eq!(
        SessionPlatformReport::probe_with_inputs("macos", EnforcementMode::Enforced, false, true),
        Err(PlatformPrerequisiteError::UnsupportedOsForEnforced { os: "macos" })
    );
    assert_eq!(
        SessionPlatformReport::probe_with_inputs("linux", EnforcementMode::Enforced, false, true),
        Err(PlatformPrerequisiteError::MissingFuseDevice)
    );
    assert_eq!(
        SessionPlatformReport::probe_with_inputs(
            "linux",
            EnforcementMode::Cooperative,
            true,
            false
        ),
        Err(PlatformPrerequisiteError::RunningAsRoot)
    );

    let coop = SessionPlatformReport::probe_with_inputs(
        "macos",
        EnforcementMode::Cooperative,
        false,
        true,
    )
    .unwrap();
    assert!(!coop.complete_os_mediation());
    assert!(!coop.enforced_supported());

    let linux_enf =
        SessionPlatformReport::probe_with_inputs("linux", EnforcementMode::Enforced, true, true)
            .unwrap();
    assert!(linux_enf.complete_os_mediation());
    assert!(linux_enf.enforced_supported());
}
