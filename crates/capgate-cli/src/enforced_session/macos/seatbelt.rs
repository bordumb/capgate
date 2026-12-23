//! Pure macOS Seatbelt (`sandbox-exec`) default-deny profile builder (`Spec 0033 §3.2`).
//!
//! Kept OS-independent so profile generation, escaping, and negative controls compile and run on
//! both macOS and Linux.

use std::path::{Path, PathBuf};

/// Inputs needed to render one default-deny macOS Seatbelt session profile.
pub(crate) struct SeatbeltProfileParams<'a> {
    pub mount_dir: &'a Path,
    pub scratch_dir: &'a Path,
    pub read_only_mount: bool,
    pub program_dirs: &'a [PathBuf],
    pub outbound_loopback_port: Option<u16>,
}

const SYSTEM_READ_SUBPATHS: [&str; 12] = [
    "/System",
    "/usr",
    "/usr/local",
    "/bin",
    "/sbin",
    "/Library",
    "/opt/homebrew",
    "/Applications/Xcode.app",
    "/Applications/Xcode-beta.app",
    "/private/etc",
    "/private/var/db",
    "/dev",
];

const SYSTEM_EXEC_SUBPATHS: [&str; 9] = [
    "/System",
    "/usr",
    "/usr/local",
    "/bin",
    "/sbin",
    "/Library",
    "/opt/homebrew",
    "/Applications/Xcode.app",
    "/Applications/Xcode-beta.app",
];

/// Render a strict `(deny default)` Seatbelt `.sb` profile confining the session command to
/// `mount_dir`, `scratch_dir`, system runtimes, owner-approved `program_dirs`, and at most one
/// designated local loopback TCP port when an outbound channel is granted.
pub(crate) fn build_seatbelt_profile(p: &SeatbeltProfileParams<'_>) -> Result<String, String> {
    let mount = escape_sb_path(p.mount_dir, "mount_dir")?;
    let scratch = escape_sb_path(p.scratch_dir, "scratch_dir")?;
    let mut programs = Vec::with_capacity(p.program_dirs.len());
    for dir in p.program_dirs {
        programs.push(escape_sb_path(dir, "program_dir")?);
    }

    let mut out = String::with_capacity(2048);
    out.push_str("(version 1)\n(deny default)\n");
    out.push_str("(allow process-fork)\n");
    out.push_str("(allow process-info* (target same-sandbox))\n");
    out.push_str("(allow signal (target same-sandbox))\n");
    out.push_str("(allow sysctl-read)\n");
    out.push_str("(allow mach-lookup)\n");
    append_mach_deny_rules(&mut out);
    out.push_str("(allow ipc-posix-shm*)\n");
    out.push_str("(allow file-read-metadata)\n");
    out.push_str("(allow file-map-executable)\n");
    append_exec_rules(&mut out, &mount, &scratch, &programs);
    append_read_rules(&mut out, &mount, &scratch, &programs);
    append_write_rules(&mut out, &mount, &scratch, p.read_only_mount);
    out.push_str("(deny file-link)\n");
    if let Some(port) = p.outbound_loopback_port {
        out.push_str(&format!(
            "(allow network-outbound (remote ip \"localhost:{port}\"))\n"
        ));
    }
    Ok(out)
}

fn append_mach_deny_rules(out: &mut String) {
    out.push_str(
        "(deny mach-lookup\n\
  (global-name-prefix \"com.apple.pasteboard\")\n\
  (global-name \"com.apple.SecurityServer\")\n\
  (global-name-prefix \"com.apple.securityd\")\n\
  (global-name \"com.apple.lsd.open\")\n\
  (global-name \"com.apple.lsd.modifydb\")\n\
  (global-name \"com.apple.coreservices.launchservicesd\")\n\
  (global-name-prefix \"com.apple.coreservices.appleevents\")\n\
  (global-name-prefix \"com.apple.distributed_notifications\")\n\
  (global-name-prefix \"com.apple.usernoted\")\n\
  (global-name-prefix \"com.apple.UNCUserNotification\")\n\
  (global-name-prefix \"com.apple.DiskArbitration\")\n\
  (global-name-prefix \"com.apple.ScreenSharing\")\n\
  (global-name-prefix \"com.apple.accessibility\")\n\
  (global-name-prefix \"com.apple.windowserver\")\n\
)\n",
    );
}

fn append_exec_rules(out: &mut String, mount: &str, scratch: &str, programs: &[String]) {
    out.push_str("(allow process-exec\n");
    for sys in SYSTEM_EXEC_SUBPATHS {
        out.push_str(&format!("  (subpath \"{sys}\")\n"));
    }
    out.push_str(&format!("  (subpath \"{scratch}\")\n"));
    for dir in programs {
        out.push_str(&format!("  (subpath \"{dir}\")\n"));
    }
    out.push_str(")\n");
    // Match Linux `noexec` workspace mount: never execute binaries directly inside the mount.
    out.push_str(&format!("(deny process-exec (subpath \"{mount}\"))\n"));
}

fn append_read_rules(out: &mut String, mount: &str, scratch: &str, programs: &[String]) {
    out.push_str("(allow file-read*\n  (literal \"/\")\n");
    for sys in SYSTEM_READ_SUBPATHS {
        out.push_str(&format!("  (subpath \"{sys}\")\n"));
    }
    out.push_str("  (regex #\"^/private/var/folders/[^/]+/[^/]+/T/xcrun_db$\")\n");
    out.push_str(&format!("  (subpath \"{mount}\")\n"));
    out.push_str(&format!("  (subpath \"{scratch}\")\n"));
    for dir in programs {
        out.push_str(&format!("  (subpath \"{dir}\")\n"));
    }
    out.push_str(")\n");
}

fn append_write_rules(out: &mut String, mount: &str, scratch: &str, read_only_mount: bool) {
    out.push_str("(allow file-write*\n");
    out.push_str(&format!("  (subpath \"{scratch}\")\n"));
    if !read_only_mount {
        out.push_str(&format!("  (subpath \"{mount}\")\n"));
    }
    out.push_str("  (literal \"/dev/null\")\n");
    out.push_str("  (literal \"/dev/tty\")\n");
    out.push_str("  (literal \"/dev/dtracehelper\")\n");
    out.push_str(")\n");
}

fn escape_sb_path(path: &Path, label: &str) -> Result<String, String> {
    let raw = path
        .to_str()
        .ok_or_else(|| format!("macOS Seatbelt {label} must be valid UTF-8"))?;
    if !raw.starts_with('/') {
        return Err(format!("macOS Seatbelt {label} must be absolute: '{raw}'"));
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!(
            "macOS Seatbelt {label} contains control characters"
        ));
    }
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == '\\' || ch == '"' {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    Ok(escaped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seatbelt_profile_is_default_deny_and_pins_mount_scratch_and_optional_channel() {
        let ro = build_seatbelt_profile(&SeatbeltProfileParams {
            mount_dir: Path::new("/private/tmp/cg-s1/ws"),
            scratch_dir: Path::new("/private/tmp/cg-s1/scratch"),
            read_only_mount: true,
            program_dirs: &[PathBuf::from("/opt/custom/bin")],
            outbound_loopback_port: None,
        })
        .unwrap();
        assert!(ro.contains("(deny default)"));
        assert!(ro.contains("(deny mach-lookup"));
        assert!(ro.contains("com.apple.pasteboard"));
        assert!(ro.contains("com.apple.SecurityServer"));
        assert!(ro.contains("com.apple.coreservices.launchservicesd"));
        assert!(ro.contains("com.apple.lsd.open"));
        assert!(ro.contains("(subpath \"/usr/local\")"));
        assert!(ro.contains("xcrun_db"));
        assert!(ro.contains("(deny process-exec (subpath \"/private/tmp/cg-s1/ws\"))"));
        assert!(ro.contains("(deny file-link)"));
        assert!(ro.contains("(subpath \"/opt/custom/bin\")"));
        assert!(!ro.contains("network-outbound"));
        assert!(!ro.contains("/Users"));
        let write_section = ro.split("(allow file-write*").nth(1).unwrap();
        assert!(!write_section.contains("/private/tmp/cg-s1/ws"));
        assert!(write_section.contains("/private/tmp/cg-s1/scratch"));

        let rw = build_seatbelt_profile(&SeatbeltProfileParams {
            mount_dir: Path::new("/private/tmp/cg-s2/ws"),
            scratch_dir: Path::new("/private/tmp/cg-s2/scratch"),
            read_only_mount: false,
            program_dirs: &[],
            outbound_loopback_port: Some(43210),
        })
        .unwrap();
        let rw_write = rw.split("(allow file-write*").nth(1).unwrap();
        assert!(rw_write.contains("/private/tmp/cg-s2/ws"));
        assert!(rw.contains("(allow network-outbound (remote ip \"localhost:43210\"))"));
    }

    #[test]
    fn seatbelt_profile_rejects_relative_and_control_char_paths() {
        let rel = build_seatbelt_profile(&SeatbeltProfileParams {
            mount_dir: Path::new("relative/ws"),
            scratch_dir: Path::new("/private/tmp/s"),
            read_only_mount: true,
            program_dirs: &[],
            outbound_loopback_port: None,
        });
        assert!(rel.unwrap_err().contains("must be absolute"));

        let ctrl = build_seatbelt_profile(&SeatbeltProfileParams {
            mount_dir: Path::new("/private/tmp/bad\nline"),
            scratch_dir: Path::new("/private/tmp/s"),
            read_only_mount: true,
            program_dirs: &[],
            outbound_loopback_port: None,
        });
        assert!(ctrl.unwrap_err().contains("control characters"));
    }
}
