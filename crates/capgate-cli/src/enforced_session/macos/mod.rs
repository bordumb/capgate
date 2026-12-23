//! Native macOS containment adapter: pure Seatbelt profile builder (`seatbelt`) plus the
//! macOS 27+ FSKit v3 (`CapgateFS`) + Seatbelt (`sandbox-exec`) session runner (`session`).

pub(crate) mod seatbelt;
#[cfg(target_os = "macos")]
pub(crate) mod session;
