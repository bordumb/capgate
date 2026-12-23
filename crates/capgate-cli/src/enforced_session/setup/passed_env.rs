//! Variables the owner passes into a session, and keeping their values out of anything Capgate
//! stores (`Spec 0031 §3.6`).

use crate::format::escape_terminal_text;
use capgate_runtime::{RuntimeError, local_session::WorkspaceTreeSnapshot};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::sync::Arc;

const MAX_NAME_BYTES: usize = 128;
/// A shorter value would match ordinary text in the owner's files.
const MIN_VALUE_BYTES: usize = 8;

struct PassedVariable {
    name: String,
    value: String,
}

/// Named variables, with their values held only in memory. This type has no `Debug` or `Display`,
/// so a value cannot reach a message by accident.
#[derive(Clone, Default)]
pub(crate) struct PassedVariables(Arc<[PassedVariable]>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PassedVariableError {
    Name,
    Reserved,
    NotSet,
    NotText,
    TooShort,
}

impl fmt::Display for PassedVariableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Name => "a name uses only letters, digits and _, and does not start with a digit",
            Self::Reserved => "the session sets this variable itself",
            Self::NotSet => "it is not set in this shell",
            Self::NotText => "its value is not valid text",
            Self::TooShort => {
                "its value is too short to look for in changed files, so set it in the command instead, with env NAME=value"
            }
        })
    }
}

impl std::error::Error for PassedVariableError {}

impl PassedVariables {
    /// Read each named variable with `lookup`. An error carries the name, never the value.
    pub fn read<'a>(
        names: &'a [String],
        set_by_session: &[&str],
        lookup: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, (&'a str, PassedVariableError)> {
        let mut passed: Vec<PassedVariable> = Vec::with_capacity(names.len());
        for name in names {
            let fail = |err| (name.as_str(), err);
            if !is_variable_name(name) {
                return Err(fail(PassedVariableError::Name));
            }
            if is_reserved(name) || set_by_session.contains(&name.as_str()) {
                return Err(fail(PassedVariableError::Reserved));
            }
            let value = lookup(name)
                .filter(|value| !value.is_empty())
                .ok_or(fail(PassedVariableError::NotSet))?
                .into_string()
                .map_err(|_| fail(PassedVariableError::NotText))?;
            if value.trim().len() < MIN_VALUE_BYTES {
                return Err(fail(PassedVariableError::TooShort));
            }
            if passed.iter().all(|known| known.name != *name) {
                passed.push(PassedVariable {
                    name: name.clone(),
                    value,
                });
            }
        }
        Ok(Self(passed.into()))
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|variable| variable.name.as_str())
    }

    /// Names and values, for starting the session's program and nothing else.
    pub fn for_exec(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0
            .iter()
            .map(|variable| (variable.name.as_str(), variable.value.as_str()))
    }
}

fn is_variable_name(name: &str) -> bool {
    name.len() <= MAX_NAME_BYTES
        && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Variables that decide what runs, or where the session's traffic and files go.
fn is_reserved(name: &str) -> bool {
    matches!(name, "PATH" | "HOME" | "PWD")
        || name.starts_with("LD_")
        || name.starts_with("CAPGATE_")
        || name.to_ascii_lowercase().ends_with("_proxy")
}

/// Refuses changes that contain a passed value. It finds exact copies only: an encoded or split
/// copy passes.
pub(crate) struct SealGuard {
    passed: PassedVariables,
    base: Option<WorkspaceTreeSnapshot>,
}

impl SealGuard {
    /// `base` is what the session started from. It is only built when there is a value to find.
    pub fn new(passed: PassedVariables, base: impl FnOnce() -> WorkspaceTreeSnapshot) -> Self {
        let base = passed.names().next().is_some().then(base);
        Self { passed, base }
    }

    /// Refuse to freeze a running session's changes while any of them contains a passed value.
    #[cfg(test)]
    pub fn check(&self, staged: &WorkspaceTreeSnapshot) -> Result<(), String> {
        self.check_against(staged, self.base.as_ref())
    }

    /// Refuse to freeze a delta overlay against its per-file pre-edit base snapshot.
    pub fn check_with_base(
        &self,
        staged: &WorkspaceTreeSnapshot,
        delta_base: Option<&WorkspaceTreeSnapshot>,
    ) -> Result<(), String> {
        self.check_against(staged, delta_base.or(self.base.as_ref()))
    }

    fn check_against(
        &self,
        staged: &WorkspaceTreeSnapshot,
        base: Option<&WorkspaceTreeSnapshot>,
    ) -> Result<(), String> {
        let found: Vec<String> = self.findings_against(staged, base).into_values().collect();
        if found.is_empty() {
            return Ok(());
        }
        Err(format!("changes cannot be sealed: {}", found.join("; ")))
    }

    /// Put each offending file back as it was, and return one line for each.
    #[cfg(test)]
    pub fn hold_back(
        &self,
        staged: WorkspaceTreeSnapshot,
    ) -> Result<(WorkspaceTreeSnapshot, Vec<String>), RuntimeError> {
        self.hold_back_with_base(staged, None)
    }

    /// Put each offending file in a delta overlay back as it was against `delta_base`.
    pub fn hold_back_with_base(
        &self,
        staged: WorkspaceTreeSnapshot,
        delta_base: Option<&WorkspaceTreeSnapshot>,
    ) -> Result<(WorkspaceTreeSnapshot, Vec<String>), RuntimeError> {
        let effective_base = delta_base.or(self.base.as_ref());
        let found = self.findings_against(&staged, effective_base);
        let Some(base) = effective_base.filter(|_| !found.is_empty()) else {
            return Ok((staged, Vec::new()));
        };
        let mut entries = staged.entries().clone();
        for path in found.keys() {
            match base.entries().get(path) {
                Some(original) => entries.insert(path.clone(), original.clone()),
                None => entries.remove(path),
            };
        }
        let kept = WorkspaceTreeSnapshot::from_entries_checked(entries)?;
        Ok((kept, found.into_values().collect()))
    }

    fn findings_against(
        &self,
        staged: &WorkspaceTreeSnapshot,
        base: Option<&WorkspaceTreeSnapshot>,
    ) -> BTreeMap<String, String> {
        let mut found = BTreeMap::new();
        if self.passed.0.is_empty() {
            return found;
        }
        let Some(base) = base else {
            return found;
        };
        for (path, object) in staged.entries() {
            if base.entries().get(path) == Some(object) {
                continue;
            }
            for PassedVariable { name, value } in self.passed.0.iter() {
                let value = value.trim().as_bytes();
                if contains(path.as_bytes(), value) {
                    // Naming the file would print the value.
                    let line = format!("a file name contains the value of {name}");
                    found.insert(path.clone(), line);
                } else if contains(object.content(), value) {
                    let path_text = escape_terminal_text(path);
                    let line = format!("{path_text} contains the value of {name}");
                    found.entry(path.clone()).or_insert(line);
                }
            }
        }
        found
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|part| part == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use capgate_runtime::local_session::SnapshotObject;

    const TOKEN: &str = "synthetic-token-91c4";

    fn names(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|name| (*name).to_owned()).collect()
    }

    fn read(name: &str, value: Option<&str>) -> Result<PassedVariables, PassedVariableError> {
        PassedVariables::read(&names(&[name]), &["TERM"], |_| value.map(OsString::from)).map_err(
            |(failed, err)| {
                assert_eq!(failed, name);
                err
            },
        )
    }

    #[test]
    fn only_a_set_unreserved_variable_is_passed() {
        let passed = read("AGENT_TOKEN", Some(TOKEN)).unwrap();
        assert_eq!(Vec::from_iter(passed.names()), ["AGENT_TOKEN"]);
        for name in [
            "PATH",
            "HOME",
            "PWD",
            "TERM",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "CAPGATE_SESSION_ID",
            "HTTPS_PROXY",
            "https_proxy",
            "All_Proxy",
            "NO_PROXY",
        ] {
            let got = read(name, Some(TOKEN)).err();
            assert_eq!(got, Some(PassedVariableError::Reserved), "{name}");
        }
        for name in ["", "1A", "A-B", "A=B", "A B", "É", &"A".repeat(129)] {
            let got = read(name, Some(TOKEN)).err();
            assert_eq!(got, Some(PassedVariableError::Name), "{name}");
        }
        for unset in [None, Some("")] {
            let got = read("AGENT_TOKEN", unset).err();
            assert_eq!(got, Some(PassedVariableError::NotSet));
        }
        let short = read("AGENT_TOKEN", Some("   1234567   ")).err();
        assert_eq!(short, Some(PassedVariableError::TooShort));
    }

    fn tree(files: &[(&str, &str)]) -> WorkspaceTreeSnapshot {
        let entries = files
            .iter()
            .map(|(path, text)| {
                let file = SnapshotObject::new_file(*path, 0o644, text.as_bytes().to_vec());
                ((*path).to_owned(), file.unwrap())
            })
            .collect();
        WorkspaceTreeSnapshot::from_entries_checked(entries).unwrap()
    }

    fn guard(base: &[(&str, &str)]) -> SealGuard {
        // A shell can leave a newline on the value that a copy in a file does not have.
        let passed = read("AGENT_TOKEN", Some(&format!("{TOKEN}\n"))).unwrap();
        SealGuard::new(passed, || tree(base))
    }

    #[test]
    fn a_changed_file_with_the_value_is_put_back_and_the_rest_is_kept() {
        let copy = format!("key = \"{TOKEN}\"\n");
        let guard = guard(&[("src/a", "a1"), ("src/b", "b1"), ("src/old", &copy)]);
        let named = format!("src/{TOKEN}");
        let staged = tree(&[
            ("src/a", &copy),
            ("src/b", "b2"),
            ("src/new", &copy),
            ("src/old", &copy),
            (&named, "x"),
        ]);
        let refused = guard.check(&staged).unwrap_err();
        let (kept, notices) = guard.hold_back(staged).unwrap();
        // A file that already had the value, and did not change, is not the session's doing.
        let expected = tree(&[("src/a", "a1"), ("src/b", "b2"), ("src/old", &copy)]);
        assert!(kept == expected);
        assert!(guard.check(&kept).is_ok());
        assert_eq!(
            notices,
            [
                "src/a contains the value of AGENT_TOKEN",
                "src/new contains the value of AGENT_TOKEN",
                "a file name contains the value of AGENT_TOKEN",
            ]
        );
        assert!(!refused.contains(TOKEN) && !notices.concat().contains(TOKEN));
    }

    /// The stated limit: this is a check for accidents, not a barrier.
    #[test]
    fn an_encoded_copy_passes() {
        let encoded: String = TOKEN.bytes().map(|b| format!("{b:02x}")).collect();
        let staged = tree(&[("src/a", &encoded)]);
        assert!(guard(&[]).check(&staged).is_ok());
    }
}
