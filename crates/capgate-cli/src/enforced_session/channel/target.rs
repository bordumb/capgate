//! The one destination a channel may reach, as a canonical `connect/<host>/<port>` resource.

use capgate_protocol::{MatchMode, ProtocolError, ResourceScope, ScopeKind};

const RESOURCE_PREFIX: &str = "connect";
const DEFAULT_PORT: u16 = 443;
const MAX_LABEL_BYTES: usize = 63;

/// Canonical lowercase ASCII host name and port. IP addresses and single-label names cannot be
/// represented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChannelTarget {
    host: String,
    port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TargetError {
    Host,
    Port,
    Resource,
    Scope(ProtocolError),
}

impl std::fmt::Display for TargetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Host => f.write_str(
                "host must be a full name such as api.example.com, not an IP address, wildcard or local name",
            ),
            Self::Port => f.write_str("port must be a number from 1 to 65535"),
            Self::Resource => f.write_str("resource must be exactly connect/<host>/<port>"),
            Self::Scope(err) => write!(f, "destination does not fit a grant: {err}"),
        }
    }
}

impl std::error::Error for TargetError {}

impl ChannelTarget {
    /// Parse the owner's `HOST[:PORT]`, using the standard TLS port when it is omitted.
    pub fn parse_owner_input(raw: &str) -> Result<Self, TargetError> {
        match raw.split_once(':') {
            Some(_) => Self::parse_authority(raw),
            None => Self::new(&raw.to_ascii_lowercase(), DEFAULT_PORT),
        }
    }

    /// Parse a `host:port` authority, comparing names in lowercase ASCII.
    pub fn parse_authority(raw: &str) -> Result<Self, TargetError> {
        let (host, port) = raw.split_once(':').ok_or(TargetError::Port)?;
        Self::new(&host.to_ascii_lowercase(), parse_port(port)?)
    }

    /// Recover the destination from an exact resource scope without normalizing it.
    pub fn from_scope(scope: &ResourceScope) -> Result<Self, TargetError> {
        if scope.kind() != ScopeKind::ResourcePath || scope.match_mode() != MatchMode::Exact {
            return Err(TargetError::Resource);
        }
        let mut parts = scope.path_str().split('/');
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(RESOURCE_PREFIX), Some(host), Some(port), None) => {
                Self::new(host, parse_port(port)?)
            }
            _ => Err(TargetError::Resource),
        }
    }

    pub fn to_scope(&self) -> Result<ResourceScope, TargetError> {
        ResourceScope::parse_resource(
            MatchMode::Exact,
            &format!("{RESOURCE_PREFIX}/{}/{}", self.host, self.port),
        )
        .map_err(TargetError::Scope)
    }

    fn new(host: &str, port: u16) -> Result<Self, TargetError> {
        if !is_full_host_name(host) {
            return Err(TargetError::Host);
        }
        let target = Self {
            host: host.to_owned(),
            port,
        };
        target.to_scope()?;
        Ok(target)
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn host(&self) -> &str {
        &self.host
    }

    #[cfg(any(target_os = "linux", test))]
    pub const fn port(&self) -> u16 {
        self.port
    }
}

impl std::fmt::Display for ChannelTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

/// Requiring a letter first in the last label excludes every numeric address form.
fn is_full_host_name(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    let valid = |label: &&str| {
        !label.is_empty()
            && label.len() <= MAX_LABEL_BYTES
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    labels.len() >= 2
        && labels.iter().all(valid)
        && labels
            .last()
            .is_some_and(|last| last.starts_with(|c: char| c.is_ascii_lowercase()))
}

fn parse_port(raw: &str) -> Result<u16, TargetError> {
    let port: u16 = raw.parse().map_err(|_| TargetError::Port)?;
    if port == 0 || port.to_string() != raw {
        return Err(TargetError::Port);
    }
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_input_defaults_the_port_and_lowercases_the_host() {
        let target = ChannelTarget::parse_owner_input("API.Example.com").unwrap();
        assert_eq!(target.to_string(), "api.example.com:443");
        let other = ChannelTarget::parse_owner_input("pkg.example.com:8443").unwrap();
        assert_eq!(other.port(), 8443);
        let scope = other.to_scope().unwrap();
        assert_eq!(scope.path_str(), "connect/pkg.example.com/8443");
        assert_eq!(ChannelTarget::from_scope(&scope).unwrap(), other);
    }

    #[test]
    fn addresses_wildcards_and_local_names_are_refused() {
        for raw in [
            "",
            "localhost",
            "127.0.0.1",
            "10.0.0.8",
            "2130706433",
            "127.1",
            "a.0x7f",
            "*.example.com",
            "example.com.",
            ".example.com",
            "a..example.com",
            "-a.example.com",
            "a-.example.com",
            "a_b.example.com",
            "exämple.com",
            "example.com/x",
            "u@example.com",
            "example.com\0",
            "[::1]",
        ] {
            assert_eq!(
                ChannelTarget::parse_owner_input(raw),
                Err(if raw.contains(':') {
                    TargetError::Port
                } else {
                    TargetError::Host
                }),
                "{raw:?}"
            );
        }
        let label = "a".repeat(64);
        assert!(ChannelTarget::parse_owner_input(&format!("{label}.com")).is_err());
        let long = format!("{}com", "abcdefg.".repeat(16));
        assert!(matches!(
            ChannelTarget::parse_owner_input(&long),
            Err(TargetError::Scope(_))
        ));
    }

    #[test]
    fn ports_must_be_canonical() {
        for port in ["", "0", "0443", "+443", "443 ", "65536", "https", "443:443"] {
            let raw = format!("example.com:{port}");
            assert_eq!(
                ChannelTarget::parse_authority(&raw),
                Err(TargetError::Port),
                "{raw:?}"
            );
        }
        assert_eq!(
            ChannelTarget::parse_authority("example.com"),
            Err(TargetError::Port)
        );
    }

    #[test]
    fn only_an_exact_connect_resource_names_a_destination() {
        for path in [
            "connect/example.com",
            "connect/example.com/443/x",
            "connect/Example.com/443",
            "connect/example.com/0443",
            "dial/example.com/443",
        ] {
            let scope = ResourceScope::parse_resource(MatchMode::Exact, path).unwrap();
            assert!(ChannelTarget::from_scope(&scope).is_err(), "{path}");
        }
        let prefix =
            ResourceScope::parse_resource(MatchMode::PrefixSubtree, "connect/example.com/443");
        assert!(ChannelTarget::from_scope(&prefix.unwrap()).is_err());
        let file = ResourceScope::parse_fs(MatchMode::Exact, "connect/example.com/443");
        assert!(ChannelTarget::from_scope(&file.unwrap()).is_err());
    }
}
