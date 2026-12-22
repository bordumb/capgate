//! One owner-approved outbound connection for an enforced session (`Spec 0031 §3.1-§3.4`).
//!
//! Nothing here knows what a connection carries. The session reaches one listener, the gateway
//! authorizes and records each open, and bytes then pass through unread and unchanged.

#[cfg(any(target_os = "linux", test))]
mod client_hello;
#[cfg(any(target_os = "linux", test))]
mod connector;
#[cfg(any(target_os = "linux", test))]
mod endpoint;
#[cfg(test)]
mod gateway_tests;
mod grant;
#[cfg(any(target_os = "linux", test))]
mod lifecycle;
#[cfg(any(target_os = "linux", test))]
mod opener;
#[cfg(test)]
mod parser_properties;
#[cfg(test)]
mod parser_tests;
#[cfg(any(target_os = "linux", test))]
mod public_address;
#[cfg(any(target_os = "linux", test))]
mod request;
mod target;
#[cfg(test)]
mod tests;
mod traffic;

#[cfg(target_os = "linux")]
pub(crate) use self::connector::{OutboundConnector, PublicDialer};
#[cfg(target_os = "linux")]
pub(crate) use self::endpoint::RunningEndpoint;
pub(crate) use self::grant::{ChannelGrant, mint_channel_grant};
#[cfg(target_os = "linux")]
pub(crate) use self::lifecycle::{Lifecycle, LivenessGuard};
#[cfg(target_os = "linux")]
pub(crate) use self::opener::GatewayOpener;
pub(crate) use self::target::ChannelTarget;
pub(crate) use self::traffic::Traffic;
