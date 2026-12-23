//! One owner-approved outbound connection for an enforced session (`Spec 0031 §3.1-§3.4`).
//!
//! Nothing here knows what a connection carries. The session reaches one listener, the gateway
//! authorizes and records each open, and bytes then pass through unread and unchanged.

mod client_hello;
mod connector;
mod endpoint;
#[cfg(test)]
mod gateway_tests;
mod grant;
mod lifecycle;
mod opener;
#[cfg(test)]
mod parser_properties;
#[cfg(test)]
mod parser_tests;
mod public_address;
mod request;
mod target;
#[cfg(test)]
mod tests;
mod traffic;

pub(crate) use self::connector::{OutboundConnector, PublicDialer};
#[cfg(test)]
pub(crate) use self::endpoint::ConnectionOpener;
pub(crate) use self::endpoint::RunningEndpoint;
pub(crate) use self::grant::{ChannelGrant, mint_channel_grant};
#[cfg(test)]
pub(crate) use self::lifecycle::Refusal;
pub(crate) use self::lifecycle::{Lifecycle, LivenessGuard};
pub(crate) use self::opener::GatewayOpener;
pub(crate) use self::target::ChannelTarget;
pub(crate) use self::traffic::Traffic;
