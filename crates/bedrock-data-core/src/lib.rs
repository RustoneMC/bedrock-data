//! Core types shared by every Rustone Bedrock Data crate.

pub mod canonical;
pub mod error;
pub mod identity;
pub mod version;

pub use error::{Error, Result};
pub use identity::{
    Architecture, Availability, BuildIdentity, HashAlgorithm, HashOrigin, HashRecord, Platform,
    Provenance, ProvenanceKind, ReleaseChannel, Sha256,
};
pub use version::BedrockVersion;

/// Version of this tool, recorded in manifests.
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Current time, truncated to whole seconds so documents stay compact and stable.
pub fn now() -> chrono::DateTime<chrono::Utc> {
    use chrono::SubsecRound;
    chrono::Utc::now().trunc_subsecs(0)
}
