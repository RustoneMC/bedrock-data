//! Release discovery.
//!
//! Discovery is split into two independent steps:
//!
//! 1. A [`ReleaseProvider`] answers "which official download URLs exist right now?".
//!    Providers are pluggable so Rustone does not depend on a single source.
//! 2. [`probe`] asks the origin server about one URL (size, `Content-MD5`, `ETag`,
//!    `Last-Modified`, availability) with a `HEAD` request. Nothing is downloaded.

mod probe;
mod providers;

pub use probe::{SourceObservation, probe};
pub use providers::{
    DiscoveredRelease, MinecraftServicesProvider, ReleaseProvider, StaticFileProvider,
    discover_all, is_official_url, parse_download_links, version_from_url,
};

use std::time::Duration;

use bedrock_data_core::{Error, Result};

pub const DEFAULT_USER_AGENT: &str = concat!("rustone-bedrock-data/", env!("CARGO_PKG_VERSION"));

/// Shared HTTP client for discovery.
pub fn http_client(timeout: Duration) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(DEFAULT_USER_AGENT)
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(15)))
        .build()
        .map_err(|e| Error::Network(format!("cannot build HTTP client: {e}")))
}

#[cfg(test)]
mod tests;
