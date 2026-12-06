//! Download engine and hardened ZIP handling.

mod engine;
mod zipsafe;

pub use engine::{DownloadConfig, DownloadOutcome, DownloadRequest, Downloader};
pub use zipsafe::{ZipEntryInfo, ZipLimits, extract_all, extract_entry, inspect_zip};

#[cfg(test)]
mod tests;
