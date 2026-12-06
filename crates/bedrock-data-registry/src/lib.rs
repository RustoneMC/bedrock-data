//! Static release registry.
//!
//! Layout (all JSON, canonical key order, readable straight from GitHub / GitHub Pages):
//!
//! ```text
//! registry/
//!   index.json                    mutable, derived: counts and pointers
//!   channels/{release,preview}.json  mutable, derived: latest version per platform
//!   releases/<version>.json       append-only observation log per version
//!   builds/<executable-sha256>.json  IMMUTABLE build manifests (content addressed)
//!   compatibility/<executable-sha256>.json  append-only compatibility evidence
//!   keys/trusted.json             public keys only
//! ```

mod compat;
mod model;
mod schemas;
mod store;
mod validate;

pub use compat::{
    CompatRecord, CompatibilityFile, CompatibilityStatus, DynamicTest, Evidence, TestOutcome,
};
pub use model::*;
pub use schemas::{SchemaKind, validate_schema};
pub use store::{PutOutcome, Registry, RegistryLock, SightingOutcome};
pub use validate::{Issue, ValidationReport};

pub const SCHEMA_VERSION: u32 = 1;

#[cfg(test)]
mod tests;
