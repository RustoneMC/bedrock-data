//! Integrity engine: hashing, canonical manifests, Ed25519 signatures.
//!
//! A Rustone signature authenticates a **Rustone manifest**. It is not, and must never
//! be presented as, a signature by Mojang or Microsoft.

pub mod hashing;
pub mod signing;

pub use hashing::{Sha256Hasher, hash_file, hash_reader, md5_base64_to_hex};
pub use signing::{
    KeyStatus, Keyring, RustoneSigningKey, SIGNATURE_FIELD, SIGNATURE_PAYLOAD, SignatureState,
    TrustedKey, VerifyOutcome, attach, verify_document,
};
