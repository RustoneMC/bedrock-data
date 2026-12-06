use std::{fs, path::Path};

use base64::{Engine, engine::general_purpose::STANDARD};
use bedrock_data_core::{Error, Result, canonical::canonical_bytes};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// JSON field holding the signature state. It is excluded from the signed bytes.
pub const SIGNATURE_FIELD: &str = "signature";
/// Identifies exactly which bytes are signed.
pub const SIGNATURE_PAYLOAD: &str = "rustone-canonical-json-v1";
const DOMAIN: &[u8] = b"rustone-bedrock-data/manifest/v1\n";

/// State of a manifest signature. A manifest that was not signed says so explicitly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SignatureState {
    Unsigned {
        reason: String,
    },
    Signed {
        algorithm: String,
        key_id: String,
        /// What the signature covers (see [`SIGNATURE_PAYLOAD`]).
        payload: String,
        /// Base64 Ed25519 signature.
        signature: String,
        signed_at: DateTime<Utc>,
    },
}

impl SignatureState {
    pub fn unsigned() -> Self {
        SignatureState::Unsigned {
            reason: "no signing key configured".into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    Active,
    /// No longer used to sign; earlier signatures still verify.
    Retired,
    /// Compromised or withdrawn; signatures by this key are rejected.
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKey {
    pub key_id: String,
    pub algorithm: String,
    /// Base64 raw 32-byte Ed25519 public key.
    pub public_key: String,
    pub status: KeyStatus,
    pub comment: Option<String>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Public keys trusted to authenticate Rustone manifests. Contains no secrets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Keyring {
    pub schema_version: u32,
    pub keys: Vec<TrustedKey>,
}

impl Keyring {
    pub fn empty() -> Self {
        Keyring {
            schema_version: 1,
            keys: vec![],
        }
    }
    pub fn load(path: &Path) -> Result<Self> {
        match fs::read(path) {
            Ok(b) => Ok(serde_json::from_slice(&b)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::empty()),
            Err(e) => Err(Error::io(path, e)),
        }
    }
    pub fn find(&self, key_id: &str) -> Option<&TrustedKey> {
        self.keys.iter().find(|k| k.key_id == key_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyOutcome {
    Unsigned,
    Verified {
        key_id: String,
        key_status: KeyStatus,
    },
    Invalid(String),
    UnknownKey {
        key_id: String,
    },
    Revoked {
        key_id: String,
    },
}

impl VerifyOutcome {
    pub fn is_verified(&self) -> bool {
        matches!(self, VerifyOutcome::Verified { .. })
    }
}

pub struct RustoneSigningKey(SigningKey);

fn key_id_of(vk: &VerifyingKey) -> String {
    let d = Sha256::digest(vk.as_bytes());
    format!("ed25519:{}", hex::encode(&d[..8]))
}

/// The bytes that get signed: domain prefix + canonical JSON without the signature field.
fn signing_input(doc: &Value) -> Result<Vec<u8>> {
    let mut v = doc.clone();
    if let Value::Object(m) = &mut v {
        m.remove(SIGNATURE_FIELD);
    } else {
        return Err(Error::Other("only JSON objects can be signed".into()));
    }
    let mut out = DOMAIN.to_vec();
    out.extend(canonical_bytes(&v)?);
    Ok(out)
}

impl RustoneSigningKey {
    pub fn generate() -> Self {
        Self(SigningKey::generate(&mut OsRng))
    }

    /// Private key file: one line, base64 of the 32-byte seed. Never commit it.
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).map_err(|e| Error::io(path, e))?;
        let raw = STANDARD.decode(text.trim()).map_err(|e| {
            Error::Parse(format!("signing key {} is not base64: {e}", path.display()))
        })?;
        let seed: [u8; 32] = raw
            .try_into()
            .map_err(|_| Error::Parse("signing key must be a 32-byte Ed25519 seed".into()))?;
        Ok(Self(SigningKey::from_bytes(&seed)))
    }

    /// Write the private key with owner-only permissions where supported.
    /// Refuses to overwrite an existing file.
    pub fn save(&self, path: &Path) -> Result<()> {
        use std::io::Write;
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(path).map_err(|e| Error::io(path, e))?;
        writeln!(f, "{}", STANDARD.encode(self.0.to_bytes())).map_err(|e| Error::io(path, e))
    }

    pub fn key_id(&self) -> String {
        key_id_of(&self.0.verifying_key())
    }

    pub fn trusted_key(&self, comment: Option<String>) -> TrustedKey {
        TrustedKey {
            key_id: self.key_id(),
            algorithm: "ed25519".into(),
            public_key: STANDARD.encode(self.0.verifying_key().as_bytes()),
            status: KeyStatus::Active,
            comment,
            revoked_at: None,
        }
    }

    /// Sign `doc` (a JSON object) and return the signature state to store in
    /// its `signature` field.
    pub fn sign(&self, doc: &Value, now: DateTime<Utc>) -> Result<SignatureState> {
        let sig = self.0.sign(&signing_input(doc)?);
        Ok(SignatureState::Signed {
            algorithm: "ed25519".into(),
            key_id: self.key_id(),
            payload: SIGNATURE_PAYLOAD.into(),
            signature: STANDARD.encode(sig.to_bytes()),
            signed_at: now,
        })
    }
}

/// Verify the `signature` field of `doc` against `keyring`.
pub fn verify_document(doc: &Value, keyring: &Keyring) -> Result<VerifyOutcome> {
    let Some(sig_val) = doc.get(SIGNATURE_FIELD) else {
        return Ok(VerifyOutcome::Invalid("missing `signature` field".into()));
    };
    let state: SignatureState = match serde_json::from_value(sig_val.clone()) {
        Ok(s) => s,
        Err(e) => {
            return Ok(VerifyOutcome::Invalid(format!(
                "malformed signature field: {e}"
            )));
        }
    };
    let SignatureState::Signed {
        algorithm,
        key_id,
        payload,
        signature,
        ..
    } = state
    else {
        return Ok(VerifyOutcome::Unsigned);
    };
    if algorithm != "ed25519" || payload != SIGNATURE_PAYLOAD {
        return Ok(VerifyOutcome::Invalid(format!(
            "unsupported algorithm/payload {algorithm}/{payload}"
        )));
    }
    let Some(key) = keyring.find(&key_id) else {
        return Ok(VerifyOutcome::UnknownKey { key_id });
    };
    if key.status == KeyStatus::Revoked {
        return Ok(VerifyOutcome::Revoked { key_id });
    }
    let pk: [u8; 32] = match STANDARD
        .decode(&key.public_key)
        .ok()
        .and_then(|v| v.try_into().ok())
    {
        Some(b) => b,
        None => {
            return Ok(VerifyOutcome::Invalid(format!(
                "keyring entry {key_id} has a malformed public key"
            )));
        }
    };
    let vk = VerifyingKey::from_bytes(&pk)
        .map_err(|e| Error::Integrity(format!("bad public key: {e}")))?;
    if key_id_of(&vk) != key.key_id {
        return Ok(VerifyOutcome::Invalid(format!(
            "keyring entry {key_id} does not match its own public key"
        )));
    }
    let sig_bytes: [u8; 64] = match STANDARD
        .decode(&signature)
        .ok()
        .and_then(|v| v.try_into().ok())
    {
        Some(b) => b,
        None => {
            return Ok(VerifyOutcome::Invalid(
                "signature is not 64 base64 bytes".into(),
            ));
        }
    };
    match vk.verify(&signing_input(doc)?, &Signature::from_bytes(&sig_bytes)) {
        Ok(()) => Ok(VerifyOutcome::Verified {
            key_id,
            key_status: key.status,
        }),
        Err(_) => Ok(VerifyOutcome::Invalid(
            "signature does not match the manifest contents".into(),
        )),
    }
}

/// Insert `state` into `doc` under [`SIGNATURE_FIELD`].
pub fn attach(doc: &mut Value, state: &SignatureState) -> Result<()> {
    match doc {
        Value::Object(m) => {
            m.insert(SIGNATURE_FIELD.into(), serde_json::to_value(state)?);
            Ok(())
        }
        _ => Err(Error::Other(
            "only JSON objects can carry a signature".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn setup() -> (RustoneSigningKey, Keyring) {
        let k = RustoneSigningKey::generate();
        let ring = Keyring {
            schema_version: 1,
            keys: vec![k.trusted_key(None)],
        };
        (k, ring)
    }

    fn signed_doc(k: &RustoneSigningKey) -> Value {
        let mut doc = json!({"b": 2, "a": {"x": [1, 2, 3]}, "signature": {"status": "unsigned", "reason": "x"}});
        let st = k.sign(&doc, Utc::now()).unwrap();
        attach(&mut doc, &st).unwrap();
        doc
    }

    #[test]
    fn sign_and_verify() {
        let (k, ring) = setup();
        let doc = signed_doc(&k);
        assert!(matches!(
            verify_document(&doc, &ring).unwrap(),
            VerifyOutcome::Verified { .. }
        ));
    }

    #[test]
    fn signature_is_independent_of_key_order_and_formatting() {
        let (k, ring) = setup();
        let doc = signed_doc(&k);
        let reparsed: Value =
            serde_json::from_str(&serde_json::to_string_pretty(&doc).unwrap()).unwrap();
        assert!(verify_document(&reparsed, &ring).unwrap().is_verified());
    }

    #[test]
    fn tampering_is_detected() {
        let (k, ring) = setup();
        let mut doc = signed_doc(&k);
        doc["b"] = json!(3);
        assert!(matches!(
            verify_document(&doc, &ring).unwrap(),
            VerifyOutcome::Invalid(_)
        ));
    }

    #[test]
    fn unknown_and_revoked_keys() {
        let (k, mut ring) = setup();
        let doc = signed_doc(&k);
        assert!(matches!(
            verify_document(&doc, &Keyring::empty()).unwrap(),
            VerifyOutcome::UnknownKey { .. }
        ));
        ring.keys[0].status = KeyStatus::Revoked;
        assert!(matches!(
            verify_document(&doc, &ring).unwrap(),
            VerifyOutcome::Revoked { .. }
        ));
        ring.keys[0].status = KeyStatus::Retired;
        assert!(verify_document(&doc, &ring).unwrap().is_verified());
    }

    #[test]
    fn wrong_key_with_forged_id_fails() {
        let (k, _) = setup();
        let other = RustoneSigningKey::generate();
        let mut forged = other.trusted_key(None);
        forged.key_id = k.key_id(); // claim the id of the real key
        let ring = Keyring {
            schema_version: 1,
            keys: vec![forged],
        };
        let doc = signed_doc(&k);
        assert!(matches!(
            verify_document(&doc, &ring).unwrap(),
            VerifyOutcome::Invalid(_)
        ));
    }

    #[test]
    fn explicit_unsigned() {
        let doc = json!({"signature": SignatureState::unsigned()});
        assert_eq!(
            verify_document(&doc, &Keyring::empty()).unwrap(),
            VerifyOutcome::Unsigned
        );
    }

    #[test]
    fn key_file_round_trip_and_no_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k.key");
        let k = RustoneSigningKey::generate();
        k.save(&p).unwrap();
        assert!(k.save(&p).is_err());
        assert_eq!(RustoneSigningKey::load(&p).unwrap().key_id(), k.key_id());
    }
}
