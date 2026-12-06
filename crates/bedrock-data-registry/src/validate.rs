use std::{fs, path::Path};

use bedrock_data_core::Result;
use bedrock_data_discovery::is_official_url;
use bedrock_data_integrity::{VerifyOutcome, verify_document};
use serde::Serialize;
use serde_json::Value;

use crate::{
    BuildManifest, CompatibilityFile, Registry, ReleaseRecord, SchemaKind, validate_schema,
};

#[derive(Debug, Clone, Serialize)]
pub struct Issue {
    pub path: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ValidationReport {
    pub errors: Vec<Issue>,
    pub warnings: Vec<Issue>,
    pub releases_checked: usize,
    pub builds_checked: usize,
    pub compatibility_checked: usize,
    pub signatures_verified: usize,
    pub signatures_missing: usize,
}

impl ValidationReport {
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }
    fn err(&mut self, p: &Path, m: impl Into<String>) {
        self.errors.push(Issue {
            path: p.display().to_string(),
            message: m.into(),
        });
    }
    fn warn(&mut self, p: &Path, m: impl Into<String>) {
        self.warnings.push(Issue {
            path: p.display().to_string(),
            message: m.into(),
        });
    }
}

fn read_value(p: &Path, rep: &mut ValidationReport) -> Option<Value> {
    match fs::read(p)
        .map_err(|e| e.to_string())
        .and_then(|b| serde_json::from_slice::<Value>(&b).map_err(|e| e.to_string()))
    {
        Ok(v) => Some(v),
        Err(e) => {
            rep.err(p, format!("unreadable JSON: {e}"));
            None
        }
    }
}

fn entries(dir: &Path, rep: &mut ValidationReport) -> Vec<std::path::PathBuf> {
    let Ok(rd) = fs::read_dir(dir) else {
        return vec![];
    };
    let mut v: Vec<_> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    v.sort();
    v.retain(|p| {
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if name.starts_with('.') || name == ".gitkeep" {
            return false;
        }
        if p.extension().is_none_or(|e| e != "json") {
            rep.warn(p, "unexpected non-JSON file in registry");
            return false;
        }
        true
    });
    v
}

impl Registry {
    /// Check schemas, filename/content agreement, immutability invariants, cross references,
    /// signatures and that derived indexes match the data. Read-only.
    pub fn validate(&self) -> Result<ValidationReport> {
        let mut rep = ValidationReport::default();
        let keyring = self.keyring()?;
        let ring_path = self.root().join("keys/trusted.json");
        if let Some(v) = read_value(&ring_path, &mut rep)
            && let Err(e) = validate_schema(SchemaKind::Keyring, &v)
        {
            rep.err(&ring_path, e.to_string());
        }

        // Builds.
        let mut build_hashes = std::collections::BTreeSet::new();
        for p in entries(&self.builds_dir(), &mut rep) {
            rep.builds_checked += 1;
            let Some(doc) = read_value(&p, &mut rep) else {
                continue;
            };
            if let Err(e) = validate_schema(SchemaKind::Build, &doc) {
                rep.err(&p, e.to_string());
                continue;
            }
            let Ok(m) = serde_json::from_value::<BuildManifest>(doc.clone()) else {
                rep.err(&p, "does not deserialize as a build manifest");
                continue;
            };
            let sha = m.identity.executable_sha256.to_string();
            build_hashes.insert(sha.clone());
            if p.file_stem().unwrap().to_string_lossy() != sha {
                rep.err(
                    &p,
                    format!("file name does not match executable_sha256 {sha}"),
                );
            }
            if m.executable.sha256 != m.identity.executable_sha256
                || m.inspection.file_sha256 != m.identity.executable_sha256
            {
                rep.err(&p, "executable hashes inside the manifest disagree");
            }
            if m.identity.build_id != m.inspection.build_id {
                rep.err(&p, "identity.build_id differs from inspection.build_id");
            }
            if !is_official_url(&m.source.url) {
                rep.err(
                    &p,
                    format!("source URL is not an official URL: {}", m.source.url),
                );
            }
            if self.load_release(&m.identity.version)?.is_none_or(|r| {
                !r.builds
                    .iter()
                    .any(|b| b.executable_sha256 == m.identity.executable_sha256)
            }) {
                rep.warn(&p, "no release record links to this build");
            }
            match verify_document(&doc, &keyring)? {
                VerifyOutcome::Verified { .. } => rep.signatures_verified += 1,
                VerifyOutcome::Unsigned => rep.signatures_missing += 1,
                other => rep.err(&p, format!("signature check failed: {other:?}")),
            }
        }

        // Releases.
        for p in entries(&self.releases_dir(), &mut rep) {
            rep.releases_checked += 1;
            let Some(doc) = read_value(&p, &mut rep) else {
                continue;
            };
            if let Err(e) = validate_schema(SchemaKind::Release, &doc) {
                rep.err(&p, e.to_string());
                continue;
            }
            let Ok(r) = serde_json::from_value::<ReleaseRecord>(doc) else {
                rep.err(&p, "does not deserialize as a release record");
                continue;
            };
            if p.file_stem().unwrap().to_string_lossy() != r.version.to_string() {
                rep.err(&p, "file name does not match version");
            }
            for s in &r.sightings {
                if !is_official_url(&s.url) {
                    rep.err(
                        &p,
                        format!("sighting URL is not an official URL: {}", s.url),
                    );
                }
            }
            for w in r.sightings.windows(2) {
                if w[1].discovered_at < w[0].discovered_at {
                    rep.err(
                        &p,
                        "sightings are not in chronological order (append-only log was reordered)",
                    );
                }
            }
            for b in &r.builds {
                if !build_hashes.contains(b.executable_sha256.as_str()) {
                    rep.err(
                        &p,
                        format!("references missing build {}", b.executable_sha256),
                    );
                }
            }
        }

        // Compatibility.
        for p in entries(&self.compat_dir(), &mut rep) {
            rep.compatibility_checked += 1;
            let Some(doc) = read_value(&p, &mut rep) else {
                continue;
            };
            if let Err(e) = validate_schema(SchemaKind::Compatibility, &doc) {
                rep.err(&p, e.to_string());
                continue;
            }
            let Ok(c) = serde_json::from_value::<CompatibilityFile>(doc) else {
                rep.err(&p, "does not deserialize as a compatibility file");
                continue;
            };
            if p.file_stem().unwrap().to_string_lossy() != c.executable_sha256.to_string() {
                rep.err(&p, "file name does not match executable_sha256");
            }
            if !build_hashes.contains(c.executable_sha256.as_str()) {
                rep.warn(
                    &p,
                    "compatibility data for an executable that has no build manifest",
                );
            }
            for r in &c.records {
                if r.executable_sha256 != c.executable_sha256 {
                    rep.err(&p, "record hash differs from file hash");
                }
                if let Err(e) = r.validate() {
                    rep.err(&p, e.to_string());
                }
            }
        }

        // Derived indexes must equal what the data implies.
        for (rel, want) in self.derive_indexes()? {
            let p = self.root().join(&rel);
            match read_value(&p, &mut rep) {
                Some(have) if have == want => {}
                Some(_) => rep.err(&p, "stale: differs from the index derived from releases/builds (re-run discover/sync)"),
                None => {}
            }
        }
        Ok(rep)
    }
}
