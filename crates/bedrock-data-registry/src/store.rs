use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use bedrock_data_core::{
    Availability, BedrockVersion, Error, Platform, ReleaseChannel, Result, Sha256,
    canonical::{to_pretty, to_pretty_of},
};
use bedrock_data_integrity::{Keyring, RustoneSigningKey, SignatureState, attach};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::{
    BuildManifest, BuildRef, CompatRecord, CompatibilityFile, ReleaseRecord, SCHEMA_VERSION,
    SchemaKind, Sighting, validate_schema,
};

/// Exclusive advisory lock on the registry directory. Every mutating method requires one,
/// so two processes cannot interleave writes.
pub struct RegistryLock {
    _file: File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SightingOutcome {
    /// First time this (version, channel, platform) was seen.
    New,
    /// The origin's metadata for an already-available label changed.
    Republished,
    /// Previously available, now not (404/403/410).
    BecameUnavailable,
    /// Previously unavailable, available again with unchanged metadata.
    BecameAvailableAgain,
    /// Anything else that changed (e.g. URL).
    Changed,
    Unchanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutOutcome {
    Created,
    /// A build with this executable hash already exists; it was NOT modified.
    /// `label_matches` is false when the existing manifest carries a different
    /// version/channel/platform label (the same bytes shipped under another label).
    AlreadyPresent {
        label_matches: bool,
    },
}

pub struct Registry {
    root: PathBuf,
}

fn write_atomic(path: &Path, text: &str) -> Result<()> {
    let dir = path.parent().expect("registry paths have a parent");
    fs::create_dir_all(dir).map_err(|e| Error::io(dir, e))?;
    let tmp = dir.join(format!(
        ".{}.tmp{}",
        path.file_name().unwrap().to_string_lossy(),
        std::process::id()
    ));
    {
        let mut f = File::create(&tmp).map_err(|e| Error::io(&tmp, e))?;
        f.write_all(text.as_bytes())
            .map_err(|e| Error::io(&tmp, e))?;
        f.sync_all().map_err(|e| Error::io(&tmp, e))?;
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        Error::io(path, e)
    })
}

/// Write only if the content differs. Returns whether the file changed.
fn write_if_changed(path: &Path, text: &str) -> Result<bool> {
    if fs::read_to_string(path).ok().as_deref() == Some(text) {
        return Ok(false);
    }
    write_atomic(path, text)?;
    Ok(true)
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match fs::read(path) {
        Ok(b) => {
            Ok(Some(serde_json::from_slice(&b).map_err(|e| {
                Error::Other(format!("{}: {e}", path.display()))
            })?))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::io(path, e)),
    }
}

impl Registry {
    pub fn open(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn builds_dir(&self) -> PathBuf {
        self.root.join("builds")
    }
    pub fn releases_dir(&self) -> PathBuf {
        self.root.join("releases")
    }
    pub fn compat_dir(&self) -> PathBuf {
        self.root.join("compatibility")
    }
    pub fn channels_dir(&self) -> PathBuf {
        self.root.join("channels")
    }
    pub fn build_path(&self, sha: &Sha256) -> PathBuf {
        self.builds_dir().join(format!("{sha}.json"))
    }
    pub fn release_path(&self, v: &BedrockVersion) -> PathBuf {
        self.releases_dir().join(format!("{v}.json"))
    }
    pub fn compat_path(&self, sha: &Sha256) -> PathBuf {
        self.compat_dir().join(format!("{sha}.json"))
    }

    pub fn lock(&self) -> Result<RegistryLock> {
        fs::create_dir_all(&self.root).map_err(|e| Error::io(&self.root, e))?;
        let p = self.root.join(".lock");
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&p)
            .map_err(|e| Error::io(&p, e))?;
        f.try_lock().map_err(|_| {
            Error::Other(format!(
                "registry {} is locked by another process",
                self.root.display()
            ))
        })?;
        Ok(RegistryLock { _file: f })
    }

    pub fn keyring(&self) -> Result<Keyring> {
        Keyring::load(&self.root.join("keys").join("trusted.json"))
    }

    // ------------------------------------------------------------------ reads

    pub fn load_release(&self, v: &BedrockVersion) -> Result<Option<ReleaseRecord>> {
        read_json(&self.release_path(v))
    }

    pub fn list_releases(&self) -> Result<Vec<ReleaseRecord>> {
        let mut out: Vec<ReleaseRecord> = Vec::new();
        for p in json_files(&self.releases_dir())? {
            if let Some(r) = read_json(&p)? {
                out.push(r);
            }
        }
        out.sort_by_key(|r| r.version);
        Ok(out)
    }

    pub fn load_build(&self, sha: &Sha256) -> Result<Option<BuildManifest>> {
        read_json(&self.build_path(sha))
    }

    pub fn list_builds(&self) -> Result<Vec<BuildManifest>> {
        let mut out: Vec<BuildManifest> = Vec::new();
        for p in json_files(&self.builds_dir())? {
            if let Some(b) = read_json(&p)? {
                out.push(b);
            }
        }
        out.sort_by(|a: &BuildManifest, b| {
            (
                a.identity.version,
                a.identity.platform,
                &a.identity.executable_sha256,
            )
                .cmp(&(
                    b.identity.version,
                    b.identity.platform,
                    &b.identity.executable_sha256,
                ))
        });
        Ok(out)
    }

    /// Resolve a full hash, a unique hash prefix (>= 8 hex), or a `version` / `version:platform`
    /// reference to exactly one build.
    pub fn find_build(&self, reference: &str) -> Result<BuildManifest> {
        let builds = self.list_builds()?;
        let hex_like = reference.len() >= 8 && reference.bytes().all(|b| b.is_ascii_hexdigit());
        let matches: Vec<&BuildManifest> = if hex_like {
            let r = reference.to_ascii_lowercase();
            builds
                .iter()
                .filter(|b| b.identity.executable_sha256.as_str().starts_with(&r))
                .collect()
        } else {
            let (ver, plat) = match reference.split_once(':') {
                Some((v, p)) => (v, Some(p.parse::<Platform>()?)),
                None => (reference, None),
            };
            let ver: BedrockVersion = ver.parse()?;
            builds
                .iter()
                .filter(|b| {
                    b.identity.version == ver && plat.is_none_or(|p| b.identity.platform == p)
                })
                .collect()
        };
        match matches.as_slice() {
            [one] => Ok((*one).clone()),
            [] => Err(Error::NotFound(format!("no build matches {reference:?}"))),
            many => Err(Error::Other(format!(
                "{reference:?} is ambiguous ({} builds): {}",
                many.len(),
                many.iter()
                    .map(|b| format!(
                        "{} {} {}",
                        b.identity.version,
                        b.identity.platform,
                        &b.identity.executable_sha256.as_str()[..12]
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            ))),
        }
    }

    pub fn load_compat(&self, sha: &Sha256) -> Result<Option<CompatibilityFile>> {
        read_json(&self.compat_path(sha))
    }

    // ------------------------------------------------------------------ writes

    /// Create the directory skeleton and derived indexes.
    pub fn init(&self, lock: &RegistryLock) -> Result<()> {
        for d in [
            self.builds_dir(),
            self.releases_dir(),
            self.channels_dir(),
            self.compat_dir(),
            self.root.join("keys"),
        ] {
            fs::create_dir_all(&d).map_err(|e| Error::io(&d, e))?;
        }
        let ring = self.root.join("keys").join("trusted.json");
        if !ring.exists() {
            write_atomic(&ring, &to_pretty_of(&Keyring::empty())?)?;
        }
        self.rebuild_indexes(lock)?;
        Ok(())
    }

    /// Append an observation. Never edits earlier sightings.
    pub fn record_sighting(
        &self,
        _lock: &RegistryLock,
        version: BedrockVersion,
        mut s: Sighting,
    ) -> Result<SightingOutcome> {
        let mut rec = self
            .load_release(&version)?
            .unwrap_or_else(|| ReleaseRecord::new(version));
        let previous: Vec<&Sighting> = rec
            .sightings
            .iter()
            .filter(|p| p.channel == s.channel && p.platform == s.platform)
            .collect();
        let outcome = match previous.last() {
            None => SightingOutcome::New,
            Some(last) if last.same_observation(&s) => return Ok(SightingOutcome::Unchanged),
            Some(last) => {
                let earlier_available = previous
                    .iter()
                    .rev()
                    .find(|p| p.availability == Availability::Available);
                match (s.availability, earlier_available) {
                    (Availability::Unavailable, _) => SightingOutcome::BecameUnavailable,
                    (Availability::Available, Some(e)) if e.content_meta() != s.content_meta() => {
                        SightingOutcome::Republished
                    }
                    (Availability::Available, Some(_))
                        if last.availability == Availability::Unavailable =>
                    {
                        SightingOutcome::BecameAvailableAgain
                    }
                    _ => SightingOutcome::Changed,
                }
            }
        };
        s.republished = outcome == SightingOutcome::Republished;
        rec.sightings.push(s);
        let doc = serde_json::to_value(&rec)?;
        validate_schema(SchemaKind::Release, &doc)?;
        write_atomic(&self.release_path(&version), &to_pretty(&doc)?)?;
        Ok(outcome)
    }

    /// Store a build manifest. Immutable: an existing file is never touched.
    pub fn put_build(&self, _lock: &RegistryLock, manifest: &BuildManifest) -> Result<PutOutcome> {
        let sha = &manifest.identity.executable_sha256;
        if &manifest.executable.sha256 != sha || &manifest.inspection.file_sha256 != sha {
            return Err(Error::Integrity(
                "manifest executable hashes disagree with each other".into(),
            ));
        }
        let doc = serde_json::to_value(manifest)?;
        validate_schema(SchemaKind::Build, &doc)?;
        let path = self.build_path(sha);
        let outcome = if path.exists() {
            let existing = self
                .load_build(sha)?
                .ok_or_else(|| Error::Other("build vanished".into()))?;
            PutOutcome::AlreadyPresent {
                label_matches: existing.identity.describes_same_label(&manifest.identity),
            }
        } else {
            let dir = self.builds_dir();
            fs::create_dir_all(&dir).map_err(|e| Error::io(&dir, e))?;
            let tmp = dir.join(format!(".{sha}.tmp{}", std::process::id()));
            fs::write(&tmp, to_pretty(&doc)?).map_err(|e| Error::io(&tmp, e))?;
            // hard_link fails if the target exists: atomic "create, never replace".
            let r = fs::hard_link(&tmp, &path);
            let _ = fs::remove_file(&tmp);
            match r {
                Ok(()) => PutOutcome::Created,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    PutOutcome::AlreadyPresent {
                        label_matches: true,
                    }
                }
                Err(e) => return Err(Error::io(&path, e)),
            }
        };
        // Link the build from its release record (append-only, sorted, idempotent).
        let v = manifest.identity.version;
        let mut rec = self
            .load_release(&v)?
            .unwrap_or_else(|| ReleaseRecord::new(v));
        let r = BuildRef {
            channel: manifest.identity.channel,
            platform: manifest.identity.platform,
            architecture: manifest.identity.architecture,
            executable_sha256: sha.clone(),
        };
        if !rec.builds.contains(&r) {
            rec.builds.push(r);
            rec.builds.sort_by(|a, b| {
                (a.platform, &a.executable_sha256).cmp(&(b.platform, &b.executable_sha256))
            });
            let doc = serde_json::to_value(&rec)?;
            validate_schema(SchemaKind::Release, &doc)?;
            write_atomic(&self.release_path(&v), &to_pretty(&doc)?)?;
        }
        Ok(outcome)
    }

    /// Attach a signature to an **unsigned** manifest. This is the only permitted change to
    /// an existing build file, it touches only the `signature` field, and an already signed
    /// manifest is never re-signed.
    pub fn sign_build(
        &self,
        _lock: &RegistryLock,
        sha: &Sha256,
        key: &RustoneSigningKey,
    ) -> Result<()> {
        let path = self.build_path(sha);
        let mut doc: Value =
            read_json(&path)?.ok_or_else(|| Error::NotFound(path.display().to_string()))?;
        let m: BuildManifest = serde_json::from_value(doc.clone())?;
        if !matches!(m.signature, SignatureState::Unsigned { .. }) {
            return Err(Error::Conflict(format!(
                "{sha} is already signed; refusing to replace its signature"
            )));
        }
        let state = key.sign(&doc, bedrock_data_core::now())?;
        attach(&mut doc, &state)?;
        validate_schema(SchemaKind::Build, &doc)?;
        write_atomic(&path, &to_pretty(&doc)?)
    }

    /// Append a compatibility record (validated: no claim without evidence).
    pub fn add_compat(&self, _lock: &RegistryLock, rec: CompatRecord) -> Result<()> {
        rec.validate()?;
        let mut file = self
            .load_compat(&rec.executable_sha256)?
            .unwrap_or_else(|| CompatibilityFile::new(rec.executable_sha256.clone()));
        file.records.push(rec);
        let doc = serde_json::to_value(&file)?;
        validate_schema(SchemaKind::Compatibility, &doc)?;
        write_atomic(
            &self.compat_path(&file.executable_sha256),
            &to_pretty(&doc)?,
        )
    }

    // ------------------------------------------------------------------ derived indexes

    /// Compute the derived documents (relative path -> JSON) from the immutable data.
    pub fn derive_indexes(&self) -> Result<BTreeMap<String, Value>> {
        let releases = self.list_releases()?;
        let mut out = BTreeMap::new();
        for ch in ReleaseChannel::ALL {
            let mut latest = serde_json::Map::new();
            for plat in Platform::ALL {
                let best = releases
                    .iter()
                    .filter(|r| {
                        r.latest_sighting(ch, plat)
                            .is_some_and(|s| s.availability == Availability::Available)
                    })
                    .max_by_key(|r| r.version);
                if let Some(r) = best {
                    let s = r.latest_sighting(ch, plat).expect("filtered above");
                    let builds: Vec<&Sha256> = r
                        .builds
                        .iter()
                        .filter(|b| b.channel == ch && b.platform == plat)
                        .map(|b| &b.executable_sha256)
                        .collect();
                    latest.insert(
                        plat.as_str().into(),
                        json!({"version": r.version, "architecture": s.architecture, "url": s.url,
                               "published_size": s.published_size, "builds": builds}),
                    );
                }
            }
            let mut versions: Vec<BedrockVersion> = releases
                .iter()
                .filter(|r| r.sightings.iter().any(|s| s.channel == ch))
                .map(|r| r.version)
                .collect();
            versions.sort_by(|a, b| b.cmp(a));
            let doc = json!({"schema_version": SCHEMA_VERSION, "channel": ch, "latest": latest, "versions": versions});
            validate_schema(SchemaKind::Channel, &doc)?;
            out.insert(format!("channels/{ch}.json"), doc);
        }
        let count = |d: PathBuf| json_files(&d).map(|v| v.len());
        let doc = json!({
            "schema_version": SCHEMA_VERSION,
            "format": "rustone-bedrock-data-registry",
            "channels": {"release": "channels/release.json", "preview": "channels/preview.json"},
            "paths": {"releases": "releases/{version}.json", "builds": "builds/{executable_sha256}.json",
                      "compatibility": "compatibility/{executable_sha256}.json", "keys": "keys/trusted.json"},
            "counts": {"releases": releases.len(), "builds": count(self.builds_dir())?, "compatibility": count(self.compat_dir())?},
        });
        validate_schema(SchemaKind::Index, &doc)?;
        out.insert("index.json".into(), doc);
        Ok(out)
    }

    /// Regenerate `index.json` and `channels/*.json`. Returns the files that changed
    /// (empty on an idempotent re-run).
    pub fn rebuild_indexes(&self, _lock: &RegistryLock) -> Result<Vec<String>> {
        let mut changed = vec![];
        for (rel, doc) in self.derive_indexes()? {
            if write_if_changed(&self.root.join(&rel), &to_pretty(&doc)?)? {
                changed.push(rel);
            }
        }
        Ok(changed)
    }
}

fn json_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(Error::io(dir, e)),
    };
    let mut v: Vec<PathBuf> = rd
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.extension().is_some_and(|x| x == "json")
                && !p
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with('.'))
        })
        .collect();
    v.sort();
    Ok(v)
}
