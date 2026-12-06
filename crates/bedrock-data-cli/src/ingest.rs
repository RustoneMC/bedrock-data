//! Download -> verify -> extract -> inspect -> record.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use bedrock_data_core::{
    Availability, BedrockVersion, Error, Platform, ReleaseChannel, Result, Sha256,
};
use bedrock_data_discovery::{
    MinecraftServicesProvider, ReleaseProvider, discover_all, http_client, probe,
};
use bedrock_data_download::{
    DownloadConfig, DownloadRequest, Downloader, ZipLimits, extract_all, extract_entry,
};
use bedrock_data_integrity::RustoneSigningKey;
use bedrock_data_registry::{
    BuildManifest, NewBuild, PutOutcome, Registry, RegistryLock, Sighting,
};
use serde::Serialize;

pub struct Env<'a> {
    pub registry: &'a Registry,
    pub lock: Option<&'a RegistryLock>,
    pub cache: PathBuf,
    pub timeout: Duration,
    pub sign: Option<&'a RustoneSigningKey>,
}

#[derive(Debug, Serialize)]
pub struct IngestResult {
    pub version: BedrockVersion,
    pub channel: ReleaseChannel,
    pub platform: Platform,
    pub archive_path: PathBuf,
    pub archive_size: u64,
    /// Computed by Rustone.
    pub archive_sha256: Sha256,
    /// `Some(true)` when the origin published a Content-MD5 and it matched.
    pub source_md5_verified: Option<bool>,
    pub from_cache: bool,
    pub resumed_from: u64,
    pub executable_path: PathBuf,
    pub executable_sha256: Sha256,
    pub build_id: Option<String>,
    /// `created`, `already_present`, `already_present_other_label` or `not_recorded`.
    pub record: &'static str,
    pub signed: bool,
}

pub fn default_cache_dir() -> PathBuf {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(|| PathBuf::from("cache"));
    base.join("rustone").join("bedrock-data")
}

/// Latest available sighting for version/platform, discovering it live if the registry lacks one.
pub async fn ensure_sighting(
    env: &Env<'_>,
    version: BedrockVersion,
    platform: Platform,
    channel: Option<ReleaseChannel>,
) -> Result<Sighting> {
    let pick = |s: &&Sighting| s.platform == platform && channel.is_none_or(|c| s.channel == c);
    if let Some(rec) = env.registry.load_release(&version)?
        && let Some(s) = rec.sightings.iter().rev().filter(pick).find(|_| true)
        && s.availability == Availability::Available
    {
        return Ok(s.clone());
    }
    let http = http_client(env.timeout)?;
    let providers: Vec<Box<dyn ReleaseProvider>> = vec![Box::new(MinecraftServicesProvider::new())];
    let (found, errors) = discover_all(&providers, &http).await;
    let Some(hit) = found.into_iter().find(|r| {
        r.version == version && r.platform == platform && channel.is_none_or(|c| r.channel == c)
    }) else {
        let why = errors
            .iter()
            .map(|(p, e)| format!("{p}: {e}"))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(Error::NotFound(format!(
            "version {version} ({platform}) is not currently listed by the official sources and has no available sighting in the registry{}",
            if why.is_empty() {
                String::new()
            } else {
                format!(" ({why})")
            }
        )));
    };
    let obs = probe(&http, &hit.url).await?;
    let s = Sighting::from_observation(
        hit.channel,
        hit.platform,
        hit.architecture,
        &hit.url,
        &obs,
        bedrock_data_core::now(),
        hit.provenance.clone(),
    );
    if let Some(lock) = env.lock {
        env.registry.record_sighting(lock, version, s.clone())?;
    }
    if s.availability != Availability::Available {
        return Err(Error::NotFound(format!(
            "{} is not available (HTTP {})",
            s.url, s.http_status
        )));
    }
    Ok(s)
}

pub async fn ingest(
    env: &Env<'_>,
    version: BedrockVersion,
    s: &Sighting,
    extract_dir: Option<&Path>,
) -> Result<IngestResult> {
    let mut cfg = DownloadConfig::new(&env.cache);
    cfg.timeout = env.timeout;
    let dl = Downloader::new(cfg)?;
    let file_name = format!("bedrock-server-{version}.zip");
    let out = dl
        .download(&DownloadRequest {
            url: s.url.clone(),
            file_name,
            expected_size: s.published_size,
            expected_sha256: None,
            expected_md5: s.published_md5.clone(),
        })
        .await?;

    let limits = ZipLimits::default();
    let exe_name = s.platform.executable_name();
    let exe_dir = env
        .cache
        .join("executables")
        .join(&out.sha256.as_str()[..16]);
    std::fs::create_dir_all(&exe_dir).map_err(|e| Error::io(&exe_dir, e))?;
    let exe_path = exe_dir.join(exe_name);
    extract_entry(&out.path, exe_name, &exe_path, &limits)?;
    if let Some(d) = extract_dir {
        extract_all(&out.path, d, &limits)?;
    }

    let inspection = bedrock_data_inspect::inspect_file(&exe_path)?;
    let build_id = inspection.build_id.clone();
    let exe_sha = inspection.file_sha256.clone();
    let earliest = env
        .registry
        .load_release(&version)?
        .and_then(|r| {
            r.sightings
                .iter()
                .find(|x| {
                    x.platform == s.platform
                        && x.channel == s.channel
                        && x.availability == Availability::Available
                })
                .map(|x| x.discovered_at)
        })
        .unwrap_or_else(bedrock_data_core::now);
    let mut provenance = vec![s.provenance.clone()];
    provenance.push(bedrock_data_core::Provenance {
        source_id: "bedrock-data-download".into(),
        kind: bedrock_data_core::ProvenanceKind::Computed,
        url: Some(s.url.clone()),
        observed_at: bedrock_data_core::now(),
        note: Some(
            "archive and executable hashes computed by Rustone from the downloaded bytes".into(),
        ),
    });
    let manifest = BuildManifest::new(NewBuild {
        version,
        channel: s.channel,
        platform: s.platform,
        url: &s.url,
        provenance,
        archive_size: out.size,
        archive_sha256: out.sha256.clone(),
        source_md5: s.published_md5.clone(),
        etag: s.etag.clone(),
        last_modified: s.last_modified.clone(),
        availability: Availability::Available,
        discovered_at: earliest,
        executable_name: exe_name,
        inspection,
    });

    let (record, signed) = match env.lock {
        None => ("not_recorded", false),
        Some(lock) => {
            let r = match env.registry.put_build(lock, &manifest)? {
                PutOutcome::Created => "created",
                PutOutcome::AlreadyPresent {
                    label_matches: true,
                } => "already_present",
                PutOutcome::AlreadyPresent {
                    label_matches: false,
                } => "already_present_other_label",
            };
            let mut signed = false;
            if let Some(key) = env.sign
                && r == "created"
            {
                env.registry.sign_build(lock, &exe_sha, key)?;
                signed = true;
            }
            env.registry.rebuild_indexes(lock)?;
            (r, signed)
        }
    };

    Ok(IngestResult {
        version,
        channel: s.channel,
        platform: s.platform,
        archive_path: out.path,
        archive_size: out.size,
        archive_sha256: out.sha256,
        source_md5_verified: s.published_md5.as_ref().map(|_| true), // a mismatch would have failed the download
        from_cache: out.from_cache,
        resumed_from: out.resumed_from,
        executable_path: exe_path,
        executable_sha256: exe_sha,
        build_id,
        record,
        signed,
    })
}
