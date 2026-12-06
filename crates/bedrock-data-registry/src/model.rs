use bedrock_data_core::{
    Architecture, Availability, BedrockVersion, BuildIdentity, HashAlgorithm, HashOrigin,
    HashRecord, Platform, Provenance, ReleaseChannel, Sha256,
};
use bedrock_data_discovery::SourceObservation;
use bedrock_data_inspect::InspectionReport;
use bedrock_data_integrity::SignatureState;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::SCHEMA_VERSION;

/// One observation of an official URL. Sightings are append-only: nothing is rewritten.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sighting {
    pub channel: ReleaseChannel,
    pub platform: Platform,
    pub architecture: Architecture,
    pub url: String,
    pub availability: Availability,
    pub http_status: u16,
    /// Everything below is published by the origin server, not computed by Rustone.
    pub published_size: Option<u64>,
    pub published_md5: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub discovered_at: DateTime<Utc>,
    /// The origin's metadata for this label changed since an earlier available sighting.
    /// This only says "the source changed something"; whether the bytes differ is proven
    /// only by a distinct `executable_sha256` in `builds`.
    pub republished: bool,
    pub provenance: Provenance,
}

impl Sighting {
    pub fn from_observation(
        channel: ReleaseChannel,
        platform: Platform,
        architecture: Architecture,
        url: &str,
        obs: &SourceObservation,
        discovered_at: DateTime<Utc>,
        provenance: Provenance,
    ) -> Self {
        Sighting {
            channel,
            platform,
            architecture,
            url: url.into(),
            availability: obs.availability,
            http_status: obs.http_status,
            published_size: obs.size,
            published_md5: obs.content_md5.clone(),
            etag: obs.etag.clone(),
            last_modified: obs.last_modified.clone(),
            discovered_at,
            republished: false,
            provenance,
        }
    }

    /// What identifies the observation, ignoring when/why it was made.
    pub(crate) fn same_observation(&self, o: &Sighting) -> bool {
        self.url == o.url
            && self.availability == o.availability
            && self.http_status == o.http_status
            && self.content_meta() == o.content_meta()
    }

    pub(crate) fn content_meta(
        &self,
    ) -> (
        Option<u64>,
        &Option<String>,
        &Option<String>,
        &Option<String>,
    ) {
        (
            self.published_size,
            &self.published_md5,
            &self.etag,
            &self.last_modified,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildRef {
    pub channel: ReleaseChannel,
    pub platform: Platform,
    pub architecture: Architecture,
    pub executable_sha256: Sha256,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseRecord {
    pub schema_version: u32,
    pub version: BedrockVersion,
    pub sightings: Vec<Sighting>,
    pub builds: Vec<BuildRef>,
}

impl ReleaseRecord {
    pub fn new(version: BedrockVersion) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            version,
            sightings: vec![],
            builds: vec![],
        }
    }
    /// Most recent sighting for a (channel, platform).
    pub fn latest_sighting(
        &self,
        channel: ReleaseChannel,
        platform: Platform,
    ) -> Option<&Sighting> {
        self.sightings
            .iter()
            .rev()
            .find(|s| s.channel == channel && s.platform == platform)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildSource {
    pub url: String,
    pub provenance: Vec<Provenance>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageInfo {
    pub size: u64,
    /// SHA-256 computed by Rustone and, when the origin published one, its MD5.
    pub hashes: Vec<HashRecord>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutableInfo {
    pub file_name: String,
    pub size: u64,
    pub sha256: Sha256,
}

/// Immutable record of one concrete executable. Stored as `builds/<sha256>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildManifest {
    pub schema_version: u32,
    pub kind: String,
    pub identity: BuildIdentity,
    pub source: BuildSource,
    pub package: PackageInfo,
    pub executable: ExecutableInfo,
    pub availability: Availability,
    pub discovered_at: DateTime<Utc>,
    /// Only set when the source states a publication date. The HTTP `Last-Modified`
    /// of the blob is recorded in `package` but is NOT treated as a publication date.
    pub published_at: Option<DateTime<Utc>>,
    pub recorded_at: DateTime<Utc>,
    pub recorded_by: String,
    pub inspection: InspectionReport,
    pub signature: SignatureState,
}

pub struct NewBuild<'a> {
    pub version: BedrockVersion,
    pub channel: ReleaseChannel,
    pub platform: Platform,
    pub url: &'a str,
    pub provenance: Vec<Provenance>,
    pub archive_size: u64,
    pub archive_sha256: Sha256,
    pub source_md5: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub availability: Availability,
    pub discovered_at: DateTime<Utc>,
    pub executable_name: &'a str,
    pub inspection: InspectionReport,
}

impl BuildManifest {
    pub fn new(b: NewBuild<'_>) -> Self {
        let exe_sha = b.inspection.file_sha256.clone();
        let mut hashes = vec![HashRecord {
            algorithm: HashAlgorithm::Sha256,
            value: b.archive_sha256.to_string(),
            origin: HashOrigin::ComputedByRustone,
        }];
        if let Some(md5) = b.source_md5 {
            hashes.push(HashRecord {
                algorithm: HashAlgorithm::Md5,
                value: md5,
                origin: HashOrigin::PublishedBySource,
            });
        }
        BuildManifest {
            schema_version: SCHEMA_VERSION,
            kind: "build".into(),
            identity: BuildIdentity {
                version: b.version,
                channel: b.channel,
                platform: b.platform,
                architecture: b.inspection.architecture,
                archive_sha256: Some(b.archive_sha256),
                executable_sha256: exe_sha.clone(),
                build_id: b.inspection.build_id.clone(),
            },
            source: BuildSource {
                url: b.url.into(),
                provenance: b.provenance,
            },
            package: PackageInfo {
                size: b.archive_size,
                hashes,
                etag: b.etag,
                last_modified: b.last_modified,
            },
            executable: ExecutableInfo {
                file_name: b.executable_name.into(),
                size: b.inspection.file_size,
                sha256: exe_sha,
            },
            availability: b.availability,
            discovered_at: b.discovered_at,
            published_at: None,
            recorded_at: bedrock_data_core::now(),
            recorded_by: format!("bedrock-data {}", bedrock_data_core::TOOL_VERSION),
            inspection: b.inspection,
            signature: SignatureState::unsigned(),
        }
    }
}
