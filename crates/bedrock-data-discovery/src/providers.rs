use std::path::PathBuf;

use async_trait::async_trait;
use bedrock_data_core::{
    Architecture, BedrockVersion, Error, Platform, Provenance, ProvenanceKind, ReleaseChannel,
    Result,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Hosts from which official Bedrock Dedicated Server archives are served.
const OFFICIAL_HOSTS: &[&str] = &["www.minecraft.net"];
const OFFICIAL_PATH_PREFIX: &str = "/bedrockdedicatedserver/";

pub const MINECRAFT_SERVICES_ENDPOINT: &str =
    "https://net-secondary.web.minecraft-services.net/api/v1.0/download/links";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredRelease {
    pub version: BedrockVersion,
    pub channel: ReleaseChannel,
    pub platform: Platform,
    pub architecture: Architecture,
    pub url: String,
    pub provenance: Provenance,
}

#[async_trait]
pub trait ReleaseProvider: Send + Sync {
    /// Stable identifier recorded in provenance.
    fn id(&self) -> &str;
    async fn discover(&self, http: &reqwest::Client) -> Result<Vec<DiscoveredRelease>>;
}

/// `true` only for https URLs on an official host under the BDS path.
pub fn is_official_url(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|u| {
        u.scheme() == "https"
            && u.host_str().is_some_and(|h| OFFICIAL_HOSTS.contains(&h))
            && u.path().starts_with(OFFICIAL_PATH_PREFIX)
            && u.query().is_none()
    })
}

/// Extract the version from `.../bedrock-server-<version>.zip`.
pub fn version_from_url(url: &str) -> Result<BedrockVersion> {
    let u = reqwest::Url::parse(url).map_err(|e| Error::Parse(format!("bad URL {url:?}: {e}")))?;
    let file = u
        .path_segments()
        .and_then(|mut s| s.next_back())
        .unwrap_or("");
    file.strip_prefix("bedrock-server-")
        .and_then(|r| r.strip_suffix(".zip"))
        .ok_or_else(|| Error::Parse(format!("unexpected archive file name {file:?} in {url}")))?
        .parse()
}

/// Map the endpoint's `downloadType` to (channel, platform). Non-Bedrock types are `None`.
fn classify(download_type: &str) -> Option<(ReleaseChannel, Platform)> {
    Some(match download_type {
        "serverBedrockLinux" => (ReleaseChannel::Release, Platform::Linux),
        "serverBedrockWindows" => (ReleaseChannel::Release, Platform::Windows),
        "serverBedrockPreviewLinux" => (ReleaseChannel::Preview, Platform::Linux),
        "serverBedrockPreviewWindows" => (ReleaseChannel::Preview, Platform::Windows),
        _ => return None,
    })
}

/// Parse the JSON returned by the Minecraft download-links endpoint.
///
/// Entries of unknown `downloadType` (e.g. the Java `serverJar`) are skipped. Entries whose
/// URL is not an official https URL, or whose file name does not carry a version, are
/// rejected with an error rather than silently trusted.
pub fn parse_download_links(
    body: &Value,
    observed_at: DateTime<Utc>,
    endpoint: &str,
    source_id: &str,
) -> Result<Vec<DiscoveredRelease>> {
    let links = body
        .pointer("/result/links")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            Error::Parse("response has no result.links array (endpoint format changed?)".into())
        })?;
    let mut out = Vec::new();
    for l in links {
        let (Some(t), Some(url)) = (
            l.get("downloadType").and_then(Value::as_str),
            l.get("downloadUrl").and_then(Value::as_str),
        ) else {
            continue;
        };
        let Some((channel, platform)) = classify(t) else {
            continue;
        };
        if !is_official_url(url) {
            return Err(Error::Parse(format!(
                "refusing non-official download URL for {t}: {url}"
            )));
        }
        out.push(DiscoveredRelease {
            version: version_from_url(url)?,
            channel,
            platform,
            architecture: Architecture::X86_64,
            url: url.to_string(),
            provenance: Provenance {
                source_id: source_id.into(),
                kind: ProvenanceKind::OfficialSource,
                url: Some(endpoint.into()),
                observed_at,
                note: Some(
                    "undocumented JSON endpoint behind the minecraft.net Bedrock download page; \
                     not a published API and may change without notice. Architecture is not \
                     stated by the endpoint: x86_64 is inferred from the official download type."
                        .into(),
                ),
            },
        });
    }
    Ok(out)
}

/// The JSON endpoint used by <https://www.minecraft.net/en-us/download/server/bedrock>.
pub struct MinecraftServicesProvider {
    endpoint: String,
}

impl MinecraftServicesProvider {
    pub const ID: &'static str = "minecraft-services-download-links";

    pub fn new() -> Self {
        Self {
            endpoint: MINECRAFT_SERVICES_ENDPOINT.into(),
        }
    }
    /// Point at another endpoint (tests).
    pub fn with_endpoint(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
        }
    }
}

impl Default for MinecraftServicesProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ReleaseProvider for MinecraftServicesProvider {
    fn id(&self) -> &str {
        Self::ID
    }

    async fn discover(&self, http: &reqwest::Client) -> Result<Vec<DiscoveredRelease>> {
        let resp = http
            .get(&self.endpoint)
            .send()
            .await
            .map_err(|e| Error::Network(format!("{}: {e}", self.endpoint)))?;
        if !resp.status().is_success() {
            return Err(Error::Network(format!(
                "{} returned HTTP {}",
                self.endpoint,
                resp.status()
            )));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| Error::Network(format!("{}: invalid JSON: {e}", self.endpoint)))?;
        parse_download_links(&body, bedrock_data_core::now(), &self.endpoint, Self::ID)
    }
}

/// Reads releases from a local JSON file: `[{"version","channel","platform","url"}]`.
/// Lets operators feed historical versions or an alternative source through the same
/// pipeline. URLs still have to be official; the provenance is marked `manual`.
pub struct StaticFileProvider {
    path: PathBuf,
}

impl StaticFileProvider {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

#[derive(Deserialize)]
struct StaticEntry {
    version: BedrockVersion,
    channel: ReleaseChannel,
    platform: Platform,
    url: String,
}

#[async_trait]
impl ReleaseProvider for StaticFileProvider {
    fn id(&self) -> &str {
        "static-file"
    }
    async fn discover(&self, _http: &reqwest::Client) -> Result<Vec<DiscoveredRelease>> {
        let bytes = tokio::fs::read(&self.path)
            .await
            .map_err(|e| Error::io(&self.path, e))?;
        let entries: Vec<StaticEntry> = serde_json::from_slice(&bytes)?;
        let now = bedrock_data_core::now();
        entries
            .into_iter()
            .map(|e| {
                if !is_official_url(&e.url) {
                    return Err(Error::Parse(format!("refusing non-official URL {}", e.url)));
                }
                if version_from_url(&e.url)? != e.version {
                    return Err(Error::Parse(format!(
                        "version {} does not match URL {}",
                        e.version, e.url
                    )));
                }
                Ok(DiscoveredRelease {
                    version: e.version,
                    channel: e.channel,
                    platform: e.platform,
                    architecture: Architecture::X86_64,
                    url: e.url,
                    provenance: Provenance {
                        source_id: "static-file".into(),
                        kind: ProvenanceKind::Manual,
                        url: None,
                        observed_at: now,
                        note: Some(format!("operator-supplied list {}", self.path.display())),
                    },
                })
            })
            .collect()
    }
}

/// Run every provider; one failing provider does not hide the others.
/// Results are de-duplicated by (version, channel, platform, url) and sorted.
pub async fn discover_all(
    providers: &[Box<dyn ReleaseProvider>],
    http: &reqwest::Client,
) -> (Vec<DiscoveredRelease>, Vec<(String, Error)>) {
    let mut found: Vec<DiscoveredRelease> = Vec::new();
    let mut errors = Vec::new();
    for p in providers {
        match p.discover(http).await {
            Ok(v) => {
                for r in v {
                    let dup = found.iter().any(|f| {
                        f.version == r.version
                            && f.channel == r.channel
                            && f.platform == r.platform
                            && f.url == r.url
                    });
                    if !dup {
                        found.push(r);
                    }
                }
            }
            Err(e) => errors.push((p.id().to_string(), e)),
        }
    }
    found.sort_by(|a, b| {
        (a.channel, a.platform, a.version, &a.url).cmp(&(b.channel, b.platform, b.version, &b.url))
    });
    (found, errors)
}
