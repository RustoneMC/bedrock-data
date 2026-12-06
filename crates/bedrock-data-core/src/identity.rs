use std::{fmt, str::FromStr};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{BedrockVersion, Error, Result};

/// A SHA-256 digest, always stored as 64 lowercase hex characters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sha256(String);

impl Sha256 {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Sha256(hex::encode(bytes))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Sha256 {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(Sha256(s.to_ascii_lowercase()))
        } else {
            Err(Error::Parse(format!("invalid SHA-256 digest {s:?}")))
        }
    }
}

impl fmt::Display for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for Sha256 {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Sha256 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseChannel {
    Release,
    Preview,
}

impl ReleaseChannel {
    pub const ALL: [ReleaseChannel; 2] = [ReleaseChannel::Release, ReleaseChannel::Preview];
    pub fn as_str(self) -> &'static str {
        match self {
            ReleaseChannel::Release => "release",
            ReleaseChannel::Preview => "preview",
        }
    }
}

impl fmt::Display for ReleaseChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ReleaseChannel {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "release" | "stable" => Ok(Self::Release),
            "preview" => Ok(Self::Preview),
            _ => Err(Error::Parse(format!(
                "unknown channel {s:?} (expected release|preview)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Linux,
    Windows,
}

impl Platform {
    pub const ALL: [Platform; 2] = [Platform::Linux, Platform::Windows];
    pub fn as_str(self) -> &'static str {
        match self {
            Platform::Linux => "linux",
            Platform::Windows => "windows",
        }
    }
    /// File name of the server executable inside the official archive.
    pub fn executable_name(self) -> &'static str {
        match self {
            Platform::Linux => "bedrock_server",
            Platform::Windows => "bedrock_server.exe",
        }
    }
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Platform {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "linux" => Ok(Self::Linux),
            "windows" | "win" => Ok(Self::Windows),
            _ => Err(Error::Parse(format!(
                "unknown platform {s:?} (expected linux|windows)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Architecture {
    X86_64,
    X86,
    Aarch64,
    Arm,
    Other,
}

impl Architecture {
    pub fn as_str(self) -> &'static str {
        match self {
            Architecture::X86_64 => "x86_64",
            Architecture::X86 => "x86",
            Architecture::Aarch64 => "aarch64",
            Architecture::Arm => "arm",
            Architecture::Other => "other",
        }
    }
}

impl fmt::Display for Architecture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Identity of a build. The commercial version alone is **not** an identity:
/// two executables with the same version but different `executable_sha256`
/// are distinct builds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildIdentity {
    pub version: BedrockVersion,
    pub channel: ReleaseChannel,
    pub platform: Platform,
    pub architecture: Architecture,
    pub archive_sha256: Option<Sha256>,
    pub executable_sha256: Sha256,
    pub build_id: Option<String>,
}

impl BuildIdentity {
    /// The key under which the build is stored. Content-addressed.
    pub fn key(&self) -> &Sha256 {
        &self.executable_sha256
    }

    /// Two identities denote the same build iff the executable hash matches.
    /// Everything else (version label, channel, build id) is descriptive and is
    /// compared separately by [`Self::describes_same_label`].
    pub fn is_same_build(&self, other: &Self) -> bool {
        self.executable_sha256 == other.executable_sha256
    }

    /// Same commercial label (version/channel/platform/arch), possibly a different binary.
    pub fn describes_same_label(&self, other: &Self) -> bool {
        self.version == other.version
            && self.channel == other.channel
            && self.platform == other.platform
            && self.architecture == other.architecture
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    Available,
    Unavailable,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashAlgorithm {
    Sha256,
    Md5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashOrigin {
    /// Computed locally by Rustone from the bytes.
    ComputedByRustone,
    /// Published by the origin server (for example the `Content-MD5` header).
    PublishedBySource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashRecord {
    pub algorithm: HashAlgorithm,
    pub value: String,
    pub origin: HashOrigin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceKind {
    /// Information returned by an official Mojang/Microsoft endpoint.
    OfficialSource,
    /// Computed by Rustone from downloaded bytes.
    Computed,
    /// Supplied by an operator.
    Manual,
}

/// Where a piece of information came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub source_id: String,
    pub kind: ProvenanceKind,
    pub url: Option<String>,
    pub observed_at: DateTime<Utc>,
    /// Known limitation of the source, e.g. "undocumented endpoint".
    pub note: Option<String>,
}
