use bedrock_data_core::{Error, Result, Sha256};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::SCHEMA_VERSION;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatibilityStatus {
    Unverified,
    AnalysisPending,
    StaticCompatible,
    RuntimeCompatible,
    Incompatible,
}

impl std::str::FromStr for CompatibilityStatus {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Ok(match s {
            "unverified" => Self::Unverified,
            "analysis_pending" => Self::AnalysisPending,
            "static_compatible" => Self::StaticCompatible,
            "runtime_compatible" => Self::RuntimeCompatible,
            "incompatible" => Self::Incompatible,
            _ => return Err(Error::Parse(format!("unknown compatibility status {s:?}"))),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// Free-form category, e.g. `signature-scan`, `symbol-resolution`, `log`.
    pub kind: String,
    pub description: String,
    /// Where to find the artefact (URL, path in a report repo, commit...).
    pub reference: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestOutcome {
    Passed,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicTest {
    pub name: String,
    pub outcome: TestOutcome,
    pub ran_at: DateTime<Utc>,
    pub notes: Option<String>,
}

/// One assessment of one exact executable by one Rustone/Foundation pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatRecord {
    pub executable_sha256: Sha256,
    pub rustone_version: String,
    pub foundation_version: Option<String>,
    pub status: CompatibilityStatus,
    pub analysis_result: Option<String>,
    pub evidence: Vec<Evidence>,
    pub dynamic_tests: Vec<DynamicTest>,
    pub recorded_at: DateTime<Utc>,
}

impl CompatRecord {
    /// No compatibility claim without evidence.
    pub fn validate(&self) -> Result<()> {
        use CompatibilityStatus::*;
        let need = |ok: bool, msg: &str| {
            if ok {
                Ok(())
            } else {
                Err(Error::Other(format!("{:?}: {msg}", self.status)))
            }
        };
        match self.status {
            Unverified | AnalysisPending => Ok(()),
            StaticCompatible => need(
                !self.evidence.is_empty(),
                "requires at least one piece of evidence",
            ),
            RuntimeCompatible => {
                need(
                    !self.evidence.is_empty(),
                    "requires at least one piece of evidence",
                )?;
                need(
                    self.dynamic_tests
                        .iter()
                        .any(|t| t.outcome == TestOutcome::Passed)
                        && self
                            .dynamic_tests
                            .iter()
                            .all(|t| t.outcome != TestOutcome::Failed),
                    "requires at least one passing dynamic test and no failing ones",
                )
            }
            Incompatible => need(
                !self.evidence.is_empty(),
                "requires evidence of the incompatibility",
            ),
        }
    }
}

/// `compatibility/<executable-sha256>.json`: append-only history, separate from build manifests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityFile {
    pub schema_version: u32,
    pub executable_sha256: Sha256,
    pub records: Vec<CompatRecord>,
}

impl CompatibilityFile {
    pub fn new(sha: Sha256) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            executable_sha256: sha,
            records: vec![],
        }
    }
    /// The status a consumer should act on: the latest record, `Unverified` if none.
    pub fn current_status(&self) -> CompatibilityStatus {
        self.records
            .last()
            .map_or(CompatibilityStatus::Unverified, |r| r.status)
    }
}
