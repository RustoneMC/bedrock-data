use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{Error, Result};

/// A Bedrock Dedicated Server version such as `1.26.66.1` or `1.21.0`.
///
/// Three or four numeric components are accepted. The textual form round-trips
/// exactly (`1.21.0` stays `1.21.0`, it is not rewritten as `1.21.0.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BedrockVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub build: Option<u32>,
}

impl BedrockVersion {
    pub fn new(major: u32, minor: u32, patch: u32, build: Option<u32>) -> Self {
        Self {
            major,
            minor,
            patch,
            build,
        }
    }
}

impl FromStr for BedrockVersion {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let bad = |why: &str| Error::Parse(format!("invalid Bedrock version {s:?}: {why}"));
        let mut parts = Vec::with_capacity(4);
        for p in s.split('.') {
            // Reject "", "+1", "-1", " 1", "01" (leading zeros would break round-tripping).
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad("components must be non-empty decimal digits"));
            }
            if p.len() > 1 && p.starts_with('0') {
                return Err(bad("leading zeros are not allowed"));
            }
            parts.push(
                p.parse::<u32>()
                    .map_err(|_| bad("component out of range"))?,
            );
        }
        match parts.as_slice() {
            [a, b, c] => Ok(Self::new(*a, *b, *c, None)),
            [a, b, c, d] => Ok(Self::new(*a, *b, *c, Some(*d))),
            _ => Err(bad("expected 3 or 4 components")),
        }
    }
}

impl fmt::Display for BedrockVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(b) = self.build {
            write!(f, ".{b}")?;
        }
        Ok(())
    }
}

impl Serialize for BedrockVersion {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for BedrockVersion {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_round_trips() {
        for s in ["1.26.66.1", "1.27.0.20", "1.21.0", "0.0.0"] {
            assert_eq!(s.parse::<BedrockVersion>().unwrap().to_string(), s);
        }
    }

    #[test]
    fn rejects_garbage() {
        for s in [
            "",
            "1",
            "1.2",
            "1.2.3.4.5",
            "1.2.x",
            "1..2",
            "01.2.3",
            "-1.2.3",
            "1.2.3.",
            " 1.2.3",
            "1.2.99999999999",
        ] {
            assert!(s.parse::<BedrockVersion>().is_err(), "{s:?} should fail");
        }
    }

    #[test]
    fn orders_numerically_not_lexically() {
        let a: BedrockVersion = "1.26.9.1".parse().unwrap();
        let b: BedrockVersion = "1.26.66.1".parse().unwrap();
        let c: BedrockVersion = "1.27.0.20".parse().unwrap();
        assert!(a < b && b < c);
    }

    #[test]
    fn serde_is_a_plain_string() {
        let v: BedrockVersion = "1.26.66.1".parse().unwrap();
        assert_eq!(serde_json::to_string(&v).unwrap(), "\"1.26.66.1\"");
        assert_eq!(
            serde_json::from_str::<BedrockVersion>("\"1.26.66.1\"").unwrap(),
            v
        );
    }
}
