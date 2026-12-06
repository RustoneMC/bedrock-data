use bedrock_data_core::{Error, Result};
use std::sync::{Arc, Mutex};

use boon::{Compiler, SchemaIndex, Schemas};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaKind {
    Build,
    Release,
    Channel,
    Index,
    Compatibility,
    Keyring,
}

impl SchemaKind {
    pub fn source(self) -> &'static str {
        match self {
            SchemaKind::Build => include_str!("../../../schemas/build.schema.json"),
            SchemaKind::Release => include_str!("../../../schemas/release.schema.json"),
            SchemaKind::Channel => include_str!("../../../schemas/channel.schema.json"),
            SchemaKind::Index => include_str!("../../../schemas/index.schema.json"),
            SchemaKind::Compatibility => include_str!("../../../schemas/compatibility.schema.json"),
            SchemaKind::Keyring => include_str!("../../../schemas/keyring.schema.json"),
        }
    }
}

/// Compiled schemas, one per kind. Compiling is the expensive step, so it happens once.
struct Compiled {
    schemas: Schemas,
    index: SchemaIndex,
}

fn compile(kind: SchemaKind) -> Result<Compiled> {
    let url = format!("https://github.com/RustoneMC/bedrock-data/schemas/{kind:?}.json");
    let schema: Value = serde_json::from_str(kind.source())?;
    let mut schemas = Schemas::new();
    let mut c = Compiler::new();
    c.enable_format_assertions();
    c.add_resource(&url, schema)
        .map_err(|e| Error::Other(format!("embedded {kind:?} schema: {e}")))?;
    let index = c
        .compile(&url, &mut schemas)
        .map_err(|e| Error::Other(format!("embedded {kind:?} schema is invalid: {e}")))?;
    Ok(Compiled { schemas, index })
}

/// Validate `doc` against the embedded JSON Schema (draft 2020-12).
pub fn validate_schema(kind: SchemaKind, doc: &Value) -> Result<()> {
    static CACHE: Mutex<Vec<(SchemaKind, Arc<Compiled>)>> = Mutex::new(Vec::new());
    let cached = CACHE
        .lock()
        .expect("schema cache")
        .iter()
        .find(|(k, _)| *k == kind)
        .map(|(_, v)| v.clone());
    let compiled = match cached {
        Some(v) => v,
        None => {
            let v = Arc::new(compile(kind)?);
            CACHE.lock().expect("schema cache").push((kind, v.clone()));
            v
        }
    };
    match compiled.schemas.validate(doc, compiled.index) {
        Ok(()) => Ok(()),
        Err(e) => {
            let mut lines = Vec::new();
            let mut stack = vec![&e];
            while let Some(x) = stack.pop() {
                if x.causes.is_empty() {
                    lines.push(format!("  at {}: {}", x.instance_location, x.kind));
                } else {
                    stack.extend(x.causes.iter());
                }
                if lines.len() >= 20 {
                    break;
                }
            }
            Err(Error::Schema(lines))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every embedded schema must itself be a valid draft 2020-12 schema.
    #[test]
    fn embedded_schemas_are_valid_against_the_meta_schema() {
        for k in [
            SchemaKind::Build,
            SchemaKind::Release,
            SchemaKind::Channel,
            SchemaKind::Index,
            SchemaKind::Compatibility,
            SchemaKind::Keyring,
        ] {
            let schema: Value = serde_json::from_str(k.source()).unwrap();
            let _ = schema;
            compile(k).unwrap_or_else(|e| panic!("{k:?}: {e}"));
        }
    }
}
