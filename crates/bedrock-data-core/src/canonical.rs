//! Deterministic JSON.
//!
//! * [`canonical_bytes`]: compact, keys sorted by UTF-8 byte order, no floats.
//!   This is the byte string that is hashed and signed.
//! * [`to_pretty`]: the same ordering with 2-space indentation and a final
//!   newline. This is what is written to disk.

use serde::Serialize;
use serde_json::Value;

use crate::{Error, Result};

fn check_number(n: &serde_json::Number) -> Result<()> {
    if n.is_f64() {
        return Err(Error::Other(format!(
            "floating point number {n} is not allowed in canonical documents"
        )));
    }
    Ok(())
}

fn write(v: &Value, out: &mut String, indent: Option<usize>, level: usize) -> Result<()> {
    let nl = |out: &mut String, lvl: usize| {
        if let Some(w) = indent {
            out.push('\n');
            out.extend(std::iter::repeat_n(' ', w * lvl));
        }
    };
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            check_number(n)?;
            out.push_str(&n.to_string());
        }
        Value::String(s) => out.push_str(&serde_json::to_string(s)?),
        Value::Array(a) => {
            if a.is_empty() {
                out.push_str("[]");
                return Ok(());
            }
            out.push('[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                nl(out, level + 1);
                write(item, out, indent, level + 1)?;
            }
            nl(out, level);
            out.push(']');
        }
        Value::Object(m) => {
            if m.is_empty() {
                out.push_str("{}");
                return Ok(());
            }
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                nl(out, level + 1);
                out.push_str(&serde_json::to_string(k)?);
                out.push(':');
                if indent.is_some() {
                    out.push(' ');
                }
                write(&m[k], out, indent, level + 1)?;
            }
            nl(out, level);
            out.push('}');
        }
    }
    Ok(())
}

pub fn canonical_bytes(v: &Value) -> Result<Vec<u8>> {
    let mut s = String::new();
    write(v, &mut s, None, 0)?;
    Ok(s.into_bytes())
}

pub fn canonical_bytes_of<T: Serialize>(t: &T) -> Result<Vec<u8>> {
    canonical_bytes(&serde_json::to_value(t)?)
}

pub fn to_pretty(v: &Value) -> Result<String> {
    let mut s = String::new();
    write(v, &mut s, Some(2), 0)?;
    s.push('\n');
    Ok(s)
}

pub fn to_pretty_of<T: Serialize>(t: &T) -> Result<String> {
    to_pretty(&serde_json::to_value(t)?)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn key_order_does_not_matter() {
        let a = json!({"b": 1, "a": {"y": [1, 2], "x": null}});
        let b: Value = serde_json::from_str(r#"{"a":{"x":null,"y":[1,2]},"b":1}"#).unwrap();
        assert_eq!(canonical_bytes(&a).unwrap(), canonical_bytes(&b).unwrap());
        assert_eq!(
            canonical_bytes(&a).unwrap(),
            br#"{"a":{"x":null,"y":[1,2]},"b":1}"#
        );
    }

    #[test]
    fn floats_rejected() {
        assert!(canonical_bytes(&json!({"a": 1.5})).is_err());
    }

    #[test]
    fn pretty_is_stable_and_parses_back() {
        let v = json!({"z": [], "a": {"k": "v\n"}, "n": [1, {"q": true}]});
        let p = to_pretty(&v).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&p).unwrap(), v);
        assert_eq!(p, to_pretty(&v).unwrap());
        assert!(p.starts_with("{\n  \"a\""));
    }
}
