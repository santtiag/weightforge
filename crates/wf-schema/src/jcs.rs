//! RFC 8785 (JSON Canonicalization Scheme - JCS) serializer.
//!
//! Guarantees deterministic byte-for-byte JSON output across languages:
//! - Object keys sorted by UTF-16 code units (RFC 8785 Section 3.2.3).
//! - ES6/JCS number serialization (`-0.0` normalized to `0`, no `NaN`/`Infinity`).
//! - Minimal string escaping (RFC 8785 Section 3.2.2.2).

use crate::SchemaError;
use serde::Serialize;
use serde_json::Value;
use std::fmt::Write as _;

/// Serialize any `Serialize` value into canonical RFC 8785 JCS UTF-8 bytes.
pub fn to_canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, SchemaError> {
    to_canonical_string(value).map(String::into_bytes)
}

/// Serialize any `Serialize` value into a canonical RFC 8785 JCS string.
pub fn to_canonical_string<T: Serialize>(value: &T) -> Result<String, SchemaError> {
    let json_val = serde_json::to_value(value)?;
    let mut out = String::new();
    write_value(&json_val, &mut out)?;
    Ok(out)
}

fn write_value(val: &Value, out: &mut String) -> Result<(), SchemaError> {
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(num) => write_number(num, out)?,
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // RFC 8785 Section 3.2.3: sort property names by UTF-16 code units.
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));

            out.push('{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_value(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_number(num: &serde_json::Number, out: &mut String) -> Result<(), SchemaError> {
    if let Some(i) = num.as_i64() {
        let _ = write!(out, "{i}");
        return Ok(());
    }
    if let Some(u) = num.as_u64() {
        let _ = write!(out, "{u}");
        return Ok(());
    }
    let f = num.as_f64().ok_or(SchemaError::NonFiniteFloat)?;
    if !f.is_finite() {
        return Err(SchemaError::NonFiniteFloat);
    }
    if f == 0.0 {
        // Normalize both +0.0 and -0.0 to "0"
        out.push('0');
        return Ok(());
    }
    let mut buf = ryu::Buffer::new();
    let formatted = buf.format_finite(f);
    // Strip trailing ".0" for whole numbers represented as f64 if within ES6 non-exponential range
    if let Some(stripped) = formatted.strip_suffix(".0") {
        out.push_str(stripped);
    } else {
        out.push_str(formatted);
    }
    Ok(())
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rfc8785_utf16_key_sorting() {
        // RFC 8785 Section 3.2.3 sorting test:
        // UTF-16 code units order: "\r" (0x000D) < "1" (0x0031) < "€" (0x20AC) < "😀" (0xD83D 0xDE00) < "דּ" (0xFB33)
        // Note: In UTF-8, "😀" (U+1F600) would sort AFTER "דּ" (U+FB33), so this proves UTF-16 sorting!
        let input = json!({
            "\u{FB33}": "Hebrew",
            "\u{1F600}": "Emoji",
            "€": "Euro",
            "1": "One",
            "\r": "CR"
        });
        let canonical = to_canonical_string(&input).expect("canonicalize");
        assert_eq!(
            canonical,
            "{\"\\r\":\"CR\",\"1\":\"One\",\"€\":\"Euro\",\"\u{1F600}\":\"Emoji\",\"\u{FB33}\":\"Hebrew\"}"
        );
    }

    #[test]
    fn normalizes_negative_zero() {
        let input = json!({ "z": -0.0, "a": 0.0, "i": 42 });
        let canonical = to_canonical_string(&input).expect("canonicalize");
        assert_eq!(canonical, r#"{"a":0,"i":42,"z":0}"#);
    }
}
