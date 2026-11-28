//! A JSON writer that produces the exact bytes of Python's `json.dumps`.
//!
//! Two stored digests depend on those bytes: the configuration hash (`separators=(",", ":")`, `ensure_ascii=True`,
//! keys pre-sorted) and the webhook payload hash (`sort_keys=True`, same separators). Three details differ from what a
//! standards-minded JSON writer does, and each one changes a digest:
//!
//! 1. With `ensure_ascii`, every character outside printable ASCII is escaped, DEL (0x7f) included, and characters
//!    outside the Basic Multilingual Plane become a UTF-16 surrogate pair.
//! 2. Floats are written as Python's `repr(float)`: the shortest digits that round-trip, ties to even, scientific
//!    notation below 1e-4 and from 1e16, an explicit exponent sign and at least two exponent digits.
//! 3. Non-finite floats are written as `NaN`, `Infinity` and `-Infinity` (Python's default `allow_nan=True`).

use bson::Bson;
use serde_json::Value;
use std::fmt::Write as _;

/// A value Python's `json.dumps` could not have serialized either.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a {0} value cannot be written as JSON")]
pub struct UnsupportedValue(pub &'static str);

/// How mapping keys are ordered on output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOrder {
    /// Keep the order the value already has (`json.dumps` without `sort_keys`).
    AsIs,
    /// Sort by code point, as `sort_keys=True` does.
    Sorted,
}

/// Write `f` as Python's `repr(float)`.
pub fn write_float(f: f64, out: &mut String) {
    if f.is_nan() {
        out.push_str("NaN");
        return;
    }
    if f.is_infinite() {
        out.push_str(if f > 0.0 { "Infinity" } else { "-Infinity" });
        return;
    }
    if f == 0.0 {
        out.push_str(if f.is_sign_negative() { "-0.0" } else { "0.0" });
        return;
    }
    // Ryu gives the shortest round-tripping digits with ties to even, as CPython does. Rust's own float formatting
    // rounds decimal ties up, which changes the last digit of about one value in two hundred.
    let mut buffer = ryu::Buffer::new();
    let text = buffer.format_finite(f.abs());
    let (mantissa, e10) = match text.split_once('e') {
        Some((m, e)) => (m, e.parse::<i32>().expect("ryu writes a numeric exponent")),
        None => (text, 0),
    };
    let (int_part, frac_part) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let all = format!("{int_part}{frac_part}");
    let leading_zeros = all.len() - all.trim_start_matches('0').len();
    let digits = all.trim_start_matches('0').trim_end_matches('0');
    let exponent = e10 + int_part.len() as i32 - 1 - leading_zeros as i32;
    if f < 0.0 {
        out.push('-');
    }
    if !(-4..16).contains(&exponent) {
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        let _ = write!(
            out,
            "e{}{:02}",
            if exponent < 0 { '-' } else { '+' },
            exponent.unsigned_abs()
        );
    } else if exponent < 0 {
        out.push_str("0.");
        for _ in 0..(-exponent - 1) {
            out.push('0');
        }
        out.push_str(digits);
    } else {
        let int_len = exponent as usize + 1;
        if digits.len() <= int_len {
            out.push_str(digits);
            for _ in 0..(int_len - digits.len()) {
                out.push('0');
            }
            out.push_str(".0");
        } else {
            out.push_str(&digits[..int_len]);
            out.push('.');
            out.push_str(&digits[int_len..]);
        }
    }
}

/// Write `s` as a JSON string literal with `ensure_ascii=True`.
pub fn write_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            _ => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
        }
    }
    out.push('"');
}

/// `json.dumps(value, separators=(",", ":"), ensure_ascii=True, sort_keys=...)` for a parsed JSON value.
pub fn dumps_json(value: &Value, order: KeyOrder) -> String {
    let mut out = String::new();
    write_json(value, order, &|_| false, &mut out);
    out
}

/// `json.dumps` for a BSON value as PyMongo would hand it to Python.
pub fn dumps_bson(value: &Bson, order: KeyOrder) -> Result<String, UnsupportedValue> {
    let mut out = String::new();
    write_bson(value, order, &|_| false, &mut out)?;
    Ok(out)
}

/// Write a parsed JSON value, leaving out every mapping key for which `skip` is true, at any depth.
pub fn write_json(value: &Value, order: KeyOrder, skip: &dyn Fn(&str) -> bool, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                let _ = write!(out, "{i}");
            } else if let Some(u) = n.as_u64() {
                let _ = write!(out, "{u}");
            } else {
                write_float(n.as_f64().unwrap_or(f64::NAN), out);
            }
        }
        Value::String(s) => write_str(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json(item, order, skip, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().filter(|k| !skip(k)).collect();
            if order == KeyOrder::Sorted {
                keys.sort();
            }
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_str(key, out);
                out.push(':');
                write_json(&map[key], order, skip, out);
            }
            out.push('}');
        }
    }
}

/// Write a BSON value, leaving out every mapping key for which `skip` is true, at any depth.
pub fn write_bson(
    value: &Bson,
    order: KeyOrder,
    skip: &dyn Fn(&str) -> bool,
    out: &mut String,
) -> Result<(), UnsupportedValue> {
    match value {
        Bson::Null => out.push_str("null"),
        Bson::Boolean(b) => out.push_str(if *b { "true" } else { "false" }),
        Bson::Int32(i) => {
            let _ = write!(out, "{i}");
        }
        Bson::Int64(i) => {
            let _ = write!(out, "{i}");
        }
        Bson::Double(f) => write_float(*f, out),
        Bson::String(s) => write_str(s, out),
        Bson::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_bson(item, order, skip, out)?;
            }
            out.push(']');
        }
        Bson::Document(doc) => {
            let mut keys: Vec<&String> = doc.keys().filter(|k| !skip(k)).collect();
            if order == KeyOrder::Sorted {
                keys.sort();
            }
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_str(key, out);
                out.push(':');
                write_bson(
                    doc.get(key).expect("key comes from the document"),
                    order,
                    skip,
                    out,
                )?;
            }
            out.push('}');
        }
        other => return Err(UnsupportedValue(bson_type_name(other))),
    }
    Ok(())
}

fn bson_type_name(value: &Bson) -> &'static str {
    match value {
        Bson::DateTime(_) => "datetime",
        Bson::ObjectId(_) => "ObjectId",
        Bson::Binary(_) => "binary",
        Bson::Decimal128(_) => "Decimal128",
        Bson::RegularExpression(_) => "regular expression",
        Bson::Timestamp(_) => "timestamp",
        _ => "non-JSON BSON",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn float(f: f64) -> String {
        let mut s = String::new();
        write_float(f, &mut s);
        s
    }

    #[test]
    #[allow(clippy::approx_constant)] // -3.14 is a value Python writes, not an approximation of pi
    fn floats_match_python_repr() {
        let cases = [
            (0.0, "0.0"),
            (-0.0, "-0.0"),
            (1.0, "1.0"),
            (0.1, "0.1"),
            (1e-5, "1e-05"),
            (1e-4, "0.0001"),
            (1.5e-7, "1.5e-07"),
            (1e15, "1000000000000000.0"),
            (1e16, "1e+16"),
            (1.2345678e17, "1.2345678e+17"),
            (123456789012345.6, "123456789012345.6"),
            (5e-324, "5e-324"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            (0.30000000000000004, "0.30000000000000004"),
            (-3.14, "-3.14"),
            (100.0, "100.0"),
            (79912623107605.12, "79912623107605.12"),
            (f64::NAN, "NaN"),
            (f64::INFINITY, "Infinity"),
            (f64::NEG_INFINITY, "-Infinity"),
        ];
        for (value, expected) in cases {
            assert_eq!(float(value), expected, "{value:e}");
        }
    }

    #[test]
    fn strings_escape_like_ensure_ascii() {
        let mut s = String::new();
        write_str("a\"\\\n\u{7f}é😀\u{1}", &mut s);
        let expected = [
            "\"a", "\\\"", "\\\\", "\\n", "\\u007f", "\\u00e9", "\\ud83d", "\\ude00", "\\u0001",
            "\"",
        ]
        .concat();
        assert_eq!(s, expected);
    }
}
