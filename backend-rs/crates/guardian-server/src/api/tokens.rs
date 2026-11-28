//! Signed tokens (`security/auth.py`, `services/mfa.py`): HS256 JWTs as PyJWT writes and checks them, and the random
//! opaque tokens of `secrets.token_urlsafe`.
//!
//! Written here rather than taken from a JWT crate so that what is accepted is exactly what PyJWT accepts with the
//! options Python passes: HS256 only, `exp` checked with no leeway, `iat` and `nbf` not in the future, the issuer
//! and one audience required, `sub` and `jti` strings when present.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

pub const ISSUER: &str = "mist-config-guardian";

/// `secrets.token_urlsafe(n)`: `n` random bytes in unpadded URL-safe base64.
pub fn token_urlsafe(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut buffer);
    URL_SAFE_NO_PAD.encode(buffer)
}

/// The SHA-256 hex digest under which opaque tokens are stored.
pub fn digest(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// `hmac.compare_digest` for text.
pub fn same(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn mac(key: &str) -> Hmac<Sha256> {
    Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("HMAC accepts any key length")
}

/// `jwt.encode(claims, key, algorithm="HS256")`: sorted compact header, compact claims in their given order.
pub fn encode(claims: &Map<String, Value>, key: &str) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("claims serialize"));
    let signing_input = format!("{header}.{payload}");
    let mut mac = mac(key);
    mac.update(signing_input.as_bytes());
    let signature = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{signing_input}.{signature}")
}

/// Claims Python signs: subject, issuer, audience, issued now, expiring after `lifetime_seconds`, and an optional
/// handle as `jti`.
pub fn claims(
    subject: &str,
    audience: &str,
    lifetime_seconds: i64,
    handle: Option<&str>,
) -> Map<String, Value> {
    let now = chrono::Utc::now().timestamp();
    let mut claims = Map::new();
    claims.insert("sub".into(), json!(subject));
    claims.insert("iss".into(), json!(ISSUER));
    claims.insert("aud".into(), json!(audience));
    claims.insert("iat".into(), json!(now));
    claims.insert("exp".into(), json!(now + lifetime_seconds));
    if let Some(handle) = handle {
        claims.insert("jti".into(), json!(handle));
    }
    claims
}

/// Why a token was refused; every reason is answered the same way.
#[derive(Debug, PartialEq, Eq)]
pub struct InvalidToken;

/// `jwt.decode(token, key, algorithms=["HS256"], audience=audience, issuer=ISSUER)`.
pub fn decode(token: &str, key: &str, audience: &str) -> Result<Map<String, Value>, InvalidToken> {
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(InvalidToken);
    };
    let header: Value = decode_json(header)?;
    if header.get("alg") != Some(&json!("HS256")) {
        return Err(InvalidToken);
    }
    let signature = decode_b64(signature)?;
    let mut mac = mac(key);
    mac.update(format!("{}.{}", token.split('.').next().unwrap_or(""), payload).as_bytes());
    mac.verify_slice(&signature).map_err(|_| InvalidToken)?;
    let Value::Object(claims) = decode_json(payload)? else {
        return Err(InvalidToken);
    };
    let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
    let integer = |name: &str| -> Result<Option<i64>, InvalidToken> {
        match claims.get(name) {
            None => Ok(None),
            Some(Value::Number(n)) => n
                .as_i64()
                .or_else(|| n.as_f64().map(|f| f.trunc() as i64))
                .map(Some)
                .ok_or(InvalidToken),
            Some(Value::String(s)) => s.trim().parse().map(Some).map_err(|_| InvalidToken),
            Some(Value::Bool(b)) => Ok(Some(i64::from(*b))),
            Some(_) => Err(InvalidToken),
        }
    };
    if let Some(iat) = integer("iat")?
        && iat as f64 > now
    {
        return Err(InvalidToken);
    }
    if let Some(nbf) = integer("nbf")?
        && nbf as f64 > now
    {
        return Err(InvalidToken);
    }
    if let Some(exp) = integer("exp")?
        && exp as f64 <= now
    {
        return Err(InvalidToken);
    }
    if claims.get("iss") != Some(&json!(ISSUER)) {
        return Err(InvalidToken);
    }
    let audiences: Vec<&Value> = match claims.get("aud") {
        Some(Value::String(s)) if !s.is_empty() => vec![&claims["aud"]],
        Some(Value::Array(items)) if !items.is_empty() => items.iter().collect(),
        _ => return Err(InvalidToken),
    };
    if audiences.iter().any(|a| !a.is_string()) || !audiences.iter().any(|a| *a == audience) {
        return Err(InvalidToken);
    }
    for name in ["sub", "jti"] {
        if claims.get(name).is_some_and(|v| !v.is_string()) {
            return Err(InvalidToken);
        }
    }
    Ok(claims)
}

fn decode_b64(segment: &str) -> Result<Vec<u8>, InvalidToken> {
    // PyJWT pads and decodes with the URL-safe alphabet.
    URL_SAFE_NO_PAD
        .decode(segment.trim_end_matches('='))
        .map_err(|_| InvalidToken)
}

fn decode_json(segment: &str) -> Result<Value, InvalidToken> {
    serde_json::from_slice(&decode_b64(segment)?).map_err(|_| InvalidToken)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "unit-test-key-not-a-secret";

    #[test]
    fn round_trips_and_refuses_what_pyjwt_refuses() {
        let token = encode(&claims("abc", "mfa-challenge", 300, Some("h")), KEY);
        let decoded = decode(&token, KEY, "mfa-challenge").unwrap();
        assert_eq!(decoded["sub"], "abc");
        assert_eq!(decoded["jti"], "h");
        assert_eq!(decode(&token, KEY, ISSUER), Err(InvalidToken));
        assert_eq!(decode(&token, "other", "mfa-challenge"), Err(InvalidToken));
        assert_eq!(
            decode(&format!("{token}x"), KEY, "mfa-challenge"),
            Err(InvalidToken)
        );
        let expired = encode(&claims("abc", ISSUER, -1, None), KEY);
        assert_eq!(decode(&expired, KEY, ISSUER), Err(InvalidToken));
        let mut future = claims("abc", ISSUER, 300, None);
        future["iat"] = json!(chrono::Utc::now().timestamp() + 60);
        assert_eq!(
            decode(&encode(&future, KEY), KEY, ISSUER),
            Err(InvalidToken)
        );
        let mut numeric_sub = claims("abc", ISSUER, 300, None);
        numeric_sub["sub"] = json!(7);
        assert_eq!(
            decode(&encode(&numeric_sub, KEY), KEY, ISSUER),
            Err(InvalidToken)
        );
        let mut listed = claims("abc", ISSUER, 300, None);
        listed["aud"] = json!(["x", ISSUER]);
        assert!(decode(&encode(&listed, KEY), KEY, ISSUER).is_ok());
        assert_eq!(decode("garbage", KEY, ISSUER), Err(InvalidToken));
    }

    #[test]
    fn opaque_tokens_have_python_lengths() {
        assert_eq!(token_urlsafe(32).len(), 43);
        assert_eq!(token_urlsafe(24).len(), 32);
        assert_eq!(
            digest("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
