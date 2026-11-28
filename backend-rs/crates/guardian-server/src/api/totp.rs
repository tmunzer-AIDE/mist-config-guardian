//! Authenticator codes and recovery codes (`security/totp.py`, pyotp): RFC 6238 codes of six digits over 30-second
//! steps with HMAC-SHA1, accepted one step either side, secrets of 32 base32 characters, the `otpauth://` URI
//! authenticator applications scan, and the QR code that carries it.

use hmac::{Hmac, Mac};
use rand::Rng;
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub const RECOVERY_CODE_COUNT: usize = 10;
const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const RECOVERY_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const VALID_WINDOW: i64 = 1;
const INTERVAL: i64 = 30;

/// `pyotp.random_base32()`.
pub fn generate_secret() -> String {
    let mut rng = rand::rng();
    (0..32)
        .map(|_| BASE32[rng.random_range(0..BASE32.len())] as char)
        .collect()
}

/// RFC 4648 base32, as pyotp decodes a secret: upper case, padded as needed.
fn decode_base32(secret: &str) -> Option<Vec<u8>> {
    let mut bits: u64 = 0;
    let mut count = 0u32;
    let mut out = Vec::new();
    for c in secret.trim_end_matches('=').bytes() {
        let value = BASE32.iter().position(|b| *b == c.to_ascii_uppercase())? as u64;
        bits = (bits << 5) | value;
        count += 5;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    Some(out)
}

/// The six-digit code of one time step.
pub fn code_at(secret: &str, step: i64) -> Option<String> {
    let key = decode_base32(secret)?;
    let mut mac = Hmac::<Sha1>::new_from_slice(&key).ok()?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let number = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    Some(format!("{:06}", number % 1_000_000))
}

/// The current time step.
pub fn current_step() -> i64 {
    chrono::Utc::now().timestamp().div_euclid(INTERVAL)
}

/// `totp_time_step`: the step a submitted code belongs to, digits only, one step either side of now.
pub fn time_step(secret: &str, code: &str) -> Option<i64> {
    let normalized: String = code.chars().filter(char::is_ascii_digit).collect();
    if normalized.is_empty() {
        return None;
    }
    let current = current_step();
    (current - VALID_WINDOW..=current + VALID_WINDOW)
        .find(|step| code_at(secret, *step).is_some_and(|c| super::tokens::same(&normalized, &c)))
}

/// Python's `urllib.parse.quote` with the given safe characters.
fn quote(text: &str, safe: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        let c = byte as char;
        if c.is_ascii_alphanumeric() || "_.-~".contains(c) || safe.contains(c) {
            out.push(c);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// `pyotp.TOTP(secret).provisioning_uri(name=account, issuer_name=issuer)`.
pub fn provisioning_uri(secret: &str, account: &str, issuer: &str) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}",
        quote(issuer, "/"),
        quote(account, "/"),
        quote(secret, ""),
        quote(issuer, "")
    )
}

/// Ten codes of two groups of five characters from an alphabet without look-alikes.
pub fn generate_recovery_codes() -> Vec<String> {
    let mut rng = rand::rng();
    (0..RECOVERY_CODE_COUNT)
        .map(|_| {
            let mut group = || -> String {
                (0..5)
                    .map(|_| {
                        RECOVERY_ALPHABET[rng.random_range(0..RECOVERY_ALPHABET.len())] as char
                    })
                    .collect()
            };
            let first = group();
            format!("{first}-{}", group())
        })
        .collect()
}

/// The stored digest of a recovery code: SHA-256 of the code upper-cased with everything but letters and digits
/// removed.
pub fn hash_recovery_code(code: &str) -> String {
    let normalized: String = code
        .to_uppercase()
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect();
    hex::encode(Sha256::digest(normalized.as_bytes()))
}

/// The provisioning URI as an inline SVG QR code (error correction M, two modules of quiet zone, one unit per
/// module), drawn as segno draws it: one stroked path of horizontal runs.
pub fn qr_svg(uri: &str) -> String {
    let code = qrcode::QrCode::with_error_correction_level(uri.as_bytes(), qrcode::EcLevel::M)
        .expect("a provisioning URI fits in a QR code");
    let width = code.width();
    let colors = code.to_colors();
    let border = 2usize;
    let size = width + 2 * border;
    let mut path = String::new();
    let (mut x, mut y) = (0i64, 0i64);
    for row in 0..width {
        let mut column = 0;
        while column < width {
            if colors[row * width + column] == qrcode::Color::Dark {
                let start = column;
                while column < width && colors[row * width + column] == qrcode::Color::Dark {
                    column += 1;
                }
                let (tx, ty) = ((start + border) as i64, (row + border) as i64);
                if path.is_empty() {
                    path.push_str(&format!("M{tx} {ty}.5"));
                } else {
                    path.push_str(&format!("m{} {}", tx - x, ty - y));
                }
                let run = (column - start) as i64;
                path.push_str(&format!("h{run}"));
                x = tx + run;
                y = ty;
            } else {
                column += 1;
            }
        }
    }
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}"><path stroke="#000" d="{path}"/></svg>"##
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_match_rfc_6238_and_pyotp() {
        // RFC 6238 SHA-1 test secret "12345678901234567890" in base32, at T = 59 s (step 1).
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(code_at(secret, 1).unwrap(), "287082");
        assert_eq!(code_at(secret, 37_037_036).unwrap(), "081804");
        // pyotp.TOTP("JBSWY3DPEHPK3PXP").generate_otp(0).
        assert_eq!(code_at("JBSWY3DPEHPK3PXP", 0).unwrap(), "282760");
        let now = code_at(secret, current_step()).unwrap();
        assert_eq!(
            time_step(secret, &format!("{} {}", &now[..3], &now[3..])),
            Some(current_step())
        );
        assert_eq!(time_step(secret, "abc"), None);
        assert_eq!(generate_secret().len(), 32);
    }

    #[test]
    fn provisioning_uris_are_quoted_as_pyotp_quotes_them() {
        assert_eq!(
            provisioning_uri("ABC", "admin@example.net", "Mist Config Guardian"),
            "otpauth://totp/Mist%20Config%20Guardian:admin%40example.net?secret=ABC&issuer=Mist%20Config%20Guardian"
        );
        // pyotp's output for an issuer and an account with characters `quote` treats differently.
        assert_eq!(
            provisioning_uri("ABC", "Admin+x@example.net", "Mist Config Guardian/Ops"),
            "otpauth://totp/Mist%20Config%20Guardian/Ops:Admin%2Bx%40example.net?secret=ABC&issuer=Mist%20Config%20Guardian%2FOps"
        );
    }

    #[test]
    fn recovery_codes_hash_without_their_formatting() {
        let codes = generate_recovery_codes();
        assert_eq!(codes.len(), 10);
        assert!(codes.iter().all(|c| c.len() == 11 && &c[5..6] == "-"));
        assert_eq!(
            hash_recovery_code("abcde-fghjk"),
            hash_recovery_code("ABCDEFGHJK")
        );
    }

    #[test]
    fn the_qr_code_scans_back_to_the_uri() {
        let uri = provisioning_uri(
            &generate_secret(),
            "admin@example.net",
            "Mist Config Guardian",
        );
        let svg = qr_svg(&uri);
        assert!(svg.starts_with(r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 "#));
        // Rasterize the path back into modules and decode them.
        let size: usize = svg
            .split("viewBox=\"0 0 ")
            .nth(1)
            .unwrap()
            .split(' ')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let d = svg
            .split(" d=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let mut dark = vec![false; size * size];
        let (mut x, mut y) = (0i64, 0i64);
        let number = regex_lite(d);
        let mut i = 0;
        while i < number.len() {
            let (op, a, b) = &number[i];
            match op.as_str() {
                "M" => {
                    x = *a;
                    y = *b;
                }
                "m" => {
                    x += *a;
                    y += *b;
                }
                "h" => {
                    for column in x..x + *a {
                        dark[y as usize * size + column as usize] = true;
                    }
                    x += *a;
                }
                _ => unreachable!(),
            }
            i += 1;
        }
        let mut image =
            rqrr::PreparedImage::prepare_from_greyscale(size * 8, size * 8, |px, py| {
                if dark[(py / 8) * size + px / 8] {
                    0
                } else {
                    255
                }
            });
        let grids = image.detect_grids();
        assert_eq!(grids.len(), 1);
        assert_eq!(grids[0].decode().unwrap().1, uri);
    }

    /// The path commands `M x y.5`, `m dx dy` and `h n`.
    fn regex_lite(d: &str) -> Vec<(String, i64, i64)> {
        let mut out = Vec::new();
        let mut rest = d;
        while let Some(op) = rest.chars().next() {
            rest = &rest[1..];
            let end = rest.find(['M', 'm', 'h']).unwrap_or(rest.len());
            let args = &rest[..end];
            rest = &rest[end..];
            let parts: Vec<i64> = args
                .split(' ')
                .map(|p| p.trim_end_matches(".5").parse().unwrap())
                .collect();
            out.push((op.to_string(), parts[0], *parts.get(1).unwrap_or(&0)));
        }
        out
    }
}
