//! WebAuthn ceremonies as py_webauthn 3.0 runs them (`security/webauthn.py`): the options the browser is given, and
//! the checks an attestation or an assertion must pass.
//!
//! What is verified matches py_webauthn step by step: the credential's JSON structure, the client data (type,
//! challenge, origin, token binding), the authenticator data (RP ID hash, user presence, attested credential data,
//! backup flags, the sign count), the credential key's algorithm (one of the three the options offer: EdDSA, ES256,
//! RS256), and the attestation statement for the formats a browser sends when attestation `"none"` is requested:
//! `none`, `packed` (self and certificate attestation) and `fido-u2f`. The device-specific formats (`tpm`, `apple`,
//! `android-key`, `android-safetynet`) are refused; browsers replace them with `none` under these options.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use ciborium::value::Value as Cbor;
use rand::RngCore;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const CHALLENGE_TTL_SECONDS: i64 = 300;
const CHALLENGE_BYTES: usize = 64;
const TIMEOUT_MS: u64 = 60_000;

const ALG_EDDSA: i64 = -8;
const ALG_ES256: i64 = -7;
const ALG_RS256: i64 = -257;
/// The algorithms registration options offer and registration accepts, in py_webauthn's order.
const SUPPORTED_ALGS: [i64; 3] = [ALG_EDDSA, ALG_ES256, ALG_RS256];

/// A ceremony that cannot be completed; py_webauthn's reasons all end in the same answer.
#[derive(Debug, PartialEq, Eq)]
pub struct Rejected(pub &'static str);

type Checked<T> = Result<T, Rejected>;

fn reject<T>(reason: &'static str) -> Checked<T> {
    Err(Rejected(reason))
}

/// Where the ceremonies happen: `WEBAUTHN_RP_ID`, `WEBAUTHN_RP_NAME` and `WEBAUTHN_ORIGIN`.
pub struct RelyingParty<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub origin: &'a str,
}

/// `bytes_to_base64url`.
pub fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

const LENIENT: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// `base64url_to_bytes`: Python's `urlsafe_b64decode(value + "===")`, which reads either alphabet, skips characters
/// outside it, and stops at padding.
pub fn decode(value: &str) -> Checked<Vec<u8>> {
    let cleaned: String = value
        .chars()
        .take_while(|c| *c != '=')
        .filter_map(|c| match c {
            '-' => Some('+'),
            '_' => Some('/'),
            c if c.is_ascii_alphanumeric() || c == '+' || c == '/' => Some(c),
            _ => None,
        })
        .collect();
    if cleaned.len() % 4 == 1 {
        return reject("base64 data cannot be one more than a multiple of four characters");
    }
    LENIENT
        .decode(cleaned.as_bytes())
        .or_else(|_| STANDARD_NO_PAD.decode(cleaned.as_bytes()))
        .map_err(|_| Rejected("invalid base64"))
}

/// A fresh 64-byte challenge.
fn challenge() -> Vec<u8> {
    let mut bytes = vec![0u8; CHALLENGE_BYTES];
    rand::rng().fill_bytes(&mut bytes);
    bytes
}

fn descriptors(ids: &[String]) -> Checked<Vec<Value>> {
    ids.iter()
        .map(|id| Ok(json!({ "id": encode(&decode(id)?), "type": "public-key" })))
        .collect()
}

/// `build_registration_options`: the options JSON and the challenge it carries.
pub fn registration_options(
    rp: &RelyingParty<'_>,
    user_id: &str,
    user_name: &str,
    display_name: &str,
    excluded_credential_ids: &[String],
) -> Checked<(Value, Vec<u8>)> {
    let challenge = challenge();
    let excluded = descriptors(excluded_credential_ids)
        .map_err(|_| Rejected("Stored credential identifier is not valid base64url"))?;
    let options = json!({
        "rp": { "name": rp.name, "id": rp.id },
        "user": { "id": encode(user_id.as_bytes()), "name": user_name, "displayName": display_name },
        "challenge": encode(&challenge),
        "pubKeyCredParams": SUPPORTED_ALGS.iter().map(|alg| json!({ "type": "public-key", "alg": alg })).collect::<Vec<_>>(),
        "timeout": TIMEOUT_MS,
        "excludeCredentials": excluded,
        "authenticatorSelection": {
            "residentKey": "preferred",
            "requireResidentKey": false,
            "userVerification": "preferred",
        },
        "attestation": "none",
    });
    Ok((options, challenge))
}

/// `build_authentication_options`: discoverable credentials only.
pub fn authentication_options(rp: &RelyingParty<'_>) -> (Value, Vec<u8>) {
    let challenge = challenge();
    let options = json!({
        "challenge": encode(&challenge),
        "timeout": TIMEOUT_MS,
        "rpId": rp.id,
        "allowCredentials": [],
        "userVerification": "preferred",
    });
    (options, challenge)
}

/// What a verified registration stores.
#[derive(Debug)]
pub struct Registered {
    pub credential_id: Vec<u8>,
    /// The COSE key as py_webauthn re-encodes it.
    pub public_key: Vec<u8>,
    pub sign_count: u32,
    pub backed_up: bool,
}

/// What a verified assertion changes.
#[derive(Debug)]
pub struct Asserted {
    pub new_sign_count: u32,
    pub user_verified: bool,
}

fn text<'a>(object: &'a Value, name: &str) -> Checked<&'a str> {
    object
        .get(name)
        .and_then(Value::as_str)
        .ok_or(Rejected("credential missing a required field"))
}

const AUTHENTICATOR_ATTACHMENTS: [&str; 2] = ["platform", "cross-platform"];

/// The parts of `parse_*_credential_json` both ceremonies share: id, rawId, the response object, the type, and the
/// optional attachment.
fn credential_fields(credential: &Value, fields: &[&str]) -> Checked<(Vec<u8>, Vec<Vec<u8>>)> {
    if !credential.is_object() {
        return reject("Credential was not a JSON object");
    }
    let id = text(credential, "id")?;
    let raw_id = text(credential, "rawId")?;
    let response = credential
        .get("response")
        .filter(|r| r.is_object())
        .ok_or(Rejected("Credential missing required response"))?;
    let mut raw = Vec::new();
    for field in fields {
        raw.push(text(response, field)?);
    }
    if credential.get("type").and_then(Value::as_str) != Some("public-key") {
        return reject("Credential had unexpected type");
    }
    if let Some(attachment) = credential
        .get("authenticatorAttachment")
        .and_then(Value::as_str)
        && !AUTHENTICATOR_ATTACHMENTS.contains(&attachment)
    {
        return reject("Credential had unexpected authenticatorAttachment");
    }
    let raw_id = decode(raw_id)?;
    let decoded = raw.into_iter().map(decode).collect::<Checked<Vec<_>>>()?;
    if encode(&raw_id) != id {
        return reject("id and raw_id were not equivalent");
    }
    Ok((raw_id, decoded))
}

const TOKEN_BINDING_STATUSES: [&str; 3] = ["present", "supported", "not-supported"];

/// `parse_client_data_json` and the client data checks.
fn check_client_data(
    bytes: &[u8],
    kind: &str,
    expected_challenge: &[u8],
    rp: &RelyingParty<'_>,
) -> Checked<()> {
    let data: Value =
        serde_json::from_slice(bytes).map_err(|_| Rejected("clientDataJSON was malformed"))?;
    let Value::Object(fields) = &data else {
        return reject("clientDataJSON was not a dict");
    };
    for required in ["type", "challenge", "origin"] {
        if !fields.contains_key(required) {
            return reject("clientDataJSON missing a required property");
        }
    }
    let challenge = decode(fields["challenge"].as_str().ok_or(Rejected("challenge"))?)?;
    if fields["type"].as_str() != Some(kind) {
        return reject("Unexpected client data type");
    }
    if challenge != expected_challenge {
        return reject("Client data challenge was not expected challenge");
    }
    if fields["origin"].as_str() != Some(rp.origin) {
        return reject("Unexpected client data origin");
    }
    if let Some(Value::Object(binding)) = fields.get("tokenBinding") {
        let Some(status) = binding.get("status") else {
            return reject("token_binding missing required property status");
        };
        // A status outside the enumeration is dropped while parsing, as Python drops it.
        if let Some(status) = status.as_str()
            && !TOKEN_BINDING_STATUSES.contains(&status)
        {
            return Ok(());
        }
    }
    Ok(())
}

/// Parsed authenticator data.
struct AuthenticatorData {
    rp_id_hash: Vec<u8>,
    up: bool,
    uv: bool,
    be: bool,
    bs: bool,
    sign_count: u32,
    attested: Option<AttestedCredential>,
}

struct AttestedCredential {
    aaguid: Vec<u8>,
    credential_id: Vec<u8>,
    public_key: Vec<u8>,
}

fn cbor_read(bytes: &[u8]) -> Checked<Cbor> {
    ciborium::de::from_reader(bytes).map_err(|_| Rejected("Could not decode CBOR data"))
}

fn cbor_write(value: &Cbor) -> Checked<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(value, &mut out).map_err(|_| Rejected("Could not encode CBOR"))?;
    Ok(out)
}

/// cbor2's `allow_duplicate_keys=False`, applied to every map.
fn no_duplicate_keys(value: &Cbor) -> Checked<()> {
    match value {
        Cbor::Map(entries) => {
            for (index, (key, item)) in entries.iter().enumerate() {
                if entries[..index].iter().any(|(k, _)| same_key(k, key)) {
                    return reject("duplicate CBOR map key");
                }
                no_duplicate_keys(item)?;
            }
            Ok(())
        }
        Cbor::Array(items) => items.iter().try_for_each(no_duplicate_keys),
        Cbor::Tag(_, inner) => no_duplicate_keys(inner),
        _ => Ok(()),
    }
}

/// Python dict keys compare `1 == True`.
fn same_key(a: &Cbor, b: &Cbor) -> bool {
    let number = |v: &Cbor| match v {
        Cbor::Integer(i) => Some(i128::from(*i)),
        Cbor::Bool(b) => Some(i128::from(*b)),
        _ => None,
    };
    match (number(a), number(b)) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

fn parse_cbor(bytes: &[u8]) -> Checked<Cbor> {
    let value = cbor_read(bytes)?;
    no_duplicate_keys(&value)?;
    Ok(value)
}

const BAD_EDDSA_CBOR: [u8; 17] = [
    0xa3, 0x01, 0x63, 0x4f, 0x4b, 0x50, 0x03, 0x27, 0x20, 0x67, 0x45, 0x64, 0x32, 0x35, 0x35, 0x31,
    0x39,
];

/// `parse_authenticator_data`, including its repair of EdDSA keys some authenticators encode as a map of three.
fn parse_authenticator_data(bytes: &[u8]) -> Checked<AuthenticatorData> {
    if bytes.len() < 37 {
        return reject("Authenticator data was shorter than 37 bytes");
    }
    let mut data = bytes.to_vec();
    let flags = data[32];
    let sign_count = u32::from_be_bytes([data[33], data[34], data[35], data[36]]);
    let mut pointer = 37;
    let mut parsed = AuthenticatorData {
        rp_id_hash: data[..32].to_vec(),
        up: flags & 1 != 0,
        uv: flags & (1 << 2) != 0,
        be: flags & (1 << 3) != 0,
        bs: flags & (1 << 4) != 0,
        sign_count,
        attested: None,
    };
    let slice = |data: &[u8], from: usize, to: usize| {
        data[from.min(data.len())..to.min(data.len())].to_vec()
    };
    if flags & (1 << 6) != 0 {
        let aaguid = slice(&data, pointer, pointer + 16);
        pointer += 16;
        let length_bytes = slice(&data, pointer, pointer + 2);
        let length = length_bytes
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        pointer += 2;
        let credential_id = slice(&data, pointer, pointer + length);
        pointer += length;
        if data.get(pointer..pointer + BAD_EDDSA_CBOR.len()) == Some(&BAD_EDDSA_CBOR[..]) {
            data[pointer] = 0xa4;
        }
        let key = parse_cbor(data.get(pointer..).unwrap_or(&[]))?;
        let public_key = cbor_write(&key)?;
        pointer += public_key.len();
        parsed.attested = Some(AttestedCredential {
            aaguid,
            credential_id,
            public_key,
        });
    }
    if flags & (1 << 7) != 0 {
        let extensions = parse_cbor(data.get(pointer..).unwrap_or(&[]))?;
        pointer += cbor_write(&extensions)?.len();
    }
    if data.len() > pointer {
        return reject("Leftover bytes detected while parsing authenticator data");
    }
    Ok(parsed)
}

/// `parse_backup_flags`: a credential cannot be backed up without being eligible for backup.
fn check_backup_flags(data: &AuthenticatorData) -> Checked<()> {
    if !data.be && data.bs {
        return reject("Single-device credential indicated that it was backed up");
    }
    Ok(())
}

fn map_get<'a>(map: &'a [(Cbor, Cbor)], key: &Cbor) -> Option<&'a Cbor> {
    map.iter().find(|(k, _)| same_key(k, key)).map(|(_, v)| v)
}

fn int(value: Option<&Cbor>) -> Option<i128> {
    match value {
        Some(Cbor::Integer(i)) => Some(i128::from(*i)),
        Some(Cbor::Bool(b)) => Some(i128::from(*b)),
        _ => None,
    }
}

fn bytes_of(value: Option<&Cbor>) -> Option<&[u8]> {
    match value {
        Some(Cbor::Bytes(b)) => Some(b),
        _ => None,
    }
}

/// A decoded COSE public key.
enum CoseKey {
    Okp {
        alg: i128,
        crv: i128,
        x: Vec<u8>,
    },
    Ec2 {
        alg: i128,
        crv: i128,
        x: Vec<u8>,
        y: Vec<u8>,
    },
    Rsa {
        alg: i128,
        n: Vec<u8>,
        e: Vec<u8>,
    },
}

impl CoseKey {
    fn alg(&self) -> i128 {
        match self {
            Self::Okp { alg, .. } | Self::Ec2 { alg, .. } | Self::Rsa { alg, .. } => *alg,
        }
    }
}

/// `decode_credential_public_key`, including the raw `0x04 || x || y` form of older U2F keys.
fn decode_public_key(key: &[u8]) -> Checked<CoseKey> {
    if key.first() == Some(&0x04) {
        return Ok(CoseKey::Ec2 {
            alg: i128::from(ALG_ES256),
            crv: 1,
            x: key.get(1..33).unwrap_or_default().to_vec(),
            y: key.get(33..65).unwrap_or_default().to_vec(),
        });
    }
    let Cbor::Map(map) = parse_cbor(key)? else {
        return reject("Credential public key was not a map");
    };
    let field = |label: i64| map_get(&map, &Cbor::Integer(label.into()));
    let required_bytes = |label: i64| -> Checked<Vec<u8>> {
        bytes_of(field(label))
            .filter(|b| !b.is_empty())
            .map(<[u8]>::to_vec)
            .ok_or(Rejected("Credential public key missing a parameter"))
    };
    let kty = int(field(1))
        .filter(|k| *k != 0)
        .ok_or(Rejected("missing kty"))?;
    let alg = int(field(3))
        .filter(|a| *a != 0)
        .ok_or(Rejected("missing alg"))?;
    match kty {
        1 => Ok(CoseKey::Okp {
            alg,
            crv: int(field(-1))
                .filter(|c| *c != 0)
                .ok_or(Rejected("missing crv"))?,
            x: required_bytes(-2)?,
        }),
        2 => Ok(CoseKey::Ec2 {
            alg,
            crv: int(field(-1))
                .filter(|c| *c != 0)
                .ok_or(Rejected("missing crv"))?,
            x: required_bytes(-2)?,
            y: required_bytes(-3)?,
        }),
        3 => Ok(CoseKey::Rsa {
            alg,
            n: required_bytes(-1)?,
            e: required_bytes(-2)?,
        }),
        _ => reject("Unsupported credential public key type"),
    }
}

/// A key signatures can be checked against.
enum VerifyingKey {
    P256(p256::ecdsa::VerifyingKey),
    Ed25519(ed25519_dalek::VerifyingKey),
    Rsa(rsa::RsaPublicKey),
}

fn verifying_key(key: &CoseKey) -> Checked<VerifyingKey> {
    match key {
        CoseKey::Ec2 { crv, x, y, .. } => {
            // P-384 and P-521 are valid COSE curves, but no offered algorithm uses them.
            if *crv != 1 || x.len() > 32 || y.len() > 32 {
                return reject("Unsupported EC2 curve");
            }
            let mut point = vec![0x04];
            point.extend(std::iter::repeat_n(0, 32 - x.len()));
            point.extend(x);
            point.extend(std::iter::repeat_n(0, 32 - y.len()));
            point.extend(y);
            p256::ecdsa::VerifyingKey::from_sec1_bytes(&point)
                .map(VerifyingKey::P256)
                .map_err(|_| Rejected("Invalid EC2 public key"))
        }
        CoseKey::Okp { alg, crv, x } => {
            if *alg != i128::from(ALG_EDDSA) || *crv != 6 {
                return reject("Unsupported OKP public key");
            }
            let bytes: [u8; 32] = x
                .as_slice()
                .try_into()
                .map_err(|_| Rejected("Invalid Ed25519 key"))?;
            ed25519_dalek::VerifyingKey::from_bytes(&bytes)
                .map(VerifyingKey::Ed25519)
                .map_err(|_| Rejected("Invalid Ed25519 key"))
        }
        CoseKey::Rsa { n, e, .. } => rsa::RsaPublicKey::new(
            rsa::BigUint::from_bytes_be(n),
            rsa::BigUint::from_bytes_be(e),
        )
        .map(VerifyingKey::Rsa)
        .map_err(|_| Rejected("Invalid RSA public key")),
    }
}

/// `verify_signature` for the algorithms in use.
fn verify_signature(key: &VerifyingKey, alg: i128, signature: &[u8], data: &[u8]) -> Checked<()> {
    let bad = Rejected("Could not verify signature");
    match key {
        VerifyingKey::P256(key) => {
            use p256::ecdsa::signature::Verifier;
            if alg != i128::from(ALG_ES256) {
                return reject("Unsupported EC2 signature algorithm");
            }
            let signature =
                p256::ecdsa::Signature::from_der(signature).map_err(|_| Rejected("bad"))?;
            key.verify(data, &signature).map_err(|_| bad)
        }
        VerifyingKey::Ed25519(key) => {
            let signature =
                ed25519_dalek::Signature::from_slice(signature).map_err(|_| Rejected("bad"))?;
            use ed25519_dalek::Verifier;
            key.verify(data, &signature).map_err(|_| bad)
        }
        VerifyingKey::Rsa(key) => {
            if alg != i128::from(ALG_RS256) {
                return reject("Unsupported RSA signature algorithm");
            }
            let digest = Sha256::digest(data);
            key.verify(rsa::Pkcs1v15Sign::new::<Sha256>(), &digest, signature)
                .map_err(|_| bad)
        }
    }
}

/// The public key of a DER certificate, for certificate attestation.
fn certificate_key(der: &[u8]) -> Checked<VerifyingKey> {
    use p256::pkcs8::DecodePublicKey;
    use x509_cert::der::{Decode, Encode};
    let certificate = x509_cert::Certificate::from_der(der)
        .map_err(|_| Rejected("Invalid attestation certificate"))?;
    let spki = certificate
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|_| Rejected("Invalid attestation certificate"))?;
    if let Ok(key) = p256::ecdsa::VerifyingKey::from_public_key_der(&spki) {
        return Ok(VerifyingKey::P256(key));
    }
    if let Ok(key) = rsa::RsaPublicKey::from_public_key_der(&spki) {
        return Ok(VerifyingKey::Rsa(key));
    }
    if let Ok(key) = ed25519_dalek::VerifyingKey::from_public_key_der(&spki) {
        return Ok(VerifyingKey::Ed25519(key));
    }
    reject("Unsupported attestation certificate key")
}

fn check_rp_id_hash(data: &AuthenticatorData, rp: &RelyingParty<'_>) -> Checked<()> {
    if data.rp_id_hash != Sha256::digest(rp.id.as_bytes()).as_slice() {
        return reject("Unexpected RP ID hash");
    }
    Ok(())
}

/// The fields of an attestation statement, as `parse_attestation_statement` keeps them.
struct Statement<'a> {
    fields: &'a [(Cbor, Cbor)],
}

impl Statement<'_> {
    fn get(&self, name: &str) -> Option<&Cbor> {
        map_get(self.fields, &Cbor::Text(name.into()))
    }

    /// A truthy value of the field, as Python's `if not statement.x` reads it.
    fn present(&self, name: &str) -> Option<&Cbor> {
        self.get(name).filter(|v| match v {
            Cbor::Null => false,
            Cbor::Bytes(b) => !b.is_empty(),
            Cbor::Text(t) => !t.is_empty(),
            Cbor::Array(a) => !a.is_empty(),
            Cbor::Map(m) => !m.is_empty(),
            Cbor::Integer(i) => i128::from(*i) != 0,
            Cbor::Bool(b) => *b,
            _ => true,
        })
    }

    fn certificates(&self) -> Checked<Option<Vec<&[u8]>>> {
        match self.present("x5c") {
            None => Ok(None),
            Some(Cbor::Array(items)) => items
                .iter()
                .map(|c| bytes_of(Some(c)).ok_or(Rejected("x5c")))
                .collect::<Checked<Vec<_>>>()
                .map(Some),
            Some(_) => reject("x5c"),
        }
    }
}

const STATEMENT_FIELDS: [&str; 7] = [
    "sig", "x5c", "response", "alg", "ver", "certInfo", "pubArea",
];

/// `verify_registration_response`.
pub fn verify_registration(
    rp: &RelyingParty<'_>,
    credential: &Value,
    expected_challenge: &[u8],
) -> Checked<Registered> {
    let (_raw_id, parts) = credential_fields(credential, &["clientDataJSON", "attestationObject"])?;
    let (client_data, attestation_bytes) = (&parts[0], &parts[1]);
    check_client_data(client_data, "webauthn.create", expected_challenge, rp)?;
    let Cbor::Map(attestation) = parse_cbor(attestation_bytes)? else {
        return reject("attestationObject was not a dict");
    };
    let fmt = map_get(&attestation, &Cbor::Text("fmt".into())).ok_or(Rejected("missing fmt"))?;
    let auth_data_bytes = bytes_of(map_get(&attestation, &Cbor::Text("authData".into())))
        .ok_or(Rejected("missing authData"))?;
    let data = parse_authenticator_data(auth_data_bytes)?;
    let empty = Vec::new();
    let statement_fields = match map_get(&attestation, &Cbor::Text("attStmt".into())) {
        None => &empty,
        Some(Cbor::Map(fields)) => fields,
        Some(_) => return reject("attStmt was not a map"),
    };
    let statement = Statement {
        fields: statement_fields,
    };
    check_rp_id_hash(&data, rp)?;
    if !data.up {
        return reject("User presence was required");
    }
    let attested = data.attested.as_ref().ok_or(Rejected(
        "Authenticator did not provide attested credential data",
    ))?;
    if attested.credential_id.is_empty() {
        return reject("Authenticator did not provide a credential ID");
    }
    if attested.public_key.is_empty() {
        return reject("Authenticator did not provide a credential public key");
    }
    if attested.aaguid.is_empty() {
        return reject("Authenticator did not provide an AAGUID");
    }
    let key = decode_public_key(&attested.public_key)?;
    if !SUPPORTED_ALGS
        .iter()
        .any(|alg| i128::from(*alg) == key.alg())
    {
        return reject("Unsupported credential public key alg");
    }
    let client_data_hash = Sha256::digest(client_data);
    match fmt {
        Cbor::Text(fmt) if fmt == "none" => {
            if STATEMENT_FIELDS
                .iter()
                .any(|f| statement.get(f).is_some_and(|v| *v != Cbor::Null))
            {
                return reject("None attestation had unexpected attestation statement");
            }
        }
        Cbor::Text(fmt) if fmt == "packed" => {
            let signature = bytes_of(statement.present("sig")).ok_or(Rejected("missing sig"))?;
            let alg = int(statement.present("alg")).ok_or(Rejected("missing alg"))?;
            let mut signed = auth_data_bytes.to_vec();
            signed.extend_from_slice(&client_data_hash);
            match statement.certificates()? {
                Some(certificates) => {
                    let key = certificate_key(certificates[0])?;
                    verify_signature(&key, alg, signature, &signed)?;
                }
                None => {
                    if key.alg() != alg {
                        return reject(
                            "Credential public key alg did not equal attestation statement alg",
                        );
                    }
                    verify_signature(&verifying_key(&key)?, alg, signature, &signed)?;
                }
            }
        }
        Cbor::Text(fmt) if fmt == "fido-u2f" => {
            let signature = bytes_of(statement.present("sig")).ok_or(Rejected("missing sig"))?;
            let certificates = statement
                .certificates()?
                .ok_or(Rejected("missing certificate"))?;
            if certificates.len() > 1 {
                return reject("Attestation statement contained too many certificates");
            }
            if attested.aaguid != [0u8; 16] {
                return reject("AAGUID was not zero");
            }
            let VerifyingKey::P256(leaf) = certificate_key(certificates[0])? else {
                return reject("Leaf cert was not a P-256 certificate");
            };
            let CoseKey::Ec2 { x, y, .. } = &key else {
                return reject("Credential public key was not EC2");
            };
            let mut signed = vec![0x00];
            signed.extend_from_slice(&data.rp_id_hash);
            signed.extend_from_slice(&client_data_hash);
            signed.extend_from_slice(&attested.credential_id);
            signed.push(0x04);
            signed.extend_from_slice(x);
            signed.extend_from_slice(y);
            verify_signature(
                &VerifyingKey::P256(leaf),
                i128::from(ALG_ES256),
                signature,
                &signed,
            )?;
        }
        _ => return reject("Unsupported attestation type"),
    }
    check_backup_flags(&data)?;
    Ok(Registered {
        credential_id: attested.credential_id.clone(),
        public_key: attested.public_key.clone(),
        sign_count: data.sign_count,
        backed_up: data.bs,
    })
}

/// `verify_authentication_response` against a stored key and sign count.
pub fn verify_authentication(
    rp: &RelyingParty<'_>,
    credential: &Value,
    expected_challenge: &[u8],
    public_key: &str,
    current_sign_count: i64,
) -> Checked<Asserted> {
    let (_raw_id, parts) = credential_fields(
        credential,
        &["clientDataJSON", "authenticatorData", "signature"],
    )?;
    match credential["response"].get("userHandle") {
        None | Some(Value::Null) => {}
        Some(Value::String(handle)) => {
            decode(handle)?;
        }
        Some(_) => return reject("Credential response had unexpected userHandle"),
    }
    let (client_data, auth_data_bytes, signature) = (&parts[0], &parts[1], &parts[2]);
    check_client_data(client_data, "webauthn.get", expected_challenge, rp)?;
    let data = parse_authenticator_data(auth_data_bytes)?;
    check_rp_id_hash(&data, rp)?;
    if !data.up {
        return reject("User was not present during authentication");
    }
    let count = i64::from(data.sign_count);
    if (count > 0 || current_sign_count > 0) && count <= current_sign_count {
        return reject("Response sign count was not greater than current count");
    }
    let mut signed = auth_data_bytes.clone();
    signed.extend_from_slice(&Sha256::digest(client_data));
    let key = decode_public_key(&decode(public_key)?)?;
    verify_signature(&verifying_key(&key)?, key.alg(), signature, &signed)?;
    check_backup_flags(&data)?;
    Ok(Asserted {
        new_sign_count: data.sign_count,
        user_verified: data.uv,
    })
}

/// The COSE algorithm of a stored credential's public key, when it is a key this service verifies sign-ins with.
pub fn stored_key_algorithm(public_key: &str) -> Result<i64, Rejected> {
    let key = decode_public_key(&decode(public_key)?)?;
    verifying_key(&key)?;
    i64::try_from(key.alg()).map_err(|_| Rejected("Unsupported COSE algorithm"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RP: RelyingParty<'static> = RelyingParty {
        id: "localhost",
        name: "Mist Config Guardian",
        origin: "http://localhost:4200",
    };

    #[test]
    fn base64url_decodes_as_python_does() {
        assert_eq!(encode(&decode("AAE").unwrap()), "AAE");
        assert_eq!(encode(&decode("A+/=").unwrap()), "A-8");
        assert_eq!(decode("!!").unwrap(), Vec::<u8>::new());
        assert!(decode("AAAAA").is_err());
    }

    #[test]
    fn options_have_py_webauthn_shapes() {
        let (options, challenge) = registration_options(
            &RP,
            "65a1f0000000000000000001",
            "a@example.net",
            "A",
            &["A+/=".into()],
        )
        .unwrap();
        assert_eq!(challenge.len(), 64);
        assert_eq!(options["user"]["id"], "NjVhMWYwMDAwMDAwMDAwMDAwMDAwMDAx");
        assert_eq!(
            options["excludeCredentials"],
            json!([{ "id": "A-8", "type": "public-key" }])
        );
        let keys: Vec<_> = options.as_object().unwrap().keys().cloned().collect();
        assert_eq!(
            keys,
            [
                "rp",
                "user",
                "challenge",
                "pubKeyCredParams",
                "timeout",
                "excludeCredentials",
                "authenticatorSelection",
                "attestation"
            ]
        );
    }
}
