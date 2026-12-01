//! Side content (`SIDE_CONTENT`, off by default): what Mist keeps behind a URL of an object rather than in it. A
//! map's floorplan, a WLAN's or portal's template and image, a device's photos. Python drops those URLs as
//! read-only fields, so a restored map came back without its floorplan and a guest WLAN without its portal.
//!
//! A snapshot reads each slot's URL, keeps the content once per SHA-256 (`side_content_blobs`) and records what
//! each slot held from then on (`side_content_captures`). Mist signs the URL anew on each read, so a slot whose URL
//! names the same file as before, query aside, is not read again.
//!
//! The URL comes from the organization's own configuration, and some of these fields an administrator can type.
//! So a read never carries the Mist token, follows at most [`MAX_REDIRECTS`] redirects, each checked again, goes
//! only to `https` hosts that resolve to public addresses (and only those of `SIDE_CONTENT_HOSTS` when set), and
//! stops at a size limit.

use crate::capture::{db_error, is_duplicate_key};
use bson::oid::ObjectId;
use bson::spec::BinarySubtype;
use bson::{Binary, doc};
use guardian_core::capture::{PyError, object_id, source_key};
use guardian_core::registry::{ObjectDefinition, Scope};
use guardian_store::Store;
use guardian_store::common::now;
use guardian_store::documents::side_content::{SideContentBlob, SideContentCapture};
use guardian_store::documents::snapshot::{LogicalObject, SnapshotError};
use mongodb::options::FindOneOptions;
use reqwest::Url;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// Redirects followed before a read gives up.
pub const MAX_REDIRECTS: usize = 3;

/// What a slot holds, which decides how it is checked and, on restore, how it is written back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An image, uploaded back as a file.
    Image,
    /// A JSON portal template, written back through the object's `portal_template` endpoint.
    Template,
}

/// One URL field of one object type.
#[derive(Debug)]
pub struct Slot {
    pub scope: Scope,
    pub object_type: &'static str,
    /// The configuration field holding the URL.
    pub field: &'static str,
    /// The slot's name in `side_content_captures`.
    pub name: &'static str,
    pub kind: Kind,
}

const fn slot(
    scope: Scope,
    object_type: &'static str,
    field: &'static str,
    name: &'static str,
    kind: Kind,
) -> Slot {
    Slot {
        scope,
        object_type,
        field,
        name,
        kind,
    }
}

/// Every slot, from the upload endpoints of the public Mist OpenAPI specification.
pub const SLOTS: &[Slot] = &[
    slot(Scope::Site, "maps", "url", "image", Kind::Image),
    slot(
        Scope::Org,
        "wlans",
        "portal_template_url",
        "portal_template",
        Kind::Template,
    ),
    slot(
        Scope::Org,
        "wlans",
        "portal_image",
        "portal_image",
        Kind::Image,
    ),
    slot(
        Scope::Site,
        "wlans",
        "portal_template_url",
        "portal_template",
        Kind::Template,
    ),
    slot(
        Scope::Site,
        "wlans",
        "portal_image",
        "portal_image",
        Kind::Image,
    ),
    slot(
        Scope::Org,
        "pskportals",
        "template_url",
        "portal_template",
        Kind::Template,
    ),
    slot(
        Scope::Org,
        "pskportals",
        "bg_image_url",
        "portal_image",
        Kind::Image,
    ),
    slot(
        Scope::Org,
        "nacportals",
        "template_url",
        "portal_template",
        Kind::Template,
    ),
    slot(
        Scope::Org,
        "nacportals",
        "bg_image_url",
        "portal_image",
        Kind::Image,
    ),
    slot(Scope::Site, "devices", "image1_url", "image1", Kind::Image),
    slot(Scope::Site, "devices", "image2_url", "image2", Kind::Image),
    slot(Scope::Site, "devices", "image3_url", "image3", Kind::Image),
];

/// The slots of one definition.
pub fn slots_of(definition: &ObjectDefinition) -> impl Iterator<Item = &'static Slot> + '_ {
    SLOTS
        .iter()
        .filter(move |s| s.scope == definition.scope && s.object_type == definition.key)
}

/// How side content is read.
#[derive(Debug, Clone)]
pub struct SideContentSettings {
    /// `SIDE_CONTENT_HOSTS`: when not empty, the only hosts read from, each with its subdomains.
    pub allowed_hosts: Vec<String>,
    /// Lets tests read from a local server over plain HTTP. Never set from the environment.
    pub allow_private_addresses: bool,
    /// Use the environment's HTTP proxy settings.
    pub use_proxy: bool,
    /// Whether the environment names an HTTPS proxy (`HTTPS_PROXY` or `ALL_PROXY`). Behind one, a host the local
    /// resolver cannot find is left to the proxy, as the request will be.
    pub proxy_configured: bool,
    pub max_image_bytes: usize,
    pub max_template_bytes: usize,
    pub timeout: Duration,
}

impl SideContentSettings {
    pub fn new(allowed_hosts: Vec<String>) -> Self {
        Self {
            allowed_hosts,
            allow_private_addresses: false,
            use_proxy: true,
            proxy_configured: proxy_configured(|name| std::env::var(name).ok()),
            max_image_bytes: 10 * 1024 * 1024,
            max_template_bytes: 1024 * 1024,
            timeout: Duration::from_secs(30),
        }
    }

    fn limit(&self, kind: Kind) -> usize {
        match kind {
            Kind::Image => self.max_image_bytes,
            Kind::Template => self.max_template_bytes,
        }
    }
}

/// Content read from a slot's URL and accepted.
#[derive(Debug, Clone, PartialEq)]
pub struct Fetched {
    pub content_type: String,
    pub data: Vec<u8>,
}

/// The URL without its query or fragment: what names the file, as opposed to the signature of one read.
pub fn source_of(url: &Url) -> String {
    let mut source = url.clone();
    source.set_query(None);
    source.set_fragment(None);
    source.to_string()
}

/// `host` is `allowed` or one of its subdomains; any host when none is listed.
pub fn host_allowed(host: &str, allowed: &[String]) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    allowed.is_empty()
        || allowed.iter().any(|a| {
            let a = a.trim().trim_start_matches('.').to_ascii_lowercase();
            !a.is_empty() && (host == a || host.ends_with(&format!(".{a}")))
        })
}

/// An address on the public internet: not loopback, private, link-local, shared, reserved or multicast.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || a == 0
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (b == 18 || b == 19))
                || a >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
                || (first == 0x2001 && v6.segments()[1] == 0x0db8))
        }
    }
}

/// Whether the environment names a proxy for `https` requests, as reqwest reads it.
pub fn proxy_configured(lookup: impl Fn(&str) -> Option<String>) -> bool {
    ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
        .iter()
        .any(|name| lookup(name).is_some_and(|value| !value.trim().is_empty()))
}

/// The addresses a URL's host may be reached at, or why it may not be read from at all. Behind a proxy, a host the
/// local resolver cannot find is the proxy's to resolve, so no address is returned for it; one it finds must still be
/// public.
async fn reachable(url: &Url, settings: &SideContentSettings) -> Result<Vec<SocketAddr>, String> {
    let plain_allowed = settings.allow_private_addresses && url.scheme() == "http";
    if url.scheme() != "https" && !plain_allowed {
        return Err("only https addresses are read".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("an address with credentials is not read".into());
    }
    let Some(host) = url.host_str() else {
        return Err("the address has no host".into());
    };
    if !host_allowed(host, &settings.allowed_hosts) {
        return Err(format!("{host} is not one of SIDE_CONTENT_HOSTS"));
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let literal = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .ok();
    let proxied = settings.use_proxy && settings.proxy_configured;
    let addresses: Vec<SocketAddr> = match literal {
        Some(ip) => vec![SocketAddr::new(ip, port)],
        None => match tokio::net::lookup_host((host, port)).await {
            Ok(found) => found.collect(),
            Err(_) if proxied => Vec::new(),
            Err(_) => return Err(format!("{host} could not be resolved")),
        },
    };
    if addresses.is_empty() && !proxied {
        return Err(format!("{host} could not be resolved"));
    }
    if !settings.allow_private_addresses && !addresses.iter().all(|a| is_public(a.ip())) {
        return Err(format!("{host} resolves to an address that is not public"));
    }
    Ok(addresses)
}

/// The image type its first bytes say, whatever the server called it.
pub fn sniff_image(data: &[u8]) -> Option<&'static str> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if data.starts_with(b"\xff\xd8\xff") {
        Some("image/jpeg")
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

/// The content, if it is what the slot holds.
pub fn accept(kind: Kind, declared: Option<&str>, data: Vec<u8>) -> Result<Fetched, String> {
    if data.is_empty() {
        return Err("the content is empty".into());
    }
    let declared = declared
        .and_then(|t| t.split(';').next())
        .map(|t| t.trim().to_ascii_lowercase());
    match kind {
        Kind::Image => {
            let content_type = match sniff_image(&data) {
                Some(sniffed) => sniffed.to_string(),
                None if declared.as_deref() == Some("image/svg+xml")
                    && String::from_utf8_lossy(&data[..data.len().min(1024)]).contains("<svg") =>
                {
                    "image/svg+xml".to_string()
                }
                None => return Err("the content is not a PNG, JPEG, GIF, WebP or SVG image".into()),
            };
            Ok(Fetched { content_type, data })
        }
        Kind::Template => match serde_json::from_slice::<Value>(&data) {
            Ok(Value::Object(_)) => Ok(Fetched {
                content_type: "application/json".into(),
                data,
            }),
            _ => Err("the content is not a JSON object".into()),
        },
    }
}

/// Read one slot's URL. The error never repeats the URL, whose query may be a signature.
pub async fn fetch(
    settings: &SideContentSettings,
    url: &str,
    kind: Kind,
) -> Result<Fetched, String> {
    let mut url = Url::parse(url).map_err(|_| "the field does not hold an address".to_string())?;
    let limit = settings.limit(kind);
    for _ in 0..=MAX_REDIRECTS {
        let addresses = reachable(&url, settings).await?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(settings.timeout)
            .timeout(settings.timeout);
        if !settings.use_proxy {
            // Connect to the addresses just checked, so a second lookup cannot answer differently.
            builder = builder
                .no_proxy()
                .resolve_to_addrs(url.host_str().unwrap_or_default(), &addresses);
        }
        let client = builder.build().map_err(|e| e.to_string())?;
        let mut response = client
            .get(url.clone())
            .send()
            .await
            .map_err(|_| "the address could not be read".to_string())?;
        let status = response.status();
        if status.is_redirection() {
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|l| l.to_str().ok())
                .ok_or("a redirect named no address")?;
            url = url
                .join(location)
                .map_err(|_| "a redirect named no address".to_string())?;
            continue;
        }
        if status != reqwest::StatusCode::OK {
            return Err(format!("the address answered {}", status.as_u16()));
        }
        if response
            .content_length()
            .is_some_and(|length| length > limit as u64)
        {
            return Err(format!("the content is larger than {limit} bytes"));
        }
        let declared = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|t| t.to_str().ok())
            .map(str::to_string);
        let mut data = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "the content could not be read".to_string())?
        {
            if data.len() + chunk.len() > limit {
                return Err(format!("the content is larger than {limit} bytes"));
            }
            data.extend_from_slice(&chunk);
        }
        return accept(kind, declared.as_deref(), data);
    }
    Err(format!("more than {MAX_REDIRECTS} redirects"))
}

/// The SHA-256 of some content, in lowercase hex.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn string_at<'c>(configuration: &'c Map<String, Value>, field: &str) -> Option<&'c str> {
    match configuration.get(field) {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim()),
        _ => None,
    }
}

/// Where a slot is written: the object's path, then the slot's name, which is also the endpoint's last segment
/// (`/maps/{id}/image`, `/wlans/{id}/portal_template`, `/devices/{id}/image1`). None for a site object without its
/// site.
pub fn write_path(
    slot: &Slot,
    object_id: &str,
    org_id: &str,
    site_id: Option<&str>,
) -> Option<String> {
    let scope = match slot.scope {
        Scope::Org => format!("/api/v1/orgs/{org_id}"),
        Scope::Site => format!("/api/v1/sites/{}", site_id.filter(|s| !s.is_empty())?),
    };
    Some(format!(
        "{scope}/{}/{object_id}/{}",
        slot.object_type, slot.name
    ))
}

/// The body a portal template is put with: a WLAN's endpoint takes it under `portal_template`, a portal's takes it
/// as it is. A template read back in either form is put in the form its endpoint takes.
pub fn template_body(slot: &Slot, template: Map<String, Value>) -> Map<String, Value> {
    let wrapped =
        template.len() == 1 && matches!(template.get("portal_template"), Some(Value::Object(_)));
    match (slot.object_type == "wlans", wrapped) {
        (true, true) | (false, false) => template,
        (true, false) => {
            let mut body = Map::new();
            body.insert("portal_template".into(), Value::Object(template));
            body
        }
        (false, true) => match template.into_iter().next() {
            Some((_, Value::Object(inner))) => inner,
            _ => unreachable!("a wrapped template holds one object"),
        },
    }
}

/// What one slot of an object held at `at` (inclusive), or held last when `at` is none.
pub async fn capture_at(
    store: &Store,
    logical_object_id: ObjectId,
    slot: &str,
    at: Option<bson::DateTime>,
) -> Result<Option<SideContentCapture>, PyError> {
    let mut filter = doc! { "logical_object_id": logical_object_id, "slot": slot };
    if let Some(at) = at {
        filter.insert("captured_at", doc! { "$lte": at });
    }
    store
        .collection::<SideContentCapture>()
        .find_one(filter)
        .with_options(
            FindOneOptions::builder()
                .sort(doc! { "captured_at": -1, "_id": -1 })
                .build(),
        )
        .await
        .map_err(db_error)
}

/// Records side content during one snapshot.
pub struct SideContentRecorder<'a> {
    pub store: &'a Store,
    pub settings: &'a SideContentSettings,
    pub organization_id: ObjectId,
    pub snapshot_id: Option<ObjectId>,
}

impl SideContentRecorder<'_> {
    async fn keep_blob(&self, sha256: &str, fetched: &Fetched) -> Result<(), PyError> {
        let blob = SideContentBlob {
            id: sha256.to_string(),
            content_type: fetched.content_type.clone(),
            size: fetched.data.len() as i64,
            data: Binary {
                subtype: BinarySubtype::Generic,
                bytes: fetched.data.clone(),
            },
            created_at: now(),
        };
        match self
            .store
            .collection::<SideContentBlob>()
            .insert_one(&blob)
            .await
        {
            Ok(_) => Ok(()),
            Err(error) if is_duplicate_key(&error) => Ok(()),
            Err(error) => Err(db_error(error)),
        }
    }

    async fn record(
        &self,
        logical_object_id: ObjectId,
        slot: &Slot,
        source: Option<String>,
        content: Option<(&str, &Fetched)>,
    ) -> Result<(), PyError> {
        let capture = SideContentCapture {
            id: ObjectId::new(),
            organization_id: self.organization_id,
            logical_object_id,
            slot: slot.name.to_string(),
            source,
            sha256: content.map(|(sha, _)| sha.to_string()),
            content_type: content.map(|(_, f)| f.content_type.clone()),
            size: content.map(|(_, f)| f.data.len() as i64),
            snapshot_id: self.snapshot_id,
            captured_at: now(),
        };
        self.store
            .collection::<SideContentCapture>()
            .insert_one(&capture)
            .await
            .map(|_| ())
            .map_err(db_error)
    }

    /// Record every slot of one object just captured. What could not be read is added to `errors`, and the slot
    /// keeps what it last held.
    pub async fn capture_object(
        &self,
        definition: &ObjectDefinition,
        configuration: &Map<String, Value>,
        site_id: Option<&str>,
        errors: &mut Vec<SnapshotError>,
    ) -> Result<(), PyError> {
        let mut slots = slots_of(definition).peekable();
        if slots.peek().is_none() {
            return Ok(());
        }
        let mist_object_id = object_id(configuration, definition, site_id);
        let Some(logical) = self
            .store
            .collection::<LogicalObject>()
            .find_one(doc! {
                "organization_id": self.organization_id,
                "object_type": &definition.key,
                "source_key": source_key(definition, site_id, &mist_object_id),
            })
            .await
            .map_err(db_error)?
        else {
            return Ok(());
        };
        for slot in slots {
            let latest = capture_at(self.store, logical.id, slot.name, None).await?;
            let held = latest.as_ref().and_then(|c| c.sha256.as_deref());
            let Some(url) = string_at(configuration, slot.field) else {
                if held.is_some() {
                    self.record(logical.id, slot, None, None).await?;
                }
                continue;
            };
            let source = Url::parse(url).ok().map(|u| source_of(&u));
            if held.is_some()
                && source.is_some()
                && latest.as_ref().and_then(|c| c.source.as_ref()) == source.as_ref()
            {
                continue;
            }
            let fetched = match fetch(self.settings, url, slot.kind).await {
                Ok(fetched) => fetched,
                Err(message) => {
                    errors.push(SnapshotError {
                        object_type: definition.key.clone(),
                        scope_id: site_id.map(str::to_string),
                        message: format!(
                            "The {} of {} was not backed up: {message}",
                            slot.name.replace('_', " "),
                            logical.name
                        ),
                        retryable: true,
                    });
                    continue;
                }
            };
            let sha256 = sha256_hex(&fetched.data);
            self.keep_blob(&sha256, &fetched).await?;
            match latest {
                // The same content under a new name: only where it is read from changed.
                Some(latest) if latest.sha256.as_deref() == Some(sha256.as_str()) => {
                    self.store
                        .collection::<SideContentCapture>()
                        .update_one(
                            doc! { "_id": latest.id },
                            doc! { "$set": { "source": source } },
                        )
                        .await
                        .map_err(db_error)?;
                }
                _ => {
                    self.record(logical.id, slot, source, Some((&sha256, &fetched)))
                        .await?
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_proxy_is_named_by_the_variables_reqwest_reads_for_https() {
        let with = |pairs: &'static [(&'static str, &'static str)]| {
            proxy_configured(move |name| {
                pairs
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| value.to_string())
            })
        };
        assert!(with(&[("HTTPS_PROXY", "http://proxy:3128")]));
        assert!(with(&[("https_proxy", "http://proxy:3128")]));
        assert!(with(&[("ALL_PROXY", "http://proxy:3128")]));
        assert!(with(&[("all_proxy", "http://proxy:3128")]));
        assert!(!with(&[("HTTPS_PROXY", " ")]));
        assert!(!with(&[("HTTP_PROXY", "http://proxy:3128")]));
        assert!(!with(&[]));
    }

    #[tokio::test]
    async fn behind_a_proxy_a_host_the_local_resolver_cannot_find_is_left_to_it() {
        // `.invalid` never resolves.
        let url = Url::parse("https://files.guardian-test.invalid/map.png").unwrap();
        let settings = |use_proxy, proxy_configured| SideContentSettings {
            use_proxy,
            proxy_configured,
            ..SideContentSettings::new(Vec::new())
        };
        assert_eq!(reachable(&url, &settings(true, true)).await, Ok(Vec::new()));
        for (use_proxy, proxy_configured) in [(true, false), (false, true), (false, false)] {
            assert_eq!(
                reachable(&url, &settings(use_proxy, proxy_configured)).await,
                Err("files.guardian-test.invalid could not be resolved".to_string())
            );
        }
        // An address the host does name is still checked, proxy or not.
        let private = Url::parse("https://10.0.0.8/map.png").unwrap();
        assert_eq!(
            reachable(&private, &settings(true, true)).await,
            Err("10.0.0.8 resolves to an address that is not public".to_string())
        );
    }

    #[test]
    fn every_slot_names_a_type_the_registry_knows() {
        for slot in SLOTS {
            let definition =
                guardian_core::registry::get_definition(slot.scope.as_str(), slot.object_type)
                    .unwrap_or_else(|| panic!("{}", slot.object_type));
            assert_eq!(
                slots_of(definition).filter(|s| s.name == slot.name).count(),
                1
            );
        }
    }

    #[test]
    fn the_source_leaves_out_the_signature() {
        let url =
            Url::parse("https://files.example.com/maps/a.png?Expires=1&Signature=x#top").unwrap();
        assert_eq!(source_of(&url), "https://files.example.com/maps/a.png");
    }

    #[test]
    fn hosts_match_with_their_subdomains_only() {
        let allowed = vec!["mist.com".to_string(), ".s3.amazonaws.com".to_string()];
        assert!(host_allowed("mist.com", &allowed));
        assert!(host_allowed("API.Mist.com.", &allowed));
        assert!(host_allowed("bucket.s3.amazonaws.com", &allowed));
        assert!(!host_allowed("evilmist.com", &allowed));
        assert!(!host_allowed("mist.com.evil.net", &allowed));
        assert!(host_allowed("anything.example", &[]));
        assert!(!host_allowed("anything.example", &[" ".to_string()]));
    }

    #[test]
    fn only_public_addresses_are_read() {
        for private in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "192.0.0.8",
            "198.18.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "224.0.0.1",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!is_public(private.parse().unwrap()), "{private}");
        }
        for public in [
            "52.1.2.3",
            "100.128.0.1",
            "8.8.8.8",
            "2600:1f18::1",
            "::ffff:52.1.2.3",
        ] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
    }

    #[test]
    fn images_are_known_by_their_bytes() {
        let png = b"\x89PNG\r\n\x1a\nrest".to_vec();
        assert_eq!(
            accept(Kind::Image, Some("binary/octet-stream"), png.clone()).unwrap(),
            Fetched {
                content_type: "image/png".into(),
                data: png
            }
        );
        assert_eq!(sniff_image(b"\xff\xd8\xff\xe0"), Some("image/jpeg"));
        assert_eq!(sniff_image(b"GIF89a.."), Some("image/gif"));
        assert_eq!(sniff_image(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        assert!(accept(Kind::Image, Some("image/png"), b"<html>".to_vec()).is_err());
        let svg = b"<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\"/>".to_vec();
        assert_eq!(
            accept(Kind::Image, Some("image/svg+xml; charset=utf-8"), svg)
                .unwrap()
                .content_type,
            "image/svg+xml"
        );
        assert!(accept(Kind::Image, Some("text/html"), b"<svg/>".to_vec()).is_err());
        assert!(
            accept(
                Kind::Image,
                Some("image/svg+xml"),
                b"<html></html>".to_vec()
            )
            .is_err()
        );
        assert_eq!(
            accept(Kind::Image, Some("image/png"), Vec::new()).unwrap_err(),
            "the content is empty"
        );
        assert_eq!(
            accept(Kind::Template, None, Vec::new()).unwrap_err(),
            "the content is empty"
        );
    }

    #[test]
    fn templates_are_json_objects() {
        assert_eq!(
            accept(
                Kind::Template,
                Some("text/plain"),
                br#"{"title":"Hi"}"#.to_vec()
            )
            .unwrap()
            .content_type,
            "application/json"
        );
        assert!(accept(Kind::Template, None, b"[1]".to_vec()).is_err());
        assert!(accept(Kind::Template, None, b"<html>".to_vec()).is_err());
    }

    #[tokio::test]
    async fn addresses_that_must_not_be_read_are_refused_before_any_request() {
        let settings = SideContentSettings::new(vec!["example.com".into()]);
        let refused = |url: &'static str| {
            let settings = settings.clone();
            async move { fetch(&settings, url, Kind::Image).await.unwrap_err() }
        };
        assert!(
            refused("http://files.example.com/a.png")
                .await
                .contains("https")
        );
        assert!(refused("file:///etc/passwd").await.contains("https"));
        assert!(
            refused("https://user:pw@files.example.com/a.png")
                .await
                .contains("credentials")
        );
        assert!(
            refused("https://other.net/a.png")
                .await
                .contains("SIDE_CONTENT_HOSTS")
        );
        assert!(refused("not a url").await.contains("address"));
        let open = SideContentSettings::new(Vec::new());
        for local in [
            "https://127.0.0.1/a.png",
            "https://[::1]/a.png",
            "https://169.254.169.254/x",
        ] {
            let error = fetch(&open, local, Kind::Image).await.unwrap_err();
            assert!(error.contains("not public"), "{local}: {error}");
        }
    }
}
