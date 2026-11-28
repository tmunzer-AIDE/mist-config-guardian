//! The client address behind a proxy, as uvicorn's `ProxyHeadersMiddleware` finds it for the Python API.
//!
//! When the connecting peer is trusted (`FORWARDED_ALLOW_IPS`: addresses, networks or `*`, default `127.0.0.1`), the
//! client is the last address in `X-Forwarded-For` that is not trusted itself, or the first one when every address is.
//! Throttling, the sessions list and webhook receipts all record that address. `X-Forwarded-Proto` is not read:
//! nothing in the API depends on the scheme a request came in with.

use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::Response;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// The client's address as `request.client.host` gives it; `None` without a peer. Behind a trusted proxy it is
/// whatever the proxy wrote, which need not be an IP address.
#[derive(Debug, Clone)]
pub struct ClientHost(pub Option<String>);

/// `_TrustedHosts`.
#[derive(Debug, Default)]
pub struct Trusted {
    always: bool,
    addresses: Vec<IpAddr>,
    networks: Vec<(IpAddr, u8)>,
    literals: Vec<String>,
}

impl Trusted {
    pub fn parse(value: &str) -> Self {
        let mut trusted = Self::default();
        if value.trim() == "*" {
            trusted.always = true;
            return trusted;
        }
        for host in value.split(',').map(str::trim) {
            let parsed = match host.split_once('/') {
                Some((address, prefix)) => {
                    network(address, prefix).map(|n| trusted.networks.push(n))
                }
                None => host.parse().ok().map(|a| trusted.addresses.push(a)),
            };
            if parsed.is_none() {
                trusted.literals.push(host.to_string());
            }
        }
        trusted
    }

    pub fn contains(&self, host: &str) -> bool {
        if self.always {
            return true;
        }
        if host.is_empty() {
            return false;
        }
        match host.parse::<IpAddr>() {
            Ok(ip) => {
                self.addresses.contains(&ip)
                    || self
                        .networks
                        .iter()
                        .any(|&(base, bits)| in_network(ip, base, bits))
            }
            Err(_) => self.literals.iter().any(|l| l == host),
        }
    }

    /// `get_trusted_client_address`, the host only.
    pub fn client(&self, forwarded_for: &str) -> String {
        let hosts: Vec<&str> = forwarded_for.split(',').map(str::trim).collect();
        if !self.always {
            for host in hosts.iter().rev() {
                let host = host_of(host);
                if !self.contains(&host) {
                    return host;
                }
            }
        }
        host_of(hosts[0])
    }
}

/// `ipaddress.ip_network(value)`: strict, so an address with host bits set is not a network.
fn network(address: &str, prefix: &str) -> Option<(IpAddr, u8)> {
    let base: IpAddr = address.parse().ok()?;
    let width = if base.is_ipv4() { 32 } else { 128 };
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let bits: u8 = prefix.parse().ok()?;
    if u32::from(bits) > width || masked(base, bits) != bits_of(base) {
        return None;
    }
    Some((base, bits))
}

fn bits_of(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

fn masked(ip: IpAddr, bits: u8) -> u128 {
    let width = if ip.is_ipv4() { 32 } else { 128 };
    let value = bits_of(ip);
    if bits == 0 {
        return 0;
    }
    let shift = width - u32::from(bits);
    if shift >= 128 {
        0
    } else {
        (value >> shift) << shift
    }
}

/// Python compares addresses of one family only: an IPv4 address is never in an IPv6 network.
fn in_network(ip: IpAddr, base: IpAddr, bits: u8) -> bool {
    ip.is_ipv4() == base.is_ipv4() && masked(ip, bits) == masked(base, bits)
}

/// `_parse_host_port`, the host only: a bare address, `host:port`, or `[v6]:port`.
fn host_of(value: &str) -> String {
    if let Some(rest) = value.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return value.to_string();
        };
        let remainder = &rest[end + 1..];
        if remainder.is_empty() || remainder.starts_with(':') {
            return rest[..end].to_string();
        }
        return value.to_string();
    }
    if value.matches(':').count() == 1 {
        let (host, port) = value.rsplit_once(':').unwrap_or((value, ""));
        // Python keeps the whole value when the port is not a number.
        return if port.trim().parse::<i64>().is_ok() {
            host.to_string()
        } else {
            value.to_string()
        };
    }
    value.to_string()
}

/// Record the client's address for the handlers, from the peer or, behind a trusted proxy, from `X-Forwarded-For`.
pub async fn client_address(
    State(trusted): State<Arc<Trusted>>,
    mut request: Request,
    next: Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip().to_string());
    let mut host = peer.clone();
    if let Some(peer) = &peer
        && trusted.contains(peer)
    {
        let values: Vec<String> = request
            .headers()
            .get_all("x-forwarded-for")
            .iter()
            .map(|v| v.as_bytes().iter().map(|&b| char::from(b)).collect())
            .collect();
        if !values.is_empty() {
            let client = trusted.client(&values.join(", "));
            if !client.is_empty() {
                host = Some(client);
            }
        }
    }
    request.extensions_mut().insert(ClientHost(host));
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_client_is_the_last_untrusted_forwarded_address() {
        let trusted = Trusted::parse("10.0.0.0/8, 127.0.0.1, ::1, proxy");
        assert!(trusted.contains("10.42.0.7"));
        assert!(trusted.contains("::1"));
        assert!(trusted.contains("proxy"));
        assert!(!trusted.contains("192.168.1.1"));
        assert!(!trusted.contains(""));
        assert_eq!(
            trusted.client("203.0.113.9, 198.51.100.2, 10.42.0.7"),
            "198.51.100.2"
        );
        assert_eq!(trusted.client("203.0.113.9:5000"), "203.0.113.9");
        assert_eq!(trusted.client("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(trusted.client("2001:db8::1"), "2001:db8::1");
        assert_eq!(trusted.client("host:port"), "host:port");
        // Every address trusted: the first one, as uvicorn takes it.
        assert_eq!(trusted.client("10.1.1.1, 127.0.0.1"), "10.1.1.1");
        assert_eq!(trusted.client(""), "");
    }

    #[test]
    fn networks_are_strict_and_of_one_family() {
        let trusted = Trusted::parse("10.0.0.1/8,fc00::/7,0.0.0.0/0");
        // `10.0.0.1/8` has host bits set, so Python keeps it as a literal.
        assert!(trusted.contains("10.0.0.1/8"));
        assert!(trusted.contains("1.2.3.4"));
        assert!(trusted.contains("fd12::1"));
        assert!(!Trusted::parse("0.0.0.0/0").contains("::1"));
        assert!(Trusted::parse("*").contains("anything"));
        assert_eq!(Trusted::parse("*").client("a, b"), "a");
        assert!(!Trusted::parse("127.0.0.1").contains("127.0.0.2"));
    }
}
