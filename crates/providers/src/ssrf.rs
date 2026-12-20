use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use nbd_streamer::build_rustls_client_config;
use reqwest::Client;
use url::{Host, Url};

use crate::error::ProviderError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpCidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl IpCidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let normalized = normalize_ip(ip);
        match (self, normalized) {
            (IpCidr::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *network,
            (IpCidr::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *network,
            _ => false,
        }
    }
}

impl FromStr for IpCidr {
    type Err = ProviderError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        let (addr_part, prefix_part) = trimmed
            .split_once('/')
            .ok_or_else(|| ProviderError::SsrfBlocked(format!("invalid cidr {trimmed}")))?;
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| ProviderError::SsrfBlocked(format!("invalid cidr prefix {trimmed}")))?;
        match addr_part
            .parse::<IpAddr>()
            .map_err(|_| ProviderError::SsrfBlocked(format!("invalid cidr ip {trimmed}")))?
        {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(ProviderError::SsrfBlocked(format!(
                        "ipv4 prefix out of range {trimmed}"
                    )));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                Ok(IpCidr::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(ProviderError::SsrfBlocked(format!(
                        "ipv6 prefix out of range {trimmed}"
                    )));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                Ok(IpCidr::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SsrfPolicy {
    pub server_allow_private_lan: bool,
    pub allowed_cidrs: Vec<IpCidr>,
    pub cluster_node_ips: Vec<IpAddr>,
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn is_always_blocked_v4(v4: Ipv4Addr) -> Option<&'static str> {
    let o = v4.octets();
    if o[0] == 127 {
        return Some("loopback 127.0.0.0/8");
    }
    if o[0] == 0 {
        return Some("unspecified 0.0.0.0/8");
    }
    if o[0] == 169 && o[1] == 254 {
        return Some("link-local/metadata 169.254.0.0/16");
    }
    if o[0] >= 224 && o[0] <= 239 {
        return Some("multicast 224.0.0.0/4");
    }
    if o[0] == 10 && o[1] == 244 {
        return Some("kubernetes pod cidr 10.244.0.0/16");
    }
    if o[0] == 10 && o[1] >= 96 && o[1] <= 111 {
        return Some("kubernetes service cidr 10.96.0.0/12");
    }
    if o[0] == 100 && o[1] >= 64 && o[1] <= 127 {
        return Some("cgnat/talos 100.64.0.0/16");
    }
    None
}

fn is_private_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
}

fn is_always_blocked_v6(v6: Ipv6Addr) -> Option<&'static str> {
    if v6.is_loopback() {
        return Some("loopback ::1");
    }
    if v6.is_unspecified() {
        return Some("unspecified ::");
    }
    if v6.is_multicast() {
        return Some("multicast ff00::/8");
    }
    let seg0 = v6.segments()[0];
    if (seg0 & 0xffc0) == 0xfe80 {
        return Some("link-local fe80::/10");
    }
    None
}

fn is_private_v6(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

pub fn validate_ip(
    ip: IpAddr,
    policy: &SsrfPolicy,
    req_allow_private_lan: bool,
) -> Result<(), ProviderError> {
    let normalized = normalize_ip(ip);
    if policy
        .cluster_node_ips
        .iter()
        .any(|node_ip| normalize_ip(*node_ip) == normalized)
    {
        return Err(ProviderError::SsrfBlocked(format!(
            "cluster node ip {normalized} is forbidden"
        )));
    }

    let is_private = match normalized {
        IpAddr::V4(v4) => {
            if let Some(reason) = is_always_blocked_v4(v4) {
                return Err(ProviderError::SsrfBlocked(format!(
                    "ip {normalized} blocked ({reason})"
                )));
            }
            is_private_v4(v4)
        }
        IpAddr::V6(v6) => {
            if let Some(reason) = is_always_blocked_v6(v6) {
                return Err(ProviderError::SsrfBlocked(format!(
                    "ip {normalized} blocked ({reason})"
                )));
            }
            is_private_v6(v6)
        }
    };

    if is_private {
        if !(policy.server_allow_private_lan && req_allow_private_lan) {
            return Err(ProviderError::SsrfBlocked(format!(
                "private LAN ip {normalized} requires server and request allow_private_lan opt-in"
            )));
        }
        if !policy.allowed_cidrs.is_empty()
            && !policy.allowed_cidrs.iter().any(|cidr| cidr.contains(normalized))
        {
            return Err(ProviderError::SsrfBlocked(format!(
                "private LAN ip {normalized} is outside allowed_cidrs"
            )));
        }
    }

    Ok(())
}

pub async fn resolve_and_pin_url(
    raw_url: &str,
    policy: &SsrfPolicy,
    req_allow_private_lan: bool,
    allow_http_for_tests: bool,
) -> Result<(Url, Vec<SocketAddr>), ProviderError> {
    let parsed = Url::parse(raw_url.trim())
        .map_err(|_| ProviderError::SsrfBlocked("invalid endpoint url".to_string()))?;
    match parsed.scheme() {
        "https" => {}
        "http" if allow_http_for_tests => {}
        other => {
            return Err(ProviderError::SsrfBlocked(format!(
                "scheme {other} is not allowed; https required"
            )));
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ProviderError::SsrfBlocked(
            "embedded credentials in endpoint url are forbidden".to_string(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ProviderError::SsrfBlocked(
            "query and fragment components in endpoint url are forbidden".to_string(),
        ));
    }
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| ProviderError::SsrfBlocked("endpoint url missing port".to_string()))?;
    let host = parsed
        .host()
        .ok_or_else(|| ProviderError::SsrfBlocked("endpoint url missing host".to_string()))?;

    let addrs: Vec<SocketAddr> = match host {
        Host::Ipv4(v4) => vec![SocketAddr::new(IpAddr::V4(v4), port)],
        Host::Ipv6(v6) => vec![SocketAddr::new(IpAddr::V6(v6), port)],
        Host::Domain(domain) => tokio::net::lookup_host((domain, port))
            .await
            .map_err(|e| ProviderError::Http(format!("dns lookup failed for {domain}: {e}")))?
            .collect(),
    };

    if addrs.is_empty() {
        return Err(ProviderError::SsrfBlocked(
            "endpoint host resolved to zero addresses".to_string(),
        ));
    }

    for addr in &addrs {
        validate_ip(addr.ip(), policy, req_allow_private_lan)?;
    }

    Ok((parsed, addrs))
}

pub async fn build_pinned_https_client(
    raw_url: &str,
    policy: &SsrfPolicy,
    req_allow_private_lan: bool,
    ca_pem: Option<&str>,
    tls_fingerprint_sha256: Option<&str>,
) -> Result<(Client, Url), ProviderError> {
    let (parsed, addrs) = resolve_and_pin_url(raw_url, policy, req_allow_private_lan, false).await?;
    build_pinned_https_client_with_addrs(parsed, &addrs, ca_pem, tls_fingerprint_sha256)
}

pub fn build_pinned_https_client_with_addrs(
    parsed: Url,
    addrs: &[SocketAddr],
    ca_pem: Option<&str>,
    tls_fingerprint_sha256: Option<&str>,
) -> Result<(Client, Url), ProviderError> {
    let tls_cfg = build_rustls_client_config(ca_pem, tls_fingerprint_sha256)
        .map_err(ProviderError::TlsConfig)?;
    let mut builder = Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30));

    if let Some(host_str) = parsed.host_str() {
        if !host_str.is_empty() && !addrs.is_empty() {
            builder = builder.resolve_to_addrs(host_str, addrs);
        }
    }

    let client = builder
        .build()
        .map_err(|e| ProviderError::Http(e.to_string()))?;
    Ok((client, parsed))
}
