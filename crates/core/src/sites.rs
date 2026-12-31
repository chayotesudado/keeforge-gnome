//! Which stored websites match a web origin. The rules, and their IDs in the
//! comments, are those of KeeForge's SiteMatching package; its conformance
//! fixtures are run in `tests/bridge.rs`.
use std::net::Ipv6Addr;

/// A host in the form sites are compared in.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SiteHost(pub String);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Match {
    Exact,
    Possible,
}

/// Whether the text before `://` is a URL scheme.
fn scheme(text: &str) -> Option<&str> {
    let s = &text[..text.find("://")?];
    (s.starts_with(|c: char| c.is_ascii_alphabetic()) && s.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))).then_some(s)
}

impl SiteHost {
    pub fn parse(value: &str) -> Option<Self> {
        // H1: browsers read `\` as `/` in web addresses.
        let text = value.trim().replace('\\', "/");
        let rest = match scheme(&text) {
            Some(s) if s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https") => &text[s.len() + 3..],
            Some(_) => return None,
            None => &text,
        };
        let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
        let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let (host, port) = if let Some(v6) = host_port.strip_prefix('[') {
            let (h, after) = v6.split_once(']')?;
            (h, after.strip_prefix(':').or(after.is_empty().then_some(""))?)
        } else {
            let (h, p) = host_port.split_once(':').unwrap_or((host_port, ""));
            (h, p)
        };
        if !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if host_port.starts_with('[') && host.contains(':') {
            host.parse::<Ipv6Addr>().ok()?;
            return Some(SiteHost(host.to_ascii_lowercase()));
        }
        if host.chars().any(|c| c.is_whitespace() || c.is_control() || "<>\"{}|^`[]".contains(c)) {
            return None;
        }
        let ascii = if host.is_ascii() { host.to_owned() } else { idna::domain_to_ascii(host).ok()? };
        // Some characters turn into a space or a separator on the way, which browsers refuse.
        if ascii.chars().any(|c| c.is_whitespace() || c.is_control() || "/?#@:%<>\"{}|^`[]".contains(c)) && !host.is_ascii() {
            return None;
        }
        let name = normalize(&ascii);
        (!name.is_empty()).then_some(SiteHost(name))
    }

    /// H5: the public suffix plus one label; addresses, single labels and bare suffixes have none.
    fn registrable(&self) -> Option<&str> {
        registrable(&self.0)
    }
}

fn normalize(host: &str) -> String {
    let host = host.to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    match host.strip_prefix("www.") {
        Some(rest) if registrable(rest).is_some() => rest.into(), // H4
        _ => host.into(),
    }
}

fn is_ip(host: &str) -> bool {
    // H6: like browsers, any host whose last label is a number.
    let last = host.rsplit('.').next().unwrap_or("");
    host.contains(':')
        || (!last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()))
        || last.strip_prefix("0x").is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub(crate) fn registrable_domain(host: &str) -> Option<&str> {
    registrable(host)
}

fn registrable(host: &str) -> Option<&str> {
    if is_ip(host) || host.split('.').filter(|l| !l.is_empty()).count() < 2 {
        return None;
    }
    psl::domain_str(host)
}

/// S2: older saves stored an Apple App ID as the address. It is never a website.
fn is_app_id(value: &str) -> bool {
    let mut labels = value.trim().split('.');
    let team = labels.next().unwrap_or("");
    let rest: Vec<_> = labels.collect();
    team.len() == 10
        && team.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        && !rest.is_empty()
        && rest.iter().all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

/// How an entry's websites relate to an origin.
pub fn match_urls(urls: &[&str], origin: &SiteHost) -> Option<Match> {
    let hosts: Vec<_> = urls.iter().filter(|u| !is_app_id(u)).filter_map(|u| SiteHost::parse(u)).collect();
    if hosts.contains(origin) {
        return Some(Match::Exact);
    }
    let domain = origin.registrable()?; // T3
    hosts.iter().any(|h| h.registrable() == Some(domain)).then_some(Match::Possible)
}

/// The origins the browser bridge accepts: a bare `https` origin, or `http` on this computer.
pub fn valid_origin(origin: &str) -> bool {
    if !origin.bytes().all(|b| (0x21..0x7f).contains(&b) && !b"\\%/?#@".contains(&b) || b == b'/') {
        return false;
    }
    let (https, authority) = match (origin.strip_prefix("https://"), origin.strip_prefix("http://")) {
        (Some(a), _) => (true, a),
        (_, Some(a)) => (false, a),
        _ => return false,
    };
    if authority.contains('/') {
        return false;
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let Some((h, after)) = v6.split_once(']') else { return false };
        if h.parse::<Ipv6Addr>().is_err() {
            return false;
        }
        let port = match (after.strip_prefix(':'), after.is_empty()) {
            (Some(p), _) => Some(p),
            (None, true) => None,
            _ => return false,
        };
        (&authority[..h.len() + 2], port)
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if host.is_empty() || host.len() > 2048 || (!host.starts_with('[') && host.contains(|c| "<>\"{}|^`[]".contains(c))) {
        return false;
    }
    if let Some(p) = port {
        // A port too large to parse counts as no port, as in the Mac app.
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u64>().is_ok_and(|n| n > 65_535) {
            return false;
        }
    }
    https || ["localhost", "127.0.0.1", "[::1]"].iter().any(|l| host.eq_ignore_ascii_case(l))
}
