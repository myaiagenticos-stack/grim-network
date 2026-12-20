//! Target scope policy: expand target specs and refuse public targets
//! unless the operator explicitly authorized them.
//!
//! Private / loopback / link-local targets are always allowed. Any public
//! address in the expanded set requires `authorized == true`. On rejection
//! `targets` is empty so callers cannot scan a refused scope by accident.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};

/// Hard cap on hosts one scope may expand to.
pub const MAX_HOSTS: usize = 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct ScopeResult {
    pub ok: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub targets: Vec<String>,
}

/// Expand one target spec: single IP, CIDR (`10.0.0.0/30`), last-octet
/// range (`192.168.1.1-254`), or hostname (resolved, all answers kept).
/// Errors if expansion would exceed `max` hosts.
pub fn expand_targets(spec: &str, max: usize) -> Result<Vec<String>, String> {
    let spec = spec.trim();
    if spec.len() > 512 {
        return Err("target spec too long".to_string());
    }
    if spec.is_empty() {
        return Err("empty target spec".to_string());
    }

    // CIDR notation (IPv4 or IPv6).
    if let Some((addr, prefix)) = spec.split_once('/') {
        if let Ok(ip) = addr.parse::<IpAddr>() {
            let prefix: u32 = prefix
                .parse()
                .map_err(|_| format!("invalid CIDR prefix in '{}'", spec))?;
            return expand_cidr(ip, prefix, max, spec);
        }
        // hostname/24 style is not supported natively; fall through to error below.
        return Err(format!("invalid CIDR target '{}'", spec));
    }

    // Last-octet range: a.b.c.1-254
    if let Some(hosts) = expand_octet_range(spec, max)? {
        return Ok(hosts);
    }

    // Plain IP literal.
    if let Ok(ip) = spec.parse::<IpAddr>() {
        return Ok(vec![ip.to_string()]);
    }

    // Hostname: resolve every answer; each is classified by validate_scope.
    let mut addrs: Vec<String> = Vec::new();
    let lookup = (spec, 0u16)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve '{}': {}", spec, e))?;
    for sa in lookup {
        let s = sa.ip().to_string();
        if !addrs.contains(&s) {
            addrs.push(s);
        }
    }
    if addrs.is_empty() {
        return Err(format!("cannot resolve '{}': no addresses", spec));
    }
    if addrs.len() > max {
        return Err(format!(
            "'{}' resolves to {} addresses, over cap {}",
            spec,
            addrs.len(),
            max
        ));
    }
    Ok(addrs)
}

fn expand_cidr(ip: IpAddr, prefix: u32, max: usize, spec: &str) -> Result<Vec<String>, String> {
    match ip {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return Err(format!("invalid IPv4 CIDR prefix in '{}'", spec));
            }
            let host_bits = 32 - prefix;
            let count: u64 = 1u64 << host_bits;
            // Usable hosts: exclude network/broadcast except /31 and /32.
            let usable = if prefix >= 31 { count } else { count - 2 };
            if usable > max as u64 {
                return Err(format!(
                    "'{}' expands to {} hosts, over cap {}",
                    spec, usable, max
                ));
            }
            let base = u32::from(v4)
                & if prefix == 0 {
                    0
                } else {
                    u32::MAX << host_bits
                };
            let (start, end) = if prefix >= 31 {
                (base, base + count as u32 - 1)
            } else {
                (base + 1, base + count as u32 - 2)
            };
            Ok((start..=end)
                .map(|n| Ipv4Addr::from(n).to_string())
                .collect())
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return Err(format!("invalid IPv6 CIDR prefix in '{}'", spec));
            }
            let host_bits = 128 - prefix;
            if host_bits >= 64 {
                return Err(format!(
                    "'{}' expands to far more than cap {} hosts",
                    spec, max
                ));
            }
            let count: u128 = 1u128 << host_bits;
            if count > max as u128 {
                return Err(format!(
                    "'{}' expands to {} hosts, over cap {}",
                    spec, count, max
                ));
            }
            let mask: u128 = if prefix == 0 {
                0
            } else {
                u128::MAX << host_bits
            };
            let base = u128::from(v6) & mask;
            Ok((0..count)
                .map(|n| Ipv6Addr::from(base + n).to_string())
                .collect())
        }
    }
}

/// `a.b.c.1-254` -> host list. Ok(None) if spec is not range-shaped.
fn expand_octet_range(spec: &str, max: usize) -> Result<Option<Vec<String>>, String> {
    let parts: Vec<&str> = spec.split('.').collect();
    if parts.len() != 4 {
        return Ok(None);
    }
    let mut octets = [0u8; 3];
    for (i, p) in parts[..3].iter().enumerate() {
        match p.parse::<u8>() {
            Ok(v) => octets[i] = v,
            Err(_) => return Ok(None),
        }
    }
    let Some((lo, hi)) = parts[3].split_once('-') else {
        return Ok(None);
    };
    let lo: u8 = lo
        .parse()
        .map_err(|_| format!("invalid range start in '{}'", spec))?;
    let hi: u8 = hi
        .parse()
        .map_err(|_| format!("invalid range end in '{}'", spec))?;
    if lo > hi {
        return Err(format!("range start > end in '{}'", spec));
    }
    let count = (hi - lo) as usize + 1;
    if count > max {
        return Err(format!(
            "'{}' expands to {} hosts, over cap {}",
            spec, count, max
        ));
    }
    Ok(Some(
        (lo..=hi)
            .map(|last| format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], last))
            .collect(),
    ))
}

/// True for loopback / private / link-local / unspecified / documentation-
/// free local ranges that never need public-scan authorization.
fn is_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
            // NOTE: CGNAT 100.64.0.0/10 is deliberately NOT local — it is
            // carrier/ISP shared space, not the operator's LAN, so it
            // requires explicit authorization like any public range.
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                // unique-local fc00::/7
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                // link-local fe80::/10
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Validate + expand a list of target specs against the scope policy.
pub fn validate_scope(targets: &[String], authorized: bool) -> ScopeResult {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut expanded: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    if targets.is_empty() {
        errors.push("no targets given".to_string());
    }
    if targets.len() > 64 {
        // Bound total work: thousands of duplicate CIDR specs were a
        // CPU DoS (58s for 2000 duplicate /22 specs before this cap).
        errors.push("too many target specs (max 64)".to_string());
        return ScopeResult {
            ok: false,
            errors,
            warnings,
            targets: Vec::new(),
        };
    }

    for spec in targets {
        match expand_targets(spec, MAX_HOSTS) {
            Ok(hosts) => {
                for h in hosts {
                    if seen.insert(h.clone()) {
                        expanded.push(h);
                    }
                }
            }
            Err(e) => errors.push(e),
        }
        if expanded.len() > MAX_HOSTS {
            errors.push(format!("scope expands to more than {} hosts", MAX_HOSTS));
            break;
        }
    }

    let mut public: Vec<String> = Vec::new();
    for h in &expanded {
        if let Ok(ip) = h.parse::<IpAddr>() {
            if !is_local(&ip) {
                public.push(h.clone());
            }
        }
    }

    if !public.is_empty() {
        if authorized {
            warnings.push(format!(
                "public target(s) authorized by operator: {}",
                public.join(", ")
            ));
        } else {
            errors.push(format!(
                "public target(s) require explicit authorization (--authorized): {}",
                public.join(", ")
            ));
        }
    }

    let ok = errors.is_empty();
    ScopeResult {
        ok,
        errors,
        warnings,
        // Rejected scope yields no targets: callers cannot scan it by accident.
        targets: if ok { expanded } else { Vec::new() },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn loopback_and_private_ok() {
        let r = validate_scope(&v(&["127.0.0.1", "192.168.1.10", "::1"]), false);
        assert!(r.ok, "errors: {:?}", r.errors);
        assert_eq!(r.targets.len(), 3);
    }

    #[test]
    fn public_blocked_without_authorization() {
        let r = validate_scope(&v(&["8.8.8.8"]), false);
        assert!(!r.ok);
        assert!(r.targets.is_empty(), "rejected scope must yield no targets");
        assert!(r.errors.iter().any(|e| e.contains("authorization")));
    }

    #[test]
    fn public_allowed_with_authorization() {
        let r = validate_scope(&v(&["8.8.8.8"]), true);
        assert!(r.ok, "errors: {:?}", r.errors);
        assert_eq!(r.targets, v(&["8.8.8.8"]));
        assert!(!r.warnings.is_empty());
    }

    #[test]
    fn mixed_scope_blocked_by_one_public() {
        let r = validate_scope(&v(&["127.0.0.1", "8.8.4.4"]), false);
        assert!(!r.ok);
        assert!(r.targets.is_empty());
    }

    #[test]
    fn cidr_slash30_usable_hosts() {
        let hosts = expand_targets("10.0.0.0/30", MAX_HOSTS).unwrap();
        assert_eq!(hosts, v(&["10.0.0.1", "10.0.0.2"]));
        let r = validate_scope(&v(&["10.0.0.0/30"]), false);
        assert!(r.ok);
        assert_eq!(r.targets.len(), 2);
    }

    #[test]
    fn cidr_cap_enforced() {
        // /8 = ~16M hosts, way over the 1024 cap.
        assert!(expand_targets("10.0.0.0/8", MAX_HOSTS).is_err());
        let r = validate_scope(&v(&["10.0.0.0/8"]), false);
        assert!(!r.ok);
        assert!(r.targets.is_empty());
        // /22 = 1022 usable, fits; /21 = 2046, does not.
        assert!(expand_targets("10.0.0.0/22", MAX_HOSTS).is_ok());
        assert!(expand_targets("10.0.0.0/21", MAX_HOSTS).is_err());
    }

    #[test]
    fn octet_range() {
        let hosts = expand_targets("192.168.1.1-3", MAX_HOSTS).unwrap();
        assert_eq!(hosts, v(&["192.168.1.1", "192.168.1.2", "192.168.1.3"]));
        assert!(expand_targets("192.168.1.9-2", MAX_HOSTS).is_err());
    }

    #[test]
    fn hostname_localhost_resolves_local() {
        let r = validate_scope(&v(&["localhost"]), false);
        assert!(r.ok, "errors: {:?}", r.errors);
        assert!(!r.targets.is_empty());
        for t in &r.targets {
            let ip: IpAddr = t.parse().unwrap();
            assert!(ip.is_loopback(), "localhost resolved to {}", t);
        }
    }

    #[test]
    fn audit_regressions() {
        // CGNAT is ISP space, not LAN: needs authorization
        assert!(!validate_scope(&v(&["100.64.1.1"]), false).ok);
        assert!(validate_scope(&v(&["100.64.1.1"]), true).ok);
        // spec-count cap kills duplicate-CIDR CPU DoS
        let many = vec!["10.0.0.0/22".to_string(); 2000];
        let r = validate_scope(&many, false);
        assert!(!r.ok && r.targets.is_empty());
        // IPv4-mapped public IPv6 stays public
        assert!(!validate_scope(&v(&["::ffff:8.8.8.8"]), false).ok);
    }

    #[test]
    fn invalid_specs_error() {
        assert!(expand_targets("", MAX_HOSTS).is_err());
        assert!(expand_targets("10.0.0.0/33", MAX_HOSTS).is_err());
        let r = validate_scope(&[], false);
        assert!(!r.ok);
    }
}
