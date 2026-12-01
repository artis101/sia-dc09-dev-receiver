//! Small networking helpers: peer allowlists.

use std::net::IpAddr;

/// An address range in CIDR form (`192.168.1.0/24`, `10.0.0.5`, `fd00::/8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNet {
    addr: u128,
    mask: u128,
    v4: bool,
}

fn to_bits(ip: IpAddr) -> (u128, bool) {
    match ip {
        IpAddr::V4(v4) => (u32::from(v4) as u128, true),
        // Treat IPv4-mapped IPv6 peers (dual-stack sockets) as IPv4.
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => (u32::from(v4) as u128, true),
            None => (u128::from(v6), false),
        },
    }
}

impl IpNet {
    pub fn parse(s: &str) -> Result<IpNet, String> {
        let (addr, len) = match s.split_once('/') {
            Some((a, l)) => (a, Some(l)),
            None => (s, None),
        };
        let ip: IpAddr = addr
            .parse()
            .map_err(|_| format!("invalid IP address {addr:?}"))?;
        let (bits, v4) = to_bits(ip);
        let width: u32 = if v4 { 32 } else { 128 };
        let len: u32 = match len {
            Some(l) => l
                .parse()
                .ok()
                .filter(|n| *n <= width)
                .ok_or_else(|| format!("invalid prefix length in {s:?}"))?,
            None => width,
        };
        let mask = if len == 0 {
            0
        } else {
            let full = if v4 { u32::MAX as u128 } else { u128::MAX };
            full & (full << (width - len))
        };
        Ok(IpNet {
            addr: bits & mask,
            mask,
            v4,
        })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let (bits, v4) = to_bits(ip);
        v4 == self.v4 && bits & self.mask == self.addr
    }
}

/// The address a connection is counted against for per-address limits.
/// An IPv6 host typically controls a whole /64, so those are counted
/// together; IPv4-mapped addresses count as their IPv4 address.
pub fn limit_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6((u128::from(v6) & !u128::from(u64::MAX)).into()),
        },
    }
}

/// `true` if `ip` is permitted: an empty allowlist permits everyone.
pub fn allowed(allow: &[IpNet], ip: IpAddr) -> bool {
    allow.is_empty() || allow.iter().any(|n| n.contains(ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn cidr_matching() {
        let lan = IpNet::parse("192.168.1.0/24").unwrap();
        assert!(lan.contains(ip("192.168.1.77")));
        assert!(!lan.contains(ip("192.168.2.1")));
        assert!(lan.contains(ip("::ffff:192.168.1.5")));
        let host = IpNet::parse("10.0.0.5").unwrap();
        assert!(host.contains(ip("10.0.0.5")) && !host.contains(ip("10.0.0.6")));
        let v6 = IpNet::parse("fd00::/8").unwrap();
        assert!(v6.contains(ip("fd12::1")) && !v6.contains(ip("fe80::1")));
        assert!(!v6.contains(ip("10.0.0.5")));
        assert!(IpNet::parse("0.0.0.0/0").unwrap().contains(ip("8.8.8.8")));
        for bad in ["", "1.2.3", "1.2.3.4/33", "::/129", "x/8"] {
            assert!(IpNet::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn limit_key_groups_ipv6_by_64() {
        assert_eq!(
            limit_key(ip("2001:db8:1:2:aaaa::1")),
            limit_key(ip("2001:db8:1:2:bbbb::9"))
        );
        assert_ne!(
            limit_key(ip("2001:db8:1:2::1")),
            limit_key(ip("2001:db8:1:3::1"))
        );
        assert_eq!(limit_key(ip("::ffff:10.0.0.1")), ip("10.0.0.1"));
        assert_eq!(limit_key(ip("10.0.0.1")), ip("10.0.0.1"));
    }

    #[test]
    fn empty_allowlist_permits_all() {
        assert!(allowed(&[], ip("1.2.3.4")));
        let only = [IpNet::parse("127.0.0.1").unwrap()];
        assert!(allowed(&only, ip("127.0.0.1")));
        assert!(!allowed(&only, ip("1.2.3.4")));
    }
}
