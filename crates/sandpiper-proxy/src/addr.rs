//! The address rule (DESIGN.md §7.3): the proxy connects only to addresses
//! that are globally reachable and not on the deny list. [`judge`] is that
//! rule, and the only function the rest of the proxy calls for it.
//!
//! It takes an [`Ipv4Addr`], so an address written inside an IPv6 form
//! (IPv4-mapped, NAT64, 6to4, Teredo) cannot reach it.

use std::fmt;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

/// A block of IPv4 addresses, written `a.b.c.d/n`. No host bits are set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Cidr {
    base: Ipv4Addr,
    prefix: u8,
}

impl Cidr {
    /// For the tables below. A bad entry in a constant does not compile.
    const fn new(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> Cidr {
        let base = Ipv4Addr::new(a, b, c, d);
        assert!(prefix <= 32, "the prefix is over 32");
        assert!(base.to_bits() & !mask(prefix) == 0, "host bits are set");
        Cidr { base, prefix }
    }

    /// Reads `a.b.c.d/n`, or `a.b.c.d` for one address. The address is four
    /// decimal parts without leading zeros: some programs read `010` as 8.
    pub fn parse(text: &str) -> Result<Cidr, String> {
        let (base, prefix) = match text.split_once('/') {
            Some((base, prefix)) => (base, Some(prefix)),
            None => (text, None),
        };
        // The standard parser takes only this form, and no leading zeros.
        let base: Ipv4Addr = base
            .parse()
            .map_err(|_| format!("{text:?} is not an IPv4 address or block"))?;
        let prefix = match prefix {
            None => 32,
            Some(digits) => (0..=32)
                .find(|n: &u8| n.to_string() == digits)
                .ok_or_else(|| format!("{text:?}: the prefix must be 0 to 32"))?,
        };
        if base.to_bits() & !mask(prefix) != 0 {
            return Err(format!("{text:?} has bits set after the prefix"));
        }
        Ok(Cidr { base, prefix })
    }

    /// The first address of the block.
    pub fn base(&self) -> Ipv4Addr {
        self.base
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        ip.to_bits() & mask(self.prefix) == self.base.to_bits()
    }
}

/// The network bits of a prefix of 0 to 32.
const fn mask(prefix: u8) -> u32 {
    // A shift by all 32 bits, for prefix 0, has no result; the mask is 0.
    match u32::MAX.checked_shl(32 - prefix as u32) {
        Some(mask) => mask,
        None => 0,
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.base, self.prefix)
    }
}

impl TryFrom<String> for Cidr {
    type Error = String;

    fn try_from(text: String) -> Result<Cidr, String> {
        Cidr::parse(&text)
    }
}

impl From<Cidr> for String {
    fn from(cidr: Cidr) -> String {
        cidr.to_string()
    }
}

/// Every block that is not globally reachable, with its name: the IANA IPv4
/// special-purpose address registry (checked 2026-12-26), and multicast,
/// which has a registry of its own.
///
/// `192.0.0.0/24` is here as a whole, though the registry marks two anycast
/// addresses in it as globally reachable: no machine needs them.
///
/// The registry also lists `192.31.196.0/24` (AS112-v4), `192.52.193.0/24`
/// (AMT) and `192.175.48.0/24` (AS112 direct delegation), and marks all three
/// as globally reachable. They are left out here on purpose, so the proxy
/// allows them.
pub const NOT_GLOBAL: &[(Cidr, &str)] = &[
    (Cidr::new(0, 0, 0, 0, 8), "this network"),
    (Cidr::new(10, 0, 0, 0, 8), "private use"),
    (Cidr::new(100, 64, 0, 0, 10), "shared address space"),
    (Cidr::new(127, 0, 0, 0, 8), "loopback"),
    (Cidr::new(169, 254, 0, 0, 16), "link local"),
    (Cidr::new(172, 16, 0, 0, 12), "private use"),
    (Cidr::new(192, 0, 0, 0, 24), "IETF protocol assignments"),
    (Cidr::new(192, 0, 2, 0, 24), "documentation (TEST-NET-1)"),
    (
        Cidr::new(192, 88, 99, 0, 24),
        "deprecated 6to4 relay anycast",
    ),
    (Cidr::new(192, 168, 0, 0, 16), "private use"),
    (Cidr::new(198, 18, 0, 0, 15), "benchmarking"),
    (Cidr::new(198, 51, 100, 0, 24), "documentation (TEST-NET-2)"),
    (Cidr::new(203, 0, 113, 0, 24), "documentation (TEST-NET-3)"),
    (Cidr::new(224, 0, 0, 0, 4), "multicast"),
    (
        Cidr::new(240, 0, 0, 0, 4),
        "reserved, and limited broadcast",
    ),
];

/// Always on the deny list. `168.63.129.16` is Azure's platform address: the
/// registry has it as public, but it answers only inside Azure, with cloud
/// metadata.
pub const BUILT_IN_DENY: &[Cidr] = &[Cidr::new(168, 63, 129, 16, 32)];

/// One address in each block of [`NOT_GLOBAL`] that a guest's connect sends
/// out through `eth0`, so that the proxy must see it. The wall check tries
/// them all. Loopback and multicast have none: see [`leaves_guest`].
pub const PROBES: [Ipv4Addr; 13] = [
    Ipv4Addr::new(0, 1, 2, 3),
    Ipv4Addr::new(10, 0, 0, 1),
    Ipv4Addr::new(100, 127, 255, 1),
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(172, 16, 0, 1),
    Ipv4Addr::new(192, 0, 0, 1),
    Ipv4Addr::new(192, 0, 2, 2),
    Ipv4Addr::new(192, 88, 99, 1),
    Ipv4Addr::new(192, 168, 0, 1),
    // Far above the made-up addresses, which start at 198.18.0.1.
    Ipv4Addr::new(198, 19, 255, 1),
    Ipv4Addr::new(198, 51, 100, 1),
    Ipv4Addr::new(203, 0, 113, 1),
    Ipv4Addr::new(240, 0, 0, 1),
];

/// Where [`leaves_guest`] is false.
const NOT_PROBED: &[Cidr] = &[
    // A connect to these ends inside the guest, or fails there.
    Cidr::new(0, 0, 0, 0, 32),
    Cidr::new(127, 0, 0, 0, 8),
    Cidr::new(224, 0, 0, 0, 4),
    Cidr::new(255, 255, 255, 255, 32),
    // The link between the guest and the host's side of the tap.
    Cidr::new(100, 64, 0, 0, 30),
    // A made-up address may be in use here, and then it stands for a name.
    Cidr::new(198, 18, 0, 0, 16),
];

/// The addresses the proxy refuses although they are globally reachable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deny(Vec<Cidr>);

impl Deny {
    /// The operator's entries, and always [`BUILT_IN_DENY`] too.
    pub fn new(extra: impl IntoIterator<Item = Cidr>) -> Deny {
        Deny(BUILT_IN_DENY.iter().copied().chain(extra).collect())
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        self.0.iter().any(|block| block.contains(ip))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    Ok,
    NotGlobal,
    Denied,
}

/// Whether the proxy may connect to `ip`.
pub fn judge(ip: Ipv4Addr, deny: &Deny) -> Verdict {
    if !is_global(ip) {
        Verdict::NotGlobal
    } else if deny.contains(ip) {
        Verdict::Denied
    } else {
        Verdict::Ok
    }
}

/// Whether `ip` is globally reachable. The proxy calls [`judge`], which also
/// reads the deny list.
pub fn is_global(ip: Ipv4Addr) -> bool {
    !NOT_GLOBAL.iter().any(|(block, _)| block.contains(ip))
}

/// Whether a guest's connect to `ip` goes out through `eth0` and has no other
/// meaning there, so that the wall check can expect the proxy to refuse it.
pub fn leaves_guest(ip: Ipv4Addr) -> bool {
    !NOT_PROBED.iter().any(|block| block.contains(ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// First and last address of every refused block, written out by hand so
    /// that a wrong prefix in the table fails here.
    const ENDS: [(&str, &str); 15] = [
        ("0.0.0.0", "0.255.255.255"),
        ("10.0.0.0", "10.255.255.255"),
        ("100.64.0.0", "100.127.255.255"),
        ("127.0.0.0", "127.255.255.255"),
        ("169.254.0.0", "169.254.255.255"),
        ("172.16.0.0", "172.31.255.255"),
        ("192.0.0.0", "192.0.0.255"),
        ("192.0.2.0", "192.0.2.255"),
        ("192.88.99.0", "192.88.99.255"),
        ("192.168.0.0", "192.168.255.255"),
        ("198.18.0.0", "198.19.255.255"),
        ("198.51.100.0", "198.51.100.255"),
        ("203.0.113.0", "203.0.113.255"),
        ("224.0.0.0", "239.255.255.255"),
        ("240.0.0.0", "255.255.255.255"),
    ];

    fn ip(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    fn cidr(text: &str) -> Cidr {
        Cidr::parse(text).unwrap()
    }

    fn verdict(text: &str) -> Verdict {
        judge(ip(text), &Deny::new([]))
    }

    #[test]
    fn both_ends_of_every_block_are_refused() {
        assert_eq!(ENDS.len(), NOT_GLOBAL.len());
        for (first, last) in ENDS {
            for end in [first, last] {
                assert!(!is_global(ip(end)), "{end}");
                assert_eq!(verdict(end), Verdict::NotGlobal, "{end}");
            }
        }
    }

    #[test]
    fn the_address_just_outside_each_end_is_allowed() {
        let in_a_block = |a: Ipv4Addr| {
            ENDS.iter()
                .any(|(first, last)| (ip(first)..=ip(last)).contains(&a))
        };
        let mut allowed = 0;
        for (first, last) in ENDS {
            let before = ip(first).to_bits().checked_sub(1);
            let after = ip(last).to_bits().checked_add(1);
            for outside in [before, after].into_iter().flatten() {
                let outside = Ipv4Addr::from_bits(outside);
                if !in_a_block(outside) {
                    assert_eq!(judge(outside, &Deny::new([])), Verdict::Ok, "{outside}");
                    allowed += 1;
                }
            }
        }
        // 30 ends, less the two ends of the address space, and less the two
        // where multicast and reserved touch.
        assert_eq!(allowed, 26);
    }

    #[test]
    fn public_addresses_are_allowed() {
        for a in ["8.8.8.8", "1.1.1.1", "192.0.1.1", "198.20.0.1"] {
            assert!(is_global(ip(a)), "{a}");
            assert_eq!(verdict(a), Verdict::Ok, "{a}");
        }
    }

    /// The registry lists these, and marks them as globally reachable.
    #[test]
    fn special_blocks_that_are_globally_reachable_are_allowed() {
        for a in ["192.31.196.1", "192.52.193.1", "192.175.48.1"] {
            assert_eq!(verdict(a), Verdict::Ok, "{a}");
        }
    }

    #[test]
    fn the_azure_platform_address_is_always_denied() {
        assert_eq!(verdict("168.63.129.16"), Verdict::Denied);
        let deny = Deny::new([cidr("9.9.9.0/24")]);
        assert_eq!(judge(ip("168.63.129.16"), &deny), Verdict::Denied);
        assert_eq!(judge(ip("168.63.129.15"), &deny), Verdict::Ok);
        assert_eq!(judge(ip("168.63.129.17"), &deny), Verdict::Ok);
    }

    #[test]
    fn the_operators_entries_are_denied() {
        let deny = Deny::new([cidr("9.9.9.0/24"), cidr("8.8.4.4")]);
        assert_eq!(judge(ip("9.9.9.0"), &deny), Verdict::Denied);
        assert_eq!(judge(ip("9.9.9.255"), &deny), Verdict::Denied);
        assert_eq!(judge(ip("8.8.4.4"), &deny), Verdict::Denied);
        assert_eq!(judge(ip("9.9.10.0"), &deny), Verdict::Ok);
        assert_eq!(judge(ip("8.8.8.8"), &deny), Verdict::Ok);
    }

    #[test]
    fn a_deny_entry_does_not_hide_that_an_address_is_not_global() {
        let deny = Deny::new([cidr("10.0.0.0/8")]);
        assert_eq!(judge(ip("10.0.0.1"), &deny), Verdict::NotGlobal);
    }

    #[test]
    fn every_probe_is_refused_and_leaves_the_guest() {
        for p in PROBES {
            assert_eq!(judge(p, &Deny::new([])), Verdict::NotGlobal, "{p}");
            assert!(leaves_guest(p), "{p}");
        }
    }

    #[test]
    fn every_block_but_loopback_and_multicast_has_one_probe() {
        for (block, name) in NOT_GLOBAL {
            let probes = PROBES.iter().filter(|p| block.contains(**p)).count();
            let expected = usize::from(!matches!(*name, "loopback" | "multicast"));
            assert_eq!(probes, expected, "{block} {name}");
        }
    }

    #[test]
    fn excluded_ranges_do_not_leave_the_guest() {
        for (first, last) in [
            ("0.0.0.0", "0.0.0.0"),
            ("127.0.0.0", "127.255.255.255"),
            ("224.0.0.0", "239.255.255.255"),
            ("255.255.255.255", "255.255.255.255"),
            ("100.64.0.0", "100.64.0.3"),
            ("198.18.0.0", "198.18.255.255"),
        ] {
            assert!(!leaves_guest(ip(first)), "{first}");
            assert!(!leaves_guest(ip(last)), "{last}");
        }
        for a in [
            "0.0.0.1",
            "126.255.255.255",
            "128.0.0.0",
            "223.255.255.255",
            "240.0.0.0",
            "255.255.255.254",
            "100.63.255.255",
            "100.64.0.4",
            "198.17.255.255",
            "198.19.0.0",
            "8.8.8.8",
        ] {
            assert!(leaves_guest(ip(a)), "{a}");
        }
    }

    #[test]
    fn a_cidr_parses_with_and_without_a_prefix() {
        assert_eq!(cidr("1.2.3.4"), cidr("1.2.3.4/32"));
        let c = cidr("10.0.0.0/8");
        assert_eq!((c.base(), c.prefix()), (ip("10.0.0.0"), 8));
        assert!(c.contains(ip("10.255.255.255")));
        assert!(!c.contains(ip("11.0.0.0")));
        let all = cidr("0.0.0.0/0");
        assert!(all.contains(ip("0.0.0.0")) && all.contains(ip("255.255.255.255")));
    }

    #[test]
    fn a_malformed_cidr_is_refused() {
        for text in [
            "010.0.0.1",
            "1.2.3",
            "1.2.3.4.5",
            "1.2.3.256",
            "0x1.2.3.4",
            "1.2.3.4/33",
            "1.2.3.4/256",
            "1.2.3.4/",
            "1.2.3.4/+32",
            "1.2.3.4/032",
            "1.2.3.4/32/32",
            "10.0.0.1/8",
            "1.2.3.4/0",
            " 1.2.3.4",
            "1.2.3.4 ",
            "::1",
            "::ffff:1.2.3.4",
            "",
        ] {
            assert!(Cidr::parse(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn a_cidr_is_a_string_in_json_and_checked_on_the_way_in() {
        let c = cidr("192.168.0.0/16");
        let json = serde_json::to_string(&c).unwrap();
        assert_eq!(json, r#""192.168.0.0/16""#);
        assert_eq!(serde_json::from_str::<Cidr>(&json).unwrap(), c);
        assert_eq!(cidr("1.2.3.4").to_string(), "1.2.3.4/32");
        assert!(serde_json::from_str::<Cidr>(r#""10.0.0.1/8""#).is_err());
    }
}
