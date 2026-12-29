//! sandpiper's own nftables table (DESIGN.md §7.3), Linux only. It is the
//! second layer behind the machine's own walls: a machine's tap (`sp-0`)
//! stays in the machine's own namespace, and traffic to or from any `sp-…`
//! interface in the host's is refused, so a device attached there by mistake
//! reaches nothing. No other table is touched.
//!
//! The table also limits the egress proxy's own uid. The proxy connects only
//! to globally reachable addresses (§7.3); if its own check has a bug, these
//! rules still keep it off the LAN, this host and cloud metadata.
//!
//! The host agent installs the table at start and compares it with what it
//! installed on a timer. If another program changed or flushed it, the host
//! agent stops starting machines and takes down the links of running ones
//! (DESIGN.md §4.2).

use std::io::{self, Write};
use std::net::SocketAddrV4;
use std::process::{Command, Stdio};

use crate::machines::UID_BASE;

/// The egress proxy's uid: just below the machines' uids.
const PROXY_UID: u32 = UID_BASE - 1;

/// IPv4 ranges the proxy may not reach: those the IANA special-purpose
/// registry marks as not globally reachable, multicast, reserved, and
/// Azure's platform address. In the form nft prints them.
const NOT_FOR_PROXY: [&str; 16] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "168.63.129.16",
];

/// The table's fixed rules. The rules for the proxy's uid follow them, at
/// the end of the `output` chain.
const FIXED: &str = r#"table inet sandpiper {
    chain input {
        type filter hook input priority filter - 10; policy accept;
        iifname "sp-*" counter reject
    }
    chain forward {
        type filter hook forward priority filter - 10; policy accept;
        iifname "sp-*" counter reject
        oifname "sp-*" counter reject
    }
    chain output {
        type filter hook output priority filter - 10; policy accept;
        oifname "sp-*" counter reject
"#;

/// The whole table, in the form nft prints it. The first rule that matches
/// decides, so the resolver, which is often a local address, comes first.
fn table(resolver: Option<SocketAddrV4>) -> String {
    let mut rules = Vec::new();
    if let Some(r) = resolver {
        for proto in ["udp", "tcp"] {
            rules.push(format!(
                "ip daddr {} {proto} dport {} accept",
                r.ip(),
                r.port()
            ));
        }
    }
    rules.push("meta nfproto ipv6 counter reject with icmpv6 port-unreachable".into());
    for range in NOT_FOR_PROXY {
        rules.push(format!(
            "ip daddr {range} counter reject with icmp port-unreachable"
        ));
    }
    rules.push("udp dport != 53 counter reject".into());

    let mut table = FIXED.to_owned();
    for rule in rules {
        table.push_str(&format!("        meta skuid {PROXY_UID} {rule}\n"));
    }
    table.push_str("    }\n}\n");
    table
}

/// Replace sandpiper's table, in one transaction, and return its listing,
/// once it is known to hold exactly the rules above: the listing becomes
/// the baseline the watch compares with, so it must not be taken from a
/// table another program changed in between.
///
/// `resolver` is the upstream resolver the egress proxy may reach. Without
/// one, the proxy's uid reaches no local resolver.
pub fn install(resolver: Option<SocketAddrV4>) -> io::Result<String> {
    let table = table(resolver);
    // Adding first makes the delete safe when the table does not exist yet.
    let script = format!("add table inet sandpiper\ndelete table inet sandpiper\n{table}");
    let mut nft = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| io::Error::other(format!("nft: {e} (install nftables)")))?;
    nft.stdin
        .take()
        .expect("piped")
        .write_all(script.as_bytes())?;
    let out = nft.wait_with_output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "nft could not install the sandpiper table: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let listed = listing()?;
    if normalize(&listed) != normalize(&table) {
        return Err(io::Error::other(format!(
            "the sandpiper table does not hold the rules just installed:\n{listed}"
        )));
    }
    Ok(listed)
}

/// The table's lines without indentation or blank lines.
fn normalize(table: &str) -> Vec<&str> {
    table
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect()
}

/// The table as nft lists it now, without counter values, which change.
pub fn listing() -> io::Result<String> {
    let out = Command::new("nft")
        .args(["-s", "list", "table", "inet", "sandpiper"])
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "the sandpiper table is gone: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use sandpiper_proxy::addr::{BUILT_IN_DENY, Cidr, NOT_GLOBAL};

    use super::*;

    /// All before the proxy's rules.
    const HEAD: &str = r#"table inet sandpiper {
    chain input {
        type filter hook input priority filter - 10; policy accept;
        iifname "sp-*" counter reject
    }
    chain forward {
        type filter hook forward priority filter - 10; policy accept;
        iifname "sp-*" counter reject
        oifname "sp-*" counter reject
    }
    chain output {
        type filter hook output priority filter - 10; policy accept;
        oifname "sp-*" counter reject
"#;

    /// The proxy's rules that do not depend on the resolver.
    const REFUSALS: &str = "        meta skuid 1899999999 meta nfproto ipv6 counter reject with icmpv6 port-unreachable
        meta skuid 1899999999 ip daddr 0.0.0.0/8 counter reject with icmp port-unreachable
        meta skuid 1899999999 ip daddr 10.0.0.0/8 counter reject with icmp port-unreachable
        meta skuid 1899999999 ip daddr 100.64.0.0/10 counter reject with icmp port-unreachable
        meta skuid 1899999999 ip daddr 127.0.0.0/8 counter reject with icmp port-unreachable
        meta skuid 1899999999 ip daddr 169.254.0.0/16 counter reject with icmp port-unreachable
        meta skuid 1899999999 ip daddr 172.16.0.0/12 counter reject with icmp port-unreachable
        meta skuid 1899999999 ip daddr 192.0.0.0/24 counter reject with icmp port-unreachable
        meta skuid 1899999999 ip daddr 192.0.2.0/24 counter reject with icmp port-unreachable
        meta skuid 1899999999 ip daddr 192.88.99.0/24 counter reject with icmp port-unreachable
        meta skuid 1899999999 ip daddr 192.168.0.0/16 counter reject with icmp port-unreachable
        meta skuid 1899999999 ip daddr 198.18.0.0/15 counter reject with icmp port-unreachable
        meta skuid 1899999999 ip daddr 198.51.100.0/24 counter reject with icmp port-unreachable
        meta skuid 1899999999 ip daddr 203.0.113.0/24 counter reject with icmp port-unreachable
        meta skuid 1899999999 ip daddr 224.0.0.0/4 counter reject with icmp port-unreachable
        meta skuid 1899999999 ip daddr 240.0.0.0/4 counter reject with icmp port-unreachable
        meta skuid 1899999999 ip daddr 168.63.129.16 counter reject with icmp port-unreachable
        meta skuid 1899999999 udp dport != 53 counter reject
    }
}
";

    /// The table refuses what the proxy itself refuses, so that a bug in the
    /// proxy's check reaches nothing more (D22).
    #[test]
    fn the_ranges_are_the_ones_the_proxy_refuses() {
        let refused: Vec<Cidr> = table(None)
            .lines()
            .filter_map(|line| line.trim().split_once(" ip daddr ")?.1.split_once(' '))
            .map(|(range, _)| Cidr::parse(range).unwrap())
            .collect();
        let want: Vec<Cidr> = NOT_GLOBAL
            .iter()
            .map(|(range, _)| *range)
            .chain(BUILT_IN_DENY.iter().copied())
            .collect();
        assert_eq!(refused, want);
    }

    #[test]
    fn table_without_a_resolver() {
        assert_eq!(table(None), format!("{HEAD}{REFUSALS}"));
    }

    #[test]
    fn table_accepts_the_resolver_before_it_refuses() {
        let resolver = "127.0.0.53:5353".parse().unwrap();
        let accepts = "        meta skuid 1899999999 ip daddr 127.0.0.53 udp dport 5353 accept
        meta skuid 1899999999 ip daddr 127.0.0.53 tcp dport 5353 accept
";
        assert_eq!(table(Some(resolver)), format!("{HEAD}{accepts}{REFUSALS}"));
    }
}
