//! Which names and ports one machine may reach (DESIGN.md §7.3), and the
//! made-up address that stands for each name.
//!
//! The DNS answer for an allowed name is an address from `198.18.0.0/15`
//! that the proxy makes up. The guest connects to it, and the proxy maps the
//! address back to the name. So no name is looked up upstream before a
//! connection for it passes the rules.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use sandpiper_policy::host_under;
use serde::{Deserialize, Serialize};

use crate::control::Rule;

/// The most names one machine can hold.
pub const MAX_NAMES: usize = 4096;

/// The made-up address of the first name. The next name gets the next one.
const FIRST_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);

/// Why the proxy denied a name or a connection, as its event says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    BadQuery,
    NameNotAllowed,
    TooManyNames,
    LiteralAddress,
    PortNotAllowed,
    TooManyConnections,
    HelloTimeout,
    NotTls,
    NoSni,
    SniMismatch,
    ResolveFailed,
    AddressNotGlobal,
    AddressDenied,
}

impl Reason {
    /// The string in the event.
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::BadQuery => "bad-query",
            Reason::NameNotAllowed => "name-not-allowed",
            Reason::TooManyNames => "too-many-names",
            Reason::LiteralAddress => "literal-address",
            Reason::PortNotAllowed => "port-not-allowed",
            Reason::TooManyConnections => "too-many-connections",
            Reason::HelloTimeout => "hello-timeout",
            Reason::NotTls => "not-tls",
            Reason::NoSni => "no-sni",
            Reason::SniMismatch => "sni-mismatch",
            Reason::ResolveFailed => "resolve-failed",
            Reason::AddressNotGlobal => "address-not-global",
            Reason::AddressDenied => "address-denied",
        }
    }
}

/// The rules of one machine, and the made-up addresses it has given out. A
/// name keeps its address for the machine's life.
#[derive(Debug)]
pub struct Rules {
    rules: Vec<Rule>,
    /// The name at offset `n` has the address [`FIRST_ADDRESS`] + `n`.
    names: Vec<String>,
    addresses: HashMap<String, Ipv4Addr>,
}

impl Rules {
    /// Exact rule hosts get their addresses here, in rule order, so names
    /// under a `*.` rule cannot take their places.
    pub fn new(rules: Vec<Rule>) -> Rules {
        let mut new = Rules {
            rules,
            names: Vec::new(),
            addresses: HashMap::new(),
        };
        let exact: Vec<String> = new
            .rules
            .iter()
            .filter(|rule| !rule.host.starts_with("*."))
            .map(|rule| rule.host.clone())
            .collect();
        for host in exact {
            // With more exact hosts than places, `name` refuses the rest.
            let _ = new.address(&host);
        }
        new
    }

    /// The made-up address for `host`, which a DNS answer gives. A rule must
    /// cover the host, on any port.
    pub fn name(&mut self, host: &str) -> Result<Ipv4Addr, Reason> {
        if !self.rules.iter().any(|rule| host_under(host, &rule.host)) {
            return Err(Reason::NameNotAllowed);
        }
        self.address(host)
    }

    /// The name that a connection to `ip` is for. A rule must cover that name
    /// and `port`.
    pub fn target(&self, ip: Ipv4Addr, port: u16) -> Result<&str, Reason> {
        let name = self.host(ip).ok_or(Reason::LiteralAddress)?;
        let allowed = self
            .rules
            .iter()
            .any(|rule| rule.port == port && host_under(name, &rule.host));
        if allowed {
            Ok(name)
        } else {
            Err(Reason::PortNotAllowed)
        }
    }

    /// The name that the made-up address `ip` stands for, on any port.
    pub fn host(&self, ip: Ipv4Addr) -> Option<&str> {
        let offset = ip.to_bits().checked_sub(FIRST_ADDRESS.to_bits())?;
        self.names.get(offset as usize).map(String::as_str)
    }

    /// The address of `host`, which gets the next free one the first time.
    fn address(&mut self, host: &str) -> Result<Ipv4Addr, Reason> {
        if let Some(&ip) = self.addresses.get(host) {
            return Ok(ip);
        }
        if self.names.len() >= MAX_NAMES {
            return Err(Reason::TooManyNames);
        }
        let ip = Ipv4Addr::from_bits(FIRST_ADDRESS.to_bits() + self.names.len() as u32);
        self.names.push(host.to_owned());
        self.addresses.insert(host.to_owned(), ip);
        Ok(ip)
    }
}

/// The name in the TLS hello must be the name the guest connected to.
pub fn check_sni(name: &str, sni: &str) -> Result<(), Reason> {
    if sni == name {
        Ok(())
    } else {
        Err(Reason::SniMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(list: &[(&str, u16)]) -> Rules {
        Rules::new(
            list.iter()
                .map(|&(host, port)| Rule {
                    host: host.to_owned(),
                    port,
                })
                .collect(),
        )
    }

    fn ip(c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(198, 18, c, d)
    }

    #[test]
    fn exact_rules_take_their_addresses_first_in_rule_order() {
        let mut rules = rules(&[("*.y.org", 443), ("b.com", 443), ("a.com", 443)]);
        assert_eq!(rules.target(ip(0, 1), 443), Ok("b.com"));
        assert_eq!(rules.target(ip(0, 2), 443), Ok("a.com"));
        assert_eq!(rules.name("z.y.org"), Ok(ip(0, 3)));
        assert_eq!(rules.name("a.com"), Ok(ip(0, 2)));
        assert_eq!(rules.name("b.com"), Ok(ip(0, 1)));
    }

    #[test]
    fn a_name_that_no_rule_covers_is_refused() {
        let mut rules = rules(&[("a.com", 443)]);
        for host in ["b.com", "x.a.com", "a.co", "com"] {
            assert_eq!(rules.name(host), Err(Reason::NameNotAllowed), "{host}");
        }
    }

    #[test]
    fn a_wildcard_rule_covers_one_label_or_more_and_not_the_suffix() {
        let mut rules = rules(&[("*.x.com", 443)]);
        assert_eq!(rules.name("a.x.com"), Ok(ip(0, 1)));
        assert_eq!(rules.name("b.a.x.com"), Ok(ip(0, 2)));
        for host in ["x.com", "ax.com", "a.x.com.evil.org"] {
            assert_eq!(rules.name(host), Err(Reason::NameNotAllowed), "{host}");
        }
    }

    #[test]
    fn a_name_keeps_its_address() {
        let mut rules = rules(&[("*.x.com", 443)]);
        let a = rules.name("a.x.com").unwrap();
        let b = rules.name("b.x.com").unwrap();
        assert_ne!(a, b);
        assert_eq!(rules.name("a.x.com"), Ok(a));
        assert_eq!(rules.name("b.x.com"), Ok(b));
    }

    #[test]
    fn one_host_may_have_two_ports_and_has_one_address() {
        let mut rules = rules(&[("a.com", 443), ("a.com", 8443), ("b.com", 443)]);
        assert_eq!(rules.name("a.com"), Ok(ip(0, 1)));
        assert_eq!(rules.name("b.com"), Ok(ip(0, 2)));
        assert_eq!(rules.target(ip(0, 1), 443), Ok("a.com"));
        assert_eq!(rules.target(ip(0, 1), 8443), Ok("a.com"));
        assert_eq!(rules.target(ip(0, 1), 80), Err(Reason::PortNotAllowed));
    }

    #[test]
    fn a_port_of_another_hosts_rule_is_refused() {
        let rules = rules(&[("a.com", 443), ("b.com", 8443)]);
        assert_eq!(rules.target(ip(0, 1), 8443), Err(Reason::PortNotAllowed));
        assert_eq!(rules.target(ip(0, 2), 443), Err(Reason::PortNotAllowed));
    }

    #[test]
    fn a_name_has_the_ports_of_every_rule_that_covers_it() {
        let mut rules = rules(&[("*.x.com", 443), ("git.x.com", 22)]);
        assert_eq!(rules.name("git.x.com"), Ok(ip(0, 1)));
        assert_eq!(rules.target(ip(0, 1), 443), Ok("git.x.com"));
        assert_eq!(rules.target(ip(0, 1), 22), Ok("git.x.com"));
        let other = rules.name("a.x.com").unwrap();
        assert_eq!(rules.target(other, 22), Err(Reason::PortNotAllowed));
    }

    #[test]
    fn an_address_with_no_name_is_a_literal_address() {
        let rules = rules(&[("a.com", 443)]);
        for other in [
            ip(0, 0),
            ip(0, 2),
            Ipv4Addr::new(198, 19, 0, 1),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::BROADCAST,
        ] {
            assert_eq!(rules.target(other, 443), Err(Reason::LiteralAddress));
        }
    }

    #[test]
    fn exact_names_work_after_wildcard_names_have_used_every_place() {
        let mut rules = rules(&[("*.x.com", 443), ("a.com", 443)]);
        // `a.com` holds one place of the 4096.
        for n in 0..MAX_NAMES - 1 {
            rules.name(&format!("h{n}.x.com")).unwrap();
        }
        assert_eq!(rules.name("more.x.com"), Err(Reason::TooManyNames));
        assert_eq!(rules.name("a.com"), Ok(ip(0, 1)));
        // The last place, 4095 after the first address.
        let last = ip(16, 0);
        assert_eq!(rules.name("h4094.x.com"), Ok(last));
        assert_eq!(rules.target(last, 443), Ok("h4094.x.com"));
        assert_eq!(rules.target(ip(16, 1), 443), Err(Reason::LiteralAddress));
        assert_eq!(rules.name("b.com"), Err(Reason::NameNotAllowed));
    }

    #[test]
    fn the_sni_must_be_the_name() {
        assert_eq!(check_sni("a.com", "a.com"), Ok(()));
        for sni in ["b.com", "x.a.com", "a.co", ""] {
            assert_eq!(check_sni("a.com", sni), Err(Reason::SniMismatch), "{sni}");
        }
    }

    #[test]
    fn every_reason_is_its_event_string_in_json() {
        use Reason::*;
        for (reason, text) in [
            (BadQuery, "bad-query"),
            (NameNotAllowed, "name-not-allowed"),
            (TooManyNames, "too-many-names"),
            (LiteralAddress, "literal-address"),
            (PortNotAllowed, "port-not-allowed"),
            (TooManyConnections, "too-many-connections"),
            (HelloTimeout, "hello-timeout"),
            (NotTls, "not-tls"),
            (NoSni, "no-sni"),
            (SniMismatch, "sni-mismatch"),
            (ResolveFailed, "resolve-failed"),
            (AddressNotGlobal, "address-not-global"),
            (AddressDenied, "address-denied"),
        ] {
            assert_eq!(serde_json::to_value(reason).unwrap(), text);
            assert_eq!(
                serde_json::from_value::<Reason>(text.into()).unwrap(),
                reason
            );
            assert_eq!(reason.as_str(), text);
        }
        assert!(serde_json::from_str::<Reason>(r#""other""#).is_err());
    }
}
