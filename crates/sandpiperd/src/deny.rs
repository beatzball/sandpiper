//! The egress proxy's deny list (DESIGN.md §7.3): what the operator gives
//! with `--egress-deny`, and the host's own addresses, which the host agent
//! finds itself. The proxy refuses these although they are globally
//! reachable, so a machine cannot reach this host through them.
//!
//! The list holds every global IPv4 address on the host's interfaces, the
//! public address (D18) and the `--listen` address. When the control plane
//! or the edge proxy appears (M3, M4), its start code adds its addresses
//! here (#14).

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::sync::{Mutex, MutexGuard};

use sandpiper_proxy::addr::{Cidr, is_global};
use sandpiper_proxy::control::Lookup;
use sandpiper_proxy::host::host_name;

/// The most `--egress-deny` entries. The whole list goes to the proxy in one
/// message.
pub const MAX_OPERATOR: usize = 200;

/// The port of the public address lookup. The host firewall lets the proxy
/// send UDP to no other (#57).
const DNS_PORT: u16 = 53;

/// `--public-address`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PublicAddress {
    /// The proxy looks it up (D18).
    #[default]
    Auto,
    /// The host has no public address of its own.
    None,
    Fixed(Ipv4Addr),
}

/// What the flags say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// `--egress-deny`.
    pub operator: Vec<Cidr>,
    pub public: PublicAddress,
    /// `--public-address-from`, used with [`PublicAddress::Auto`] only.
    pub from: Lookup,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            operator: Vec::new(),
            public: PublicAddress::Auto,
            from: Lookup {
                server: SocketAddrV4::new(Ipv4Addr::new(208, 67, 222, 222), DNS_PORT),
                name: "myip.opendns.com".into(),
            },
        }
    }
}

impl Settings {
    /// The lookup the proxy does; `None` if the address needs none.
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    pub fn lookup(&self) -> Option<Lookup> {
        (self.public == PublicAddress::Auto).then(|| self.from.clone())
    }

    /// Add one `--egress-deny` value.
    pub fn add_deny(&mut self, value: &str) -> Result<(), String> {
        if self.operator.len() >= MAX_OPERATOR {
            return Err(format!(
                "--egress-deny may be given at most {MAX_OPERATOR} times"
            ));
        }
        let block = Cidr::parse(value).map_err(|e| format!("--egress-deny: {e}"))?;
        self.operator.push(block);
        Ok(())
    }
}

/// The value of `--public-address`.
pub fn parse_public_address(value: &str) -> Result<PublicAddress, String> {
    match value {
        "auto" => Ok(PublicAddress::Auto),
        "none" => Ok(PublicAddress::None),
        _ => value
            .parse()
            .ok()
            // A private one here would leave the true one open, unseen.
            .filter(|&ip| is_global(ip))
            .map(PublicAddress::Fixed)
            .ok_or_else(|| "--public-address must be auto, none or a global IPv4 address".into()),
    }
}

/// The value of `--public-address-from`: `NAME@IP`, asked on port 53.
pub fn parse_lookup(value: &str) -> Result<Lookup, String> {
    let form = || "--public-address-from must be NAME@IP, with an IPv4 address".to_owned();
    let (name, server) = value.split_once('@').ok_or_else(form)?;
    if server
        .split_once(':')
        .is_some_and(|(ip, _)| ip.parse::<Ipv4Addr>().is_ok())
    {
        return Err("--public-address-from takes no port: the lookup always uses port 53".into());
    }
    let ip: Ipv4Addr = server.parse().map_err(|_| form())?;
    if !is_global(ip) {
        return Err(format!(
            "--public-address-from: {ip} is not a global address; the host firewall lets the lookup reach global addresses only"
        ));
    }
    let name = host_name(name.as_bytes())
        .ok_or_else(|| "--public-address-from: NAME is not a host name".to_owned())?;
    Ok(Lookup {
        server: SocketAddrV4::new(ip, DNS_PORT),
        name,
    })
}

/// What the host agent knows of its public address, as `/v1/health` says it.
/// That route needs no token, so it never gets the address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Known,
    Unknown,
    /// `--public-address none`.
    None,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Known => "known",
            Status::Unknown => "unknown",
            Status::None => "none",
        }
    }
}

/// The deny list as it is now. Each change hands the new list to `send` under
/// one lock, so an older list never follows a newer one, and whoever sees the
/// public address as known sees it sent.
pub struct HostDeny {
    state: Mutex<State>,
}

struct State {
    operator: Vec<Cidr>,
    interfaces: Vec<Ipv4Addr>,
    listen: Option<Ipv4Addr>,
    mode: PublicAddress,
    /// The fixed address, or the last one a lookup gave.
    public: Option<Ipv4Addr>,
    /// What the parts above give; kept to see a change.
    list: Vec<Cidr>,
}

impl HostDeny {
    pub fn new(settings: &Settings) -> Self {
        let public = match settings.public {
            PublicAddress::Fixed(ip) => Some(ip),
            PublicAddress::Auto | PublicAddress::None => None,
        };
        let mut state = State {
            operator: settings.operator.clone(),
            interfaces: Vec::new(),
            listen: None,
            mode: settings.public,
            public,
            list: Vec::new(),
        };
        state.list = state.build();
        Self {
            state: Mutex::new(state),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("deny lock")
    }

    /// The list now.
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    pub fn list(&self) -> Vec<Cidr> {
        self.lock().list.clone()
    }

    /// The public address, if there is one and it is known, and the list,
    /// both as of one moment. For the wall check, which must not print it.
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    pub fn for_wall_check(&self) -> (Option<Ipv4Addr>, Vec<Cidr>) {
        let state = self.lock();
        (state.public, state.list.clone())
    }

    pub fn public_address(&self) -> Status {
        let state = self.lock();
        match (state.mode, state.public) {
            (PublicAddress::None, _) => Status::None,
            (_, Some(_)) => Status::Known,
            (_, None) => Status::Unknown,
        }
    }

    /// The IPv4 addresses on the host's interfaces now.
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    pub fn set_interfaces(&self, addresses: Vec<Ipv4Addr>, send: impl FnOnce(Vec<Cidr>)) {
        self.change(|state| state.interfaces = addresses, send);
    }

    /// The address the API listens on.
    pub fn set_listen(&self, ip: IpAddr, send: impl FnOnce(Vec<Cidr>)) {
        // An IPv4-mapped address is the IPv4 one. The proxy connects on
        // IPv4 only, so any other IPv6 address needs no entry.
        let ip = match ip.to_canonical() {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        };
        self.change(|state| state.listen = ip, send);
    }

    /// The answer to one lookup; `None` if it failed. The last address that
    /// a lookup gave stays until another one replaces it.
    pub fn looked_up(&self, address: Option<Ipv4Addr>, send: impl FnOnce(Vec<Cidr>)) {
        // The proxy is not trusted: take only what can be a public address.
        let Some(ip) = address.filter(|&ip| is_global(ip)) else {
            return;
        };
        let change = |state: &mut State| {
            if state.mode == PublicAddress::Auto {
                state.public = Some(ip);
            }
        };
        self.change(change, send);
    }

    /// Call `send` if the list is no longer `sent`.
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    pub fn catch_up(&self, sent: &[Cidr], send: impl FnOnce(Vec<Cidr>)) {
        let state = self.lock();
        if state.list != sent {
            send(state.list.clone());
        }
    }

    fn change(&self, change: impl FnOnce(&mut State), send: impl FnOnce(Vec<Cidr>)) {
        let mut state = self.lock();
        change(&mut state);
        let list = state.build();
        if list != state.list {
            state.list.clone_from(&list);
            send(list);
        }
    }
}

impl State {
    /// The operator's entries and the host's global addresses, in one order
    /// and each once, so that two lists compare.
    fn build(&self) -> Vec<Cidr> {
        let own = self
            .interfaces
            .iter()
            .chain(&self.listen)
            .chain(&self.public)
            .filter(|&&ip| is_global(ip))
            .map(|ip| Cidr::parse(&ip.to_string()).expect("an address is a block"));
        let mut list: Vec<Cidr> = self.operator.iter().copied().chain(own).collect();
        list.sort_by_key(|block| (block.base(), block.prefix()));
        list.dedup();
        list
    }
}

/// Every IPv4 address on the host's own interfaces.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub fn interface_addresses() -> io::Result<Vec<Ipv4Addr>> {
    let mut first: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs writes one pointer, to a list it allocates.
    if unsafe { libc::getifaddrs(&mut first) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut addresses = Vec::new();
    let mut next = first;
    // SAFETY: the list is valid until freeifaddrs, and ends with a null.
    while let Some(entry) = unsafe { next.as_ref() } {
        next = entry.ifa_next;
        // SAFETY: a non-null ifa_addr points to a sockaddr of the list.
        let Some(address) = (unsafe { entry.ifa_addr.as_ref() }) else {
            continue;
        };
        if i32::from(address.sa_family) == libc::AF_INET {
            // SAFETY: an AF_INET sockaddr is a sockaddr_in.
            let v4 = unsafe { entry.ifa_addr.cast::<libc::sockaddr_in>().read_unaligned() };
            // The bytes are in network order as they stand.
            addresses.push(Ipv4Addr::from(v4.sin_addr.s_addr.to_ne_bytes()));
        }
    }
    // SAFETY: the list from getifaddrs, freed once, and not used after.
    unsafe { libc::freeifaddrs(first) };
    Ok(addresses)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    fn cidrs(list: &[&str]) -> Vec<Cidr> {
        list.iter().map(|c| Cidr::parse(c).unwrap()).collect()
    }

    fn settings(public: PublicAddress, operator: &[&str]) -> Settings {
        Settings {
            operator: cidrs(operator),
            public,
            ..Settings::default()
        }
    }

    /// What `change` sends, if it sends at all.
    fn sent(change: impl FnOnce(&mut dyn FnMut(Vec<Cidr>))) -> Option<Vec<Cidr>> {
        let mut sent = Vec::new();
        change(&mut |list| sent.push(list));
        assert!(sent.len() <= 1);
        sent.pop()
    }

    fn interfaces(d: &HostDeny, addresses: &[&str]) -> Option<Vec<Cidr>> {
        let addresses = addresses.iter().map(|a| ip(a)).collect();
        sent(|send| d.set_interfaces(addresses, send))
    }

    fn looked_up(d: &HostDeny, address: Option<&str>) -> Option<Vec<Cidr>> {
        sent(|send| d.looked_up(address.map(ip), send))
    }

    fn listen(d: &HostDeny, address: &str) -> Option<Vec<Cidr>> {
        sent(|send| d.set_listen(address.parse().unwrap(), send))
    }

    #[test]
    fn egress_deny_takes_addresses_and_blocks_up_to_200() {
        let mut s = Settings::default();
        s.add_deny("9.9.9.0/24").unwrap();
        s.add_deny("1.1.1.1").unwrap();
        assert_eq!(s.operator, cidrs(&["9.9.9.0/24", "1.1.1.1/32"]));
        for bad in ["", "1.1.1", "1.1.1.1/33", "10.0.0.1/8", "::1", "a.com"] {
            let e = s.add_deny(bad).unwrap_err();
            assert!(e.starts_with("--egress-deny: "), "{e}");
        }
        while s.operator.len() < MAX_OPERATOR {
            s.add_deny("1.1.1.1").unwrap();
        }
        let e = s.add_deny("1.1.1.1").unwrap_err();
        assert_eq!(e, "--egress-deny may be given at most 200 times");
        assert_eq!(s.operator.len(), 200);
    }

    #[test]
    fn public_address_takes_auto_none_or_a_global_address() {
        assert_eq!(parse_public_address("auto"), Ok(PublicAddress::Auto));
        assert_eq!(parse_public_address("none"), Ok(PublicAddress::None));
        assert_eq!(
            parse_public_address("8.8.8.8"),
            Ok(PublicAddress::Fixed(ip("8.8.8.8")))
        );
        for bad in ["", "Auto", "1.1.1", "::1", "8.8.8.8/32", "10.0.0.1"] {
            assert!(parse_public_address(bad).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn public_address_from_takes_a_name_and_a_global_server() {
        assert_eq!(
            parse_lookup("myip.opendns.com@208.67.222.222"),
            Ok(Settings::default().from)
        );
        let lookup = parse_lookup("MyIP.Example.com@9.9.9.9").unwrap();
        assert_eq!(lookup.name, "myip.example.com");
        assert_eq!(lookup.server, "9.9.9.9:53".parse().unwrap());
        for bad in [
            "",
            "a.example.com",
            "@9.9.9.9",
            "a.example.com@",
            "a@9.9.9.9",
        ] {
            assert!(parse_lookup(bad).is_err(), "{bad:?} was accepted");
        }
        assert!(parse_lookup("a.example.com@::1").is_err());
    }

    #[test]
    fn public_address_from_refuses_a_port_and_says_so() {
        for bad in ["a.example.com@9.9.9.9:53", "a.example.com@9.9.9.9:5353"] {
            let e = parse_lookup(bad).unwrap_err();
            assert_eq!(
                e,
                "--public-address-from takes no port: the lookup always uses port 53"
            );
        }
    }

    #[test]
    fn public_address_from_refuses_a_server_that_is_not_global() {
        for server in ["127.0.0.1", "10.0.0.2", "169.254.169.254", "192.168.1.1"] {
            let e = parse_lookup(&format!("a.example.com@{server}")).unwrap_err();
            assert!(
                e.contains(server) && e.contains("not a global address"),
                "{e}"
            );
        }
    }

    #[test]
    fn only_auto_looks_up() {
        let auto = settings(PublicAddress::Auto, &[]);
        assert_eq!(auto.lookup(), Some(auto.from.clone()));
        for public in [PublicAddress::None, PublicAddress::Fixed(ip("8.8.8.8"))] {
            assert_eq!(settings(public, &[]).lookup(), None);
        }
    }

    #[test]
    fn the_list_has_the_operator_entries_and_the_global_host_addresses() {
        let d = HostDeny::new(&settings(PublicAddress::None, &["9.9.9.0/24"]));
        assert_eq!(d.list(), cidrs(&["9.9.9.0/24"]));
        let addresses = ["127.0.0.1", "8.8.8.8", "10.0.0.5", "1.1.1.1", "169.254.1.1"];
        let want = cidrs(&["1.1.1.1", "8.8.8.8", "9.9.9.0/24"]);
        assert_eq!(interfaces(&d, &addresses), Some(want.clone()));
        assert_eq!(d.list(), want);
    }

    #[test]
    fn a_list_that_does_not_change_is_not_sent() {
        let d = HostDeny::new(&settings(PublicAddress::None, &["1.1.1.1"]));
        assert_eq!(
            interfaces(&d, &["8.8.8.8", "8.8.4.4"]),
            Some(cidrs(&["1.1.1.1", "8.8.4.4", "8.8.8.8"]))
        );
        // Another order, an address twice, one that is on the list already
        // and one that is not global: the same list.
        let same = ["8.8.4.4", "8.8.8.8", "8.8.4.4", "1.1.1.1", "10.0.0.1"];
        assert_eq!(interfaces(&d, &same), None);
        // An address that leaves the host leaves the list.
        assert_eq!(
            interfaces(&d, &["8.8.8.8"]),
            Some(cidrs(&["1.1.1.1", "8.8.8.8"]))
        );
    }

    #[test]
    fn a_global_listen_address_is_denied() {
        let d = HostDeny::new(&settings(PublicAddress::None, &[]));
        for local in ["127.0.0.1", "0.0.0.0", "192.168.1.2", "::1", "2001:db8::1"] {
            assert_eq!(listen(&d, local), None, "{local}");
        }
        assert_eq!(listen(&d, "8.8.8.8"), Some(cidrs(&["8.8.8.8"])));
        assert_eq!(listen(&d, "::ffff:8.8.4.4"), Some(cidrs(&["8.8.4.4"])));
    }

    #[test]
    fn none_has_no_public_address_and_ignores_an_answer() {
        let d = HostDeny::new(&settings(PublicAddress::None, &[]));
        assert_eq!(d.public_address(), Status::None);
        assert_eq!(looked_up(&d, Some("8.8.8.8")), None);
        assert_eq!(d.public_address(), Status::None);
        assert_eq!(d.list(), []);
    }

    #[test]
    fn a_fixed_address_is_known_and_denied_from_the_start() {
        let d = HostDeny::new(&settings(PublicAddress::Fixed(ip("8.8.8.8")), &[]));
        assert_eq!(d.public_address(), Status::Known);
        assert_eq!(d.list(), cidrs(&["8.8.8.8"]));
        assert_eq!(looked_up(&d, Some("8.8.4.4")), None);
        assert_eq!(d.list(), cidrs(&["8.8.8.8"]));
    }

    #[test]
    fn auto_is_unknown_until_the_first_answer_and_keeps_the_last_one() {
        let d = HostDeny::new(&settings(PublicAddress::Auto, &["1.1.1.1"]));
        assert_eq!(d.public_address(), Status::Unknown);
        // A failed lookup, and an answer that cannot be a public address: the
        // proxy is not trusted.
        for none in [None, Some("10.0.0.1"), Some("127.0.0.1")] {
            assert_eq!(looked_up(&d, none), None);
            assert_eq!(d.public_address(), Status::Unknown, "{none:?}");
        }
        assert_eq!(
            looked_up(&d, Some("8.8.8.8")),
            Some(cidrs(&["1.1.1.1", "8.8.8.8"]))
        );
        assert_eq!(d.public_address(), Status::Known);
        assert_eq!(looked_up(&d, Some("8.8.8.8")), None);
        assert_eq!(looked_up(&d, None), None);
        assert_eq!(d.public_address(), Status::Known);
        assert_eq!(d.list(), cidrs(&["1.1.1.1", "8.8.8.8"]));
        assert_eq!(d.for_wall_check(), (Some(ip("8.8.8.8")), d.list()));
        // A new address takes the old one's place.
        assert_eq!(
            looked_up(&d, Some("8.8.4.4")),
            Some(cidrs(&["1.1.1.1", "8.8.4.4"]))
        );
    }

    #[test]
    fn catch_up_sends_only_a_list_that_moved_on() {
        let d = HostDeny::new(&settings(PublicAddress::Auto, &["1.1.1.1"]));
        let given = d.list();
        assert_eq!(sent(|send| d.catch_up(&given, send)), None);
        looked_up(&d, Some("8.8.8.8"));
        assert_eq!(
            sent(|send| d.catch_up(&given, send)),
            Some(cidrs(&["1.1.1.1", "8.8.8.8"]))
        );
    }

    #[test]
    fn the_host_has_its_loopback_address() {
        let addresses = interface_addresses().unwrap();
        assert!(addresses.contains(&Ipv4Addr::LOCALHOST), "{addresses:?}");
    }
}
