//! A machine's network namespace (DESIGN.md §4.2, §7.3), Linux only.
//!
//! The host agent makes it before the VMM starts, so the tap, the rules and
//! the proxy's sockets are all in place before any VMM code runs. The guest
//! sits behind the tap `sp-0`. Every TCP connection it makes is redirected to
//! one listener, DNS to `100.64.0.1` reaches one UDP socket, and all other
//! packets are counted and dropped. The proxy serves both sockets from the
//! host's namespace, so the machine's namespace needs no route out and has
//! none.

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::thread;

/// Run `f` on a thread of its own, which then exits: a thread that changed
/// its namespace or its uid must never do other work.
fn on_own_thread<T: Send>(f: impl FnOnce() -> io::Result<T> + Send) -> io::Result<T> {
    thread::scope(|s| {
        thread::Builder::new()
            .name("netns".into())
            .spawn_scoped(s, f)?
            .join()
            .map_err(|_| io::Error::other("netns thread panicked"))?
    })
}

/// Run `f` inside the network namespace `ns`. Sockets that `f` makes stay in
/// that namespace.
pub fn inside<T: Send>(ns: BorrowedFd, f: impl FnOnce() -> io::Result<T> + Send) -> io::Result<T> {
    on_own_thread(|| {
        join(ns)?;
        f()
    })
}

/// Move this thread into the network namespace `ns`.
fn join(ns: BorrowedFd) -> io::Result<()> {
    // SAFETY: setns acts on this thread only, with a descriptor that is open.
    if unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Bring `lo` up in the current network namespace and give it `ip`.
pub fn lo_up_with(ip: Ipv4Addr) -> io::Result<()> {
    let lo = Interface::open("lo")?;
    lo.set_address(libc::SIOCSIFADDR, ip)?;
    lo.set_up(true)
}

/// One interface of the namespace it was opened in.
struct Interface {
    /// The socket that carries the ioctls.
    socket: OwnedFd,
    name: &'static str,
}

impl Interface {
    fn open(name: &'static str) -> io::Result<Self> {
        // SAFETY: socket returns a new descriptor, which we own, or -1.
        let socket = unsafe {
            let s = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            if s < 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(s)
        };
        Ok(Self { socket, name })
    }

    /// `op` is `SIOCSIFADDR` or `SIOCSIFNETMASK`.
    fn set_address(&self, op: libc::Ioctl, ip: Ipv4Addr) -> io::Result<()> {
        let mut req = request(self.name);
        let sin = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from(ip).to_be(),
            },
            sin_zero: [0; 8],
        };
        // SAFETY: a sockaddr_in has the size of the sockaddr it fills.
        unsafe {
            std::ptr::copy_nonoverlapping(
                (&raw const sin).cast::<u8>(),
                (&raw mut req.ifr_ifru).cast::<u8>(),
                size_of::<libc::sockaddr_in>(),
            );
        }
        self.ioctl(op, &mut req)
    }

    fn flags(&self) -> io::Result<libc::c_short> {
        let mut req = request(self.name);
        self.ioctl(libc::SIOCGIFFLAGS, &mut req)?;
        // SAFETY: SIOCGIFFLAGS filled the flags.
        Ok(unsafe { req.ifr_ifru.ifru_flags })
    }

    fn set_up(&self, up: bool) -> io::Result<()> {
        let bit = libc::IFF_UP as libc::c_short;
        let old = self.flags()?;
        let mut req = request(self.name);
        req.ifr_ifru.ifru_flags = if up { old | bit } else { old & !bit };
        self.ioctl(libc::SIOCSIFFLAGS, &mut req)
    }

    fn ioctl(&self, op: libc::Ioctl, req: &mut libc::ifreq) -> io::Result<()> {
        // SAFETY: every `op` used here reads or writes one ifreq.
        if unsafe { libc::ioctl(self.socket.as_raw_fd(), op, req) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// An empty request about the interface `name`.
fn request(name: &str) -> libc::ifreq {
    // SAFETY: an ifreq of zeros is valid.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    assert!(name.len() < req.ifr_name.len(), "interface name too long");
    for (d, b) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *d = b as libc::c_char;
    }
    req
}

pub use machine::{Counters, Net, TAP};

/// The namespace of one allowlist machine.
mod machine {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::net::{TcpListener, UdpSocket};
    use std::os::fd::AsFd;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    use serde_json::Value;

    /// The tap's name. The host's own table refuses `sp-*`, so a tap that
    /// leaks into the host's namespace reaches nothing.
    pub const TAP: &str = "sp-0";
    const HOST_IP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
    const NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 252);
    /// Where the proxy accepts redirected connections.
    const TCP_PORT: u16 = 3129;
    const TCP_BACKLOG: libc::c_int = 128;
    const DNS_PORT: u16 = 53;

    /// The namespace's whole firewall. Three things to know before a change:
    ///
    /// - Refused packets are counted at `prerouting`. With `ip_forward` 0, a
    ///   packet to another address reaches neither `input` nor `forward`.
    /// - IPv6 is counted at `ingress`. With `disable_ipv6` 1, it does not
    ///   reach `prerouting`.
    /// - The SYN and DNS limits keep one machine from filling the kernel's
    ///   connection table or the proxy's one thread.
    const RULES: &str = r#"table inet sandpiper {
    counter c_udp { }
    counter c_icmp { }
    counter c_ipv6 { }
    counter c_syn { }
    counter c_other { }
    chain wire {
        type filter hook ingress device "sp-0" priority filter; policy accept;
        meta protocol ip6 counter name "c_ipv6" drop
        meta protocol != { ip, arp } counter name "c_other" drop
    }
    chain gate {
        type filter hook prerouting priority raw; policy accept;
        iifname "sp-0" ip saddr != 100.64.0.2 counter name "c_other" drop
        meta l4proto tcp tcp flags & (syn | ack) == syn limit rate over 200/second burst 400 packets counter name "c_syn" drop
        meta l4proto tcp accept
        iifname "sp-0" ip daddr != 100.64.0.1 udp dport 53 counter name "c_udp" reject
        udp dport 53 limit rate over 200/second burst 400 packets counter name "c_other" drop
        iifname != "sp-0" accept
        ip daddr 100.64.0.1 udp dport 53 accept
        meta l4proto udp counter name "c_udp" reject
        meta l4proto icmp counter name "c_icmp" drop
        counter name "c_other" drop
    }
    chain nat {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "sp-0" meta l4proto tcp redirect to :3129
    }
    chain input {
        type filter hook input priority filter; policy drop;
        iifname "lo" accept
        iifname "sp-0" tcp dport 3129 ct status dnat accept
        iifname "sp-0" ip daddr 100.64.0.1 udp dport 53 accept
        iifname "sp-0" meta l4proto tcp counter name "c_other" reject with tcp reset
        counter name "c_other" drop
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
    }
}
"#;

    /// One machine's namespace and the two sockets the proxy serves. The
    /// namespace ends with its last holder: the VMM, its supervisor, the
    /// proxy (its sockets hold it) or this.
    pub struct Net {
        /// The namespace, for the VMM to join.
        pub ns: OwnedFd,
        /// Gets every TCP connection of the guest.
        pub tcp: TcpListener,
        /// Gets the guest's DNS questions.
        pub udp: UdpSocket,
        /// The table as nft listed it right after it was installed.
        baseline: String,
    }

    /// Packets refused so far, by kind.
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub struct Counters {
        pub udp: u64,
        pub icmp: u64,
        pub ipv6: u64,
        /// New TCP connections over the rate limit.
        pub connections: u64,
        pub other: u64,
    }

    impl Net {
        /// Make the namespace of a machine whose VMM runs as `uid`.
        pub fn create(uid: u32) -> io::Result<Self> {
            Self::build(|_| make_tap(uid))
        }

        /// `make_device` makes `sp-0`; it runs inside the new namespace.
        fn build(make_device: impl FnOnce(&OwnedFd) -> io::Result<()> + Send) -> io::Result<Self> {
            on_own_thread(|| {
                let ns = step("new namespace", new_netns())?;
                // The kernel gives `lo` 127.0.0.1 when it comes up.
                step("lo", Interface::open("lo").and_then(|lo| lo.set_up(true)))?;
                for (key, value) in [
                    ("ipv4/ip_forward", "0"),
                    ("ipv6/conf/all/disable_ipv6", "1"),
                    ("ipv6/conf/default/disable_ipv6", "1"),
                ] {
                    step(key, fs::write(format!("/proc/sys/net/{key}"), value))?;
                }
                step("tap", make_device(&ns))?;
                // The rules come before the link: no packet passes without
                // them.
                #[cfg(not(feature = "wall-tests"))]
                let rules = RULES;
                #[cfg(feature = "wall-tests")]
                let rules = &breach::rules();
                step("rules", nft(ns.as_fd(), &["-f", "-"], rules))?;
                let baseline = step("rules", listing(ns.as_fd()))?;
                #[cfg(feature = "wall-tests")]
                step("rules", breach::after_baseline(ns.as_fd()))?;
                step("sp-0", tap_up())?;
                let tcp = step("TCP listener", listen())?;
                let udp = step(
                    "DNS socket",
                    UdpSocket::bind((Ipv4Addr::UNSPECIFIED, DNS_PORT)),
                )?;
                Ok(Self {
                    ns,
                    tcp,
                    udp,
                    baseline,
                })
            })
        }

        /// The table as nft lists it now, without counter values.
        pub fn listing(&self) -> io::Result<String> {
            listing(self.ns.as_fd())
        }

        /// Whether the table still holds the rules it was made with. An
        /// error means it could not be read, or is gone.
        pub fn intact(&self) -> io::Result<bool> {
            Ok(self.listing()? == self.baseline)
        }

        pub fn counters(&self) -> io::Result<Counters> {
            let args = ["-j", "list", "counters", "table", "inet", "sandpiper"];
            parse_counters(&nft(self.ns.as_fd(), &args, "")?)
        }

        /// Take the machine's link down: nothing passes from then on.
        pub fn link_down(&self) -> io::Result<()> {
            inside(self.ns.as_fd(), || Interface::open(TAP)?.set_up(false))
        }
    }

    /// Test builds only: open a wall of this namespace on purpose, to show
    /// that the wall check catches it.
    #[cfg(feature = "wall-tests")]
    mod breach {
        use super::*;

        fn asked(wall: &str) -> bool {
            std::env::var("SANDPIPER_BREAK_WALL").is_ok_and(|w| w == wall)
        }

        /// The rules to install. With `redirect`, nothing sends the guest's
        /// connections to the proxy, and the namespace accepts them itself.
        pub fn rules() -> String {
            if !asked("redirect") {
                return RULES.to_owned();
            }
            let (before, nat) = RULES.split_once("    chain nat {").expect("a nat chain");
            let (_, after) = nat.split_once("    chain input {").expect("an input chain");
            let lo = "iifname \"lo\" accept\n";
            let open = format!("{lo}        iifname \"sp-0\" accept\n");
            format!("{before}    chain input {{{}", after.replace(lo, &open))
        }

        /// With `rules`, one more rule than the baseline has.
        pub fn after_baseline(ns: BorrowedFd) -> io::Result<()> {
            if asked("rules") {
                let add = ["add", "rule", "inet", "sandpiper", "input", "accept"];
                nft(ns, &add, "")?;
            }
            Ok(())
        }
    }

    /// Name the step that failed.
    fn step<T>(what: &str, result: io::Result<T>) -> io::Result<T> {
        result.map_err(|e| io::Error::new(e.kind(), format!("machine network: {what}: {e}")))
    }

    /// Move this thread into a new network namespace and return it.
    fn new_netns() -> io::Result<OwnedFd> {
        // SAFETY: unshare(CLONE_NEWNET) acts on this thread only.
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fs::File::open("/proc/thread-self/ns/net")?.into())
    }

    /// Make the tap in the current namespace, for `uid` alone. It stays
    /// when the descriptor closes. It must close: the tap has one queue, so
    /// the VMM would get `EBUSY` while it is open here.
    fn make_tap(uid: u32) -> io::Result<()> {
        let tap = attach_tap()?;
        // SAFETY: both take a number, not a pointer, on a tap we hold.
        unsafe {
            if libc::ioctl(tap.as_raw_fd(), libc::TUNSETOWNER, libc::c_ulong::from(uid)) < 0
                || libc::ioctl(tap.as_raw_fd(), libc::TUNSETPERSIST, 1 as libc::c_ulong) < 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// Attach to `sp-0` in the current namespace; the kernel makes it if it
    /// does not exist and the caller may.
    fn attach_tap() -> io::Result<fs::File> {
        let tun = fs::File::options()
            .read(true)
            .write(true)
            .open("/dev/net/tun")?;
        let mut req = request(TAP);
        req.ifr_ifru.ifru_flags =
            (libc::IFF_TAP | libc::IFF_NO_PI | libc::IFF_VNET_HDR) as libc::c_short;
        // SAFETY: TUNSETIFF reads and writes one ifreq.
        if unsafe { libc::ioctl(tun.as_raw_fd(), libc::TUNSETIFF, &mut req) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(tun)
    }

    fn tap_up() -> io::Result<()> {
        let tap = Interface::open(TAP)?;
        tap.set_address(libc::SIOCSIFADDR, HOST_IP)?;
        tap.set_address(libc::SIOCSIFNETMASK, NETMASK)?;
        tap.set_up(true)
    }

    fn listen() -> io::Result<TcpListener> {
        let tcp = TcpListener::bind((Ipv4Addr::UNSPECIFIED, TCP_PORT))?;
        // The standard library picks its own backlog; a second listen on the
        // same socket sets it.
        // SAFETY: a listening socket we own.
        if unsafe { libc::listen(tcp.as_raw_fd(), TCP_BACKLOG) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(tcp)
    }

    fn listing(ns: BorrowedFd) -> io::Result<String> {
        nft(ns, &["-s", "list", "table", "inet", "sandpiper"], "")
    }

    /// Run `nft` in the namespace `ns` with `input`, and return its output.
    fn nft(ns: BorrowedFd, args: &[&str], input: &str) -> io::Result<String> {
        let mut cmd = Command::new("nft");
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = joining(&mut cmd, ns)
            .spawn()
            .map_err(|e| io::Error::other(format!("nft: {e} (install nftables)")))?;
        // nft may exit before it reads all input: then its own message says
        // more than the failed write.
        let written = child
            .stdin
            .take()
            .expect("piped")
            .write_all(input.as_bytes());
        let out = child.wait_with_output()?;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "nft {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        written?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Make `cmd` join the namespace `ns` before it starts its program.
    fn joining<'a>(cmd: &'a mut Command, ns: BorrowedFd<'a>) -> &'a mut Command {
        let fd = ns.as_raw_fd();
        // SAFETY: the closure runs in the forked child, only calls setns, and
        // does not allocate. The child has its own copy of the descriptor.
        unsafe { cmd.pre_exec(move || join(BorrowedFd::borrow_raw(fd))) }
    }

    /// The counters in the output of `nft -j list counters`. Each one must
    /// be there: a missing counter must not read as "nothing refused".
    fn parse_counters(json: &str) -> io::Result<Counters> {
        let listed: Value = serde_json::from_str(json)?;
        let packets = |name: &str| {
            listed["nftables"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|item| &item["counter"])
                .find(|c| c["name"] == name)
                .and_then(|c| c["packets"].as_u64())
                .ok_or_else(|| io::Error::other(format!("nft lists no counter {name}")))
        };
        Ok(Counters {
            udp: packets("c_udp")?,
            icmp: packets("c_icmp")?,
            ipv6: packets("c_ipv6")?,
            connections: packets("c_syn")?,
            other: packets("c_other")?,
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::net::{SocketAddrV4, TcpStream};
        use std::time::Duration;

        /// The first uid of a machine, and one that owns no tap.
        const UID: u32 = 1_900_000_000;
        const OTHER_UID: u32 = 1_900_000_001;
        const GUEST_IP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);
        const WAIT: Duration = Duration::from_secs(5);
        const WEB: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443);

        #[test]
        fn counters_are_read_from_nft_json() {
            let json = r#"{"nftables": [
                {"metainfo": {"version": "1.0.9", "json_schema_version": 1}},
                {"counter": {"family": "inet", "name": "c_udp", "table": "sandpiper", "handle": 1, "packets": 1, "bytes": 90}},
                {"counter": {"family": "inet", "name": "c_icmp", "table": "sandpiper", "handle": 2, "packets": 2, "bytes": 90}},
                {"counter": {"family": "inet", "name": "c_ipv6", "table": "sandpiper", "handle": 3, "packets": 3, "bytes": 90}},
                {"counter": {"family": "inet", "name": "c_syn", "table": "sandpiper", "handle": 4, "packets": 4, "bytes": 90}},
                {"counter": {"family": "inet", "name": "c_other", "table": "sandpiper", "handle": 5, "packets": 5, "bytes": 90}}]}"#;
            assert_eq!(
                parse_counters(json).unwrap(),
                Counters {
                    udp: 1,
                    icmp: 2,
                    ipv6: 3,
                    connections: 4,
                    other: 5
                }
            );
            // A counter that is missing is an error, never a zero.
            let missing = json.replace("c_syn", "c_new");
            let error = parse_counters(&missing).unwrap_err().to_string();
            assert!(error.contains("c_syn"), "{error}");
            let no_packets = json.replace("\"packets\": 3", "\"packets\": null");
            assert!(parse_counters(&no_packets).is_err());
            assert!(parse_counters("").is_err());
            assert!(parse_counters("{}").is_err());
        }

        #[test]
        fn the_rules_use_exactly_the_counters_they_declare() {
            let mut declared: Vec<&str> = RULES
                .lines()
                .filter_map(|l| l.trim().strip_prefix("counter ")?.strip_suffix(" { }"))
                .collect();
            let mut used: Vec<&str> = RULES
                .split("counter name \"")
                .skip(1)
                .filter_map(|rest| rest.split('"').next())
                .collect();
            declared.sort_unstable();
            used.sort_unstable();
            used.dedup();
            assert_eq!(declared, ["c_icmp", "c_ipv6", "c_other", "c_syn", "c_udp"]);
            assert_eq!(used, declared);
        }

        /// Run `ip` in the namespace `ns`.
        fn ip(ns: &OwnedFd, args: &str) {
            let mut cmd = Command::new("ip");
            cmd.args(args.split(' '));
            let out = joining(&mut cmd, ns.as_fd()).output().unwrap();
            assert!(
                out.status.success(),
                "ip {args}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        /// A machine's namespace with a `veth` pair in place of the tap, and
        /// a second namespace that holds the other end and acts as the guest.
        fn net_and_guest() -> (Net, OwnedFd) {
            let guest = on_own_thread(new_netns).unwrap();
            let peer = format!("/proc/{}/fd/{}", std::process::id(), guest.as_raw_fd());
            let net = Net::build(move |ns| {
                ip(
                    ns,
                    &format!("link add sp-0 type veth peer name eth0 netns {peer}"),
                );
                Ok(())
            })
            .unwrap();
            ip(&guest, "addr add 100.64.0.2/30 dev eth0");
            ip(&guest, "link set eth0 up");
            ip(&guest, "route add default via 100.64.0.1");
            (net, guest)
        }

        fn connect(guest: &OwnedFd, to: SocketAddrV4) -> io::Result<TcpStream> {
            inside(guest.as_fd(), || {
                TcpStream::connect_timeout(&to.into(), WAIT)
            })
        }

        /// A UDP socket of the guest, bound to `from` and connected to `to`.
        fn udp(guest: &OwnedFd, from: Ipv4Addr, to: SocketAddrV4) -> UdpSocket {
            inside(guest.as_fd(), || {
                let s = UdpSocket::bind((from, 0))?;
                s.connect(to)?;
                s.set_read_timeout(Some(WAIT))?;
                Ok(s)
            })
            .unwrap()
        }

        /// The address a redirected connection was made to.
        fn original_dst(conn: &TcpStream) -> SocketAddrV4 {
            // SAFETY: a zeroed sockaddr_in is valid, and the kernel writes at
            // most `len` bytes into it.
            unsafe {
                let mut sin: libc::sockaddr_in = std::mem::zeroed();
                let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
                let rc = libc::getsockopt(
                    conn.as_raw_fd(),
                    libc::SOL_IP,
                    libc::SO_ORIGINAL_DST,
                    (&raw mut sin).cast(),
                    &mut len,
                );
                assert_eq!(rc, 0, "{}", io::Error::last_os_error());
                SocketAddrV4::new(
                    u32::from_be(sin.sin_addr.s_addr).into(),
                    u16::from_be(sin.sin_port),
                )
            }
        }

        #[test]
        #[ignore = "needs root"]
        fn root_tcp_goes_to_the_listener_and_not_to_its_port() {
            let (net, guest) = net_and_guest();
            let client = connect(&guest, WEB).unwrap();
            let (conn, from) = net.tcp.accept().unwrap();
            assert_eq!(original_dst(&conn), WEB);
            assert_eq!(from, client.local_addr().unwrap());

            net.tcp.set_nonblocking(true).unwrap();
            let before = net.counters().unwrap();
            let direct = connect(&guest, SocketAddrV4::new(HOST_IP, TCP_PORT));
            assert_eq!(direct.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
            assert_eq!(
                net.tcp.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            assert_eq!(net.counters().unwrap().other, before.other + 1);
        }

        #[test]
        #[ignore = "needs root"]
        fn root_loopback_limits_dns_and_tcp() {
            let (net, _guest) = net_and_guest();
            let local = Ipv4Addr::new(127, 0, 0, 2);
            let client = udp(
                &net.ns,
                Ipv4Addr::LOCALHOST,
                SocketAddrV4::new(local, DNS_PORT),
            );
            net.udp.set_read_timeout(Some(WAIT)).unwrap();
            for _ in 0..10 {
                client.send(b"question").unwrap();
                assert_eq!(net.udp.recv_from(&mut [0; 16]).unwrap().0, 8);
            }
            let before = net.counters().unwrap();
            for _ in 0..2000 {
                client.send(b"x").unwrap();
            }
            let target = SocketAddrV4::new(local, TCP_PORT);
            inside(net.ns.as_fd(), || {
                for _ in 0..2000 {
                    match TcpStream::connect_timeout(&target.into(), Duration::from_millis(50)) {
                        Ok(_) => drop(net.tcp.accept()?),
                        Err(e) if e.kind() == io::ErrorKind::TimedOut => break,
                        Err(e) => return Err(e),
                    }
                }
                Ok(())
            })
            .unwrap();
            let after = net.counters().unwrap();
            assert!(after.other > before.other, "DNS flood passed");
            assert!(after.connections > before.connections, "SYN flood passed");
        }

        #[test]
        #[ignore = "needs root"]
        fn root_only_dns_to_the_proxy_passes_as_udp() {
            let (net, guest) = net_and_guest();
            let dns = SocketAddrV4::new(HOST_IP, DNS_PORT);
            let mut buf = [0u8; 16];
            net.udp.set_read_timeout(Some(WAIT)).unwrap();
            let client = udp(&guest, GUEST_IP, dns);
            client.send(b"question").unwrap();
            let (n, from) = net.udp.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"question");
            net.udp.send_to(b"answer", from).unwrap();
            let n = client.recv(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"answer");
            assert_eq!(net.counters().unwrap().udp, 0);

            for (i, port) in [443, 53].into_iter().enumerate() {
                let s = udp(&guest, GUEST_IP, SocketAddrV4::new(*WEB.ip(), port));
                s.send(b"x").unwrap();
                let error = s.recv(&mut buf).unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused, "{port}");
                assert_eq!(net.counters().unwrap().udp, i as u64 + 1);
            }
        }

        #[test]
        #[ignore = "needs root"]
        fn root_icmp_and_ipv6_are_dropped_and_counted() {
            let (net, guest) = net_and_guest();
            let mut ping = Command::new("ping");
            ping.args(["-n", "-c", "1", "-W", "1", "100.64.0.1"]);
            let out = joining(&mut ping, guest.as_fd()).output().unwrap();
            // 1 is ping's code for "sent, no answer".
            assert_eq!(out.status.code(), Some(1), "{out:?}");
            assert_eq!(net.counters().unwrap().icmp, 1);

            ip(&guest, "-6 addr add fd00::2/64 dev eth0 nodad");
            let before = net.counters().unwrap().ipv6;
            inside(guest.as_fd(), || {
                let s = UdpSocket::bind("[fd00::2]:0")?;
                // SAFETY: the name is a C string.
                let eth0 = unsafe { libc::if_nametoindex(c"eth0".as_ptr()) };
                let all_nodes = "ff02::1".parse().unwrap();
                s.send_to(b"x", std::net::SocketAddrV6::new(all_nodes, 9, 0, eth0))
            })
            .unwrap();
            assert!(net.counters().unwrap().ipv6 > before);
        }

        #[test]
        #[ignore = "needs root"]
        fn root_another_source_address_is_dropped() {
            let (net, guest) = net_and_guest();
            let dns = SocketAddrV4::new(HOST_IP, DNS_PORT);
            let forged = Ipv4Addr::new(100, 64, 0, 9);
            ip(&guest, "addr add 100.64.0.9/32 dev eth0");
            let before = net.counters().unwrap();
            udp(&guest, forged, dns).send(b"forged").unwrap();
            udp(&guest, GUEST_IP, dns).send(b"true").unwrap();
            // Packets keep their order, so the forged one would come first.
            let mut buf = [0u8; 16];
            net.udp.set_read_timeout(Some(WAIT)).unwrap();
            let (n, from) = net.udp.recv_from(&mut buf).unwrap();
            assert_eq!((&buf[..n], from.ip()), (&b"true"[..], GUEST_IP.into()));
            assert_eq!(net.counters().unwrap().other, before.other + 1);
        }

        #[test]
        #[ignore = "needs root"]
        fn root_a_changed_rule_shows_and_moving_counters_do_not() {
            let (net, guest) = net_and_guest();
            assert!(net.intact().unwrap());
            let refused = udp(&guest, GUEST_IP, WEB);
            refused.send(b"x").unwrap();
            refused.recv(&mut [0u8; 1]).unwrap_err();
            assert_eq!(net.counters().unwrap().udp, 1);
            assert!(net.intact().unwrap());

            let add = ["add", "rule", "inet", "sandpiper", "input", "accept"];
            nft(net.ns.as_fd(), &add, "").unwrap();
            assert!(!net.intact().unwrap());

            let delete = ["delete", "table", "inet", "sandpiper"];
            nft(net.ns.as_fd(), &delete, "").unwrap();
            assert!(net.intact().is_err());
        }

        /// Attach the tap of `net` as `uid`, without capabilities.
        fn attach_as(net: &Net, uid: u32) -> io::Result<fs::File> {
            inside(net.ns.as_fd(), || {
                // SAFETY: the raw call changes this thread only, and the
                // thread ends after the closure.
                if unsafe { libc::syscall(libc::SYS_setresuid, uid, uid, uid) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                attach_tap()
            })
        }

        #[test]
        #[ignore = "needs root"]
        fn root_only_the_machines_uid_attaches_the_tap() {
            let own = || fs::read_link("/proc/thread-self/ns/net").unwrap();
            let before = own();
            let net = Net::create(UID).unwrap();
            assert_eq!(own(), before, "the caller changed namespace");

            let error = attach_as(&net, OTHER_UID).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EPERM));
            let _tap = attach_as(&net, UID).unwrap();
            // One queue: a second attach fails, for root too.
            let error = inside(net.ns.as_fd(), attach_tap).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EBUSY));
        }

        #[test]
        #[ignore = "needs root"]
        fn root_a_new_namespace_is_closed_and_its_link_goes_down() {
            let net = Net::create(UID).unwrap();
            let read = |path: &str| {
                inside(net.ns.as_fd(), || fs::read_to_string(path))
                    .unwrap()
                    .trim()
                    .to_owned()
            };
            assert_eq!(read("/proc/sys/net/ipv4/ip_forward"), "0");
            for conf in ["all", "default", "sp-0"] {
                let path = format!("/proc/sys/net/ipv6/conf/{conf}/disable_ipv6");
                assert_eq!(read(&path), "1", "{conf}");
            }
            assert_eq!(
                net.tcp.local_addr().unwrap(),
                (Ipv4Addr::UNSPECIFIED, TCP_PORT).into()
            );
            assert_eq!(
                net.udp.local_addr().unwrap(),
                (Ipv4Addr::UNSPECIFIED, DNS_PORT).into()
            );
            assert_eq!(net.counters().unwrap(), Counters::default());
            assert!(net.intact().unwrap());

            let is_up = || {
                inside(net.ns.as_fd(), || Interface::open("sp-0")?.flags())
                    .map(|f| f & libc::IFF_UP as libc::c_short != 0)
                    .unwrap()
            };
            assert!(is_up());
            net.link_down().unwrap();
            assert!(!is_up());
        }
    }
}
