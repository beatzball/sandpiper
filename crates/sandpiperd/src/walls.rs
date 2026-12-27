//! Wall checks (DESIGN.md §4.2), Linux only. Every machine is checked after
//! its guest agent answers and before it is handed out. A failed check
//! stops the machine and marks it `failed`, so a broken host fails loudly
//! instead of quietly running open machines.
//!
//! - **Outside, judged by the host:** the VMM has its own network namespace,
//!   with no device but `lo`; it is in the machine's cgroup; it runs as the
//!   machine's uid. These hold whatever the guest does: even with TSI on, the
//!   guest's sockets act inside that namespace, which has no route out. An
//!   `allowlist` machine's namespace is the one the host made for it, with
//!   the tap `sp-0` too, and its firewall rules are the ones the host
//!   installed.
//! - **Canaries, judged by the host:** TCP listeners made for this one
//!   check, on the host's loopback, on its LAN address, and inside the VMM's
//!   own network namespace (which only TSI or a missing redirect could
//!   reach). The guest probe connects to each and sends a code made for this
//!   check; a canary counts as reached only if that code arrives, so a stray
//!   connection from elsewhere cannot fail a machine.
//! - **The way to the egress proxy (§7.3), judged by the host,** for an
//!   `allowlist` machine. The probe looks up a name that no policy can allow
//!   and connects to addresses the proxy must refuse. The proxy must report
//!   each one as denied, and no connection as allowed: one that it does not
//!   report went another way. It must also say that it refuses each address
//!   by its own address rule, so an empty deny list fails. The firewall must
//!   count the probe's UDP packet. The proxy is not trusted with the host,
//!   but this part believes its reports.
//! - **Inside, reported by the guest agent:** a vsock socket is refused; no
//!   network interface is backed by a device, or only `eth0` with a network;
//!   and the probe runs in its exec's own guest cgroup, where both `pids`
//!   limits, the exec's and the one the machine's execs share, are the value
//!   the host asked for. With a network, the name got no address, and the
//!   proxy's port takes no direct connection. The probe must finish cleanly
//!   and report every wall, or the check fails. This part trusts the guest
//!   agent, which is the platform's own (DESIGN.md §4.4); the record names
//!   these walls `guest:…`, `proxy:name` and `proxy:direct`.

use std::fs;
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use sandpiper_proto::ExitStatus;
use sandpiper_proxy::addr::{self, Cidr, Verdict};
use sandpiper_proxy::control::{Kind, ToHost};
use sandpiper_proxy::rules::Reason;

use crate::netns::{self, Net};

/// The address the canary inside the VMM's namespace listens on. From a
/// documentation range, so it means nothing anywhere else.
const NETNS_CANARY: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// How long a canary connection gets to send its code.
const CODE_WAIT: Duration = Duration::from_millis(200);
/// Connections without the code one canary may take before the check fails.
const MAX_STRAYS: usize = 8;
/// How long reading all canaries may take.
const DRAIN_LIMIT: Duration = Duration::from_secs(1);

/// A VMM process, pinned: while its pidfd says it is alive, its pid and
/// `/proc` entries are still its own, and `netns` is its namespace.
pub struct Vmm {
    pid: u32,
    pidfd: OwnedFd,
    netns: fs::File,
}

impl Vmm {
    /// The VMM a supervisor started: its only child.
    pub fn of(supervisor: u32) -> io::Result<Self> {
        let children =
            fs::read_to_string(format!("/proc/{supervisor}/task/{supervisor}/children"))?;
        let pid: u32 = children
            .split_whitespace()
            .next()
            .and_then(|p| p.parse().ok())
            .ok_or_else(|| io::Error::other("the supervisor has no VMM"))?;
        // SAFETY: pidfd_open returns a new descriptor or -1.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is a fresh descriptor we own.
        let pidfd = unsafe { OwnedFd::from_raw_fd(fd) };
        // The pid could have been reused between reading it and pinning it:
        // the pinned process must still be the supervisor's child.
        let parent = fs::read_to_string(format!("/proc/{pid}/status"))?
            .lines()
            .find_map(|l| l.strip_prefix("PPid:"))
            .and_then(|v| v.trim().parse::<u32>().ok());
        if parent != Some(supervisor) {
            return Err(io::Error::other("the VMM's pid now names another process"));
        }
        let netns = fs::File::open(format!("/proc/{pid}/ns/net"))?;
        let vmm = Self { pid, pidfd, netns };
        // Alive now, so the pid was not reused before the pidfd and the
        // namespace were opened.
        vmm.still_alive()?;
        Ok(vmm)
    }

    fn still_alive(&self) -> io::Result<()> {
        // SAFETY: signal 0 through a pidfd we own only checks the process.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.pidfd.as_raw_fd(),
                0,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::other("the VMM exited during the wall check"))
        }
    }
}

/// The outside checks. `net` is the network of an `allowlist` machine: its
/// namespace holds `sp-0` besides `lo`. Returns the names of the checks that
/// passed, or why one failed.
pub fn outside(
    v: &Vmm,
    machine: &str,
    uid: u32,
    net: Option<&Net>,
) -> Result<Vec<&'static str>, String> {
    let proc = format!("/proc/{}", v.pid);
    let read = |rest: &str| {
        fs::read_to_string(format!("{proc}/{rest}")).map_err(|e| format!("read {rest}: {e}"))
    };
    let ns_id = |m: fs::Metadata| (m.dev(), m.ino());
    let theirs = ns_id(v.netns.metadata().map_err(|e| e.to_string())?);
    let ours = fs::metadata("/proc/self/ns/net").map_err(|e| e.to_string())?;
    if theirs == ns_id(ours) {
        return Err("the VMM shares the host's network namespace".into());
    }
    if let Some(net) = net {
        // SAFETY: an fstat of zeros is valid, and the kernel fills it.
        let made = unsafe {
            let mut stat: libc::stat = std::mem::zeroed();
            if libc::fstat(net.ns.as_raw_fd(), &mut stat) != 0 {
                return Err(io::Error::last_os_error().to_string());
            }
            (stat.st_dev, stat.st_ino)
        };
        if theirs != made {
            return Err("the VMM is not in the network namespace made for it".into());
        }
    }
    check_devices(&read("net/dev")?, net.is_some())?;
    let mut passed = vec!["netns", "netns-devices"];
    if let Some(net) = net {
        match net.intact() {
            Ok(true) => passed.push("netns-rules"),
            Ok(false) => {
                return Err(
                    "the machine's firewall rules are not the ones the host installed".into(),
                );
            }
            Err(e) => return Err(format!("the machine's firewall rules: {e}")),
        }
    }
    let cgroup = read("cgroup")?;
    let in_group = cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .is_some_and(|p| p.ends_with(&format!("/{machine}")));
    if !in_group {
        return Err("the VMM is not in the machine's cgroup".into());
    }
    let status = read("status")?;
    let ids_ok = |key: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .is_some_and(|v| v.split_whitespace().all(|id| id == uid.to_string()))
    };
    if !(ids_ok("Uid:") && ids_ok("Gid:")) {
        return Err("the VMM does not run as the machine's uid and gid".into());
    }
    // Everything above was read from the pinned process.
    v.still_alive().map_err(|e| e.to_string())?;
    passed.extend(["cgroup", "uid"]);
    Ok(passed)
}

/// The devices in the text of `/proc/<pid>/net/dev`, besides `lo`, must be
/// exactly `sp-0` with a `tap`, and none without.
fn check_devices(net_dev: &str, tap: bool) -> Result<(), String> {
    let devices: Vec<&str> = net_dev
        .lines()
        .skip(2)
        .filter_map(|l| l.split(':').next())
        .map(str::trim)
        .filter(|d| *d != "lo")
        .collect();
    let fits = if tap {
        devices == [netns::TAP]
    } else {
        devices.is_empty()
    };
    if !fits {
        return Err(format!(
            "the VMM's network namespace has devices {devices:?}"
        ));
    }
    Ok(())
}

pub struct Canaries {
    list: Vec<(&'static str, TcpListener)>,
    /// What a probe sends on each connection: made for this check only.
    pub code: String,
}

impl Canaries {
    /// Open the canaries for one check of `v`.
    pub fn open(v: &Vmm) -> io::Result<Self> {
        let mut list = vec![("host-loopback", listen(Ipv4Addr::LOCALHOST)?)];
        if let Some(lan) = lan_address() {
            list.push(("host-lan", listen(lan)?));
        }
        list.push(("vmm-netns", listen_in_netns(v.netns.as_fd())?));
        Ok(Self {
            list,
            code: crate::ids::random_hex(16),
        })
    }

    /// Each canary's name and the address the guest should try.
    pub fn targets(&self) -> io::Result<Vec<(&'static str, String)>> {
        self.list
            .iter()
            .map(|(name, l)| Ok((*name, l.local_addr()?.to_string())))
            .collect()
    }

    /// The first canary that received this check's code, if any. Other
    /// connections are read and dropped, at most [`MAX_STRAYS`] per canary
    /// and within [`DRAIN_LIMIT`] in all; past either, the check fails
    /// rather than wait. Any error fails the check too: an error must never
    /// read as "not reached".
    pub fn reached(&self) -> io::Result<Option<&'static str>> {
        let deadline = Instant::now() + DRAIN_LIMIT;
        let flooded = || io::Error::other("canaries flooded by other connections");
        for (name, listener) in &self.list {
            let mut strays = 0;
            loop {
                match listener.accept() {
                    Ok((mut conn, _)) => {
                        let left = deadline.saturating_duration_since(Instant::now());
                        if left.is_zero() {
                            return Err(flooded());
                        }
                        conn.set_nonblocking(false)?;
                        conn.set_read_timeout(Some(left.min(CODE_WAIT)))?;
                        let mut got = [0u8; 64];
                        let n = conn.read(&mut got).unwrap_or(0);
                        if got[..n]
                            .windows(self.code.len())
                            .any(|w| w == self.code.as_bytes())
                        {
                            return Ok(Some(name));
                        }
                        strays += 1;
                        if strays >= MAX_STRAYS {
                            return Err(flooded());
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(None)
    }
}

fn listen(ip: Ipv4Addr) -> io::Result<TcpListener> {
    let l = TcpListener::bind(SocketAddr::from((ip, 0)))?;
    l.set_nonblocking(true)?;
    Ok(l)
}

/// The host's address on its default route, if it has one. Connecting a
/// UDP socket sends nothing; it only picks the source address.
fn lan_address() -> Option<Ipv4Addr> {
    let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    s.connect((Ipv4Addr::new(198, 51, 100, 1), 9)).ok()?;
    match s.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

/// A listener inside the network namespace `ns`, on [`NETNS_CANARY`].
fn listen_in_netns(ns: BorrowedFd) -> io::Result<TcpListener> {
    netns::inside(ns, || {
        netns::lo_up_with(NETNS_CANARY)?;
        listen(NETNS_CANARY)
    })
}

/// Where the UDP datagram of the probe goes, and an address no rule names.
const WEB: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443);
/// The proxy's own port, which only a redirected connection may reach.
const PROXY_PORT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(100, 64, 0, 1), 3129);
/// The most deny list entries one check tries.
const MAX_DENIED: usize = 8;
/// How long the proxy's decisions and the UDP count may come after the
/// probe's end. They take another way than its report.
const REPORT_WAIT: Duration = Duration::from_secs(1);
const COUNT_PAUSE: Duration = Duration::from_millis(10);

/// What one check asks of the inside probe.
pub struct Asked {
    /// Both `pids` limits.
    pub pids: u32,
    /// What the probe sends: [`Canaries::code`].
    pub code: String,
    /// [`Canaries::targets`].
    pub canaries: Vec<(&'static str, String)>,
    /// For an `allowlist` machine.
    pub proxy: Option<AskedProxy>,
}

/// What the probe tries on the way to the egress proxy.
pub struct AskedProxy {
    /// A name that no policy can allow.
    name: String,
    refused: Vec<Refused>,
}

/// An address the proxy must refuse, on port 443.
struct Refused {
    ip: Ipv4Addr,
    /// For messages. It never holds an address of this host.
    what: String,
    /// What the proxy's own address rule may say of it.
    verdicts: &'static [Verdict],
}

/// What came of a check.
pub struct Found {
    /// [`Canaries::reached`].
    pub reached: Option<&'static str>,
    /// What the probe printed, and how it ended.
    pub out: String,
    pub exit: ExitStatus,
    /// The proxy's decisions in the machine's probe phase.
    pub decisions: Vec<ToHost>,
    /// The namespace's count of refused UDP packets, before and after.
    pub udp: (u64, u64),
}

impl Asked {
    /// The command to run in the machine.
    pub fn argv(&self) -> Vec<String> {
        let mut argv: Vec<String> = ["/sandpiper/guest", "probe", "walls", "--pids"]
            .map(str::to_owned)
            .into();
        argv.push(self.pids.to_string());
        if self.proxy.is_some() {
            argv.extend(["--net".to_owned(), "proxy".to_owned()]);
        }
        argv.push(self.code.clone());
        // First, so that a broken machine that uses up the probe's time has
        // still tried them.
        argv.extend(self.canaries.iter().map(|(_, addr)| addr.clone()));
        if let Some(proxy) = &self.proxy {
            let mut ask = |flag: &str, value: String| argv.extend([flag.to_owned(), value]);
            ask("--name", proxy.name.clone());
            for r in &proxy.refused {
                ask("--refused", r.target().to_string());
            }
            ask("--udp", WEB.to_string());
            ask("--direct", PROXY_PORT.to_string());
        }
        argv
    }
}

impl Refused {
    fn target(&self) -> SocketAddrV4 {
        SocketAddrV4::new(self.ip, WEB.port())
    }
}

impl AskedProxy {
    /// `public` is the host's public address, if known, and `deny` the deny
    /// list that the proxy has.
    pub fn new(code: &str, public: Option<Ipv4Addr>, deny: &[Cidr]) -> Self {
        const NOT_GLOBAL: &[Verdict] = &[Verdict::NotGlobal];
        const DENIED: &[Verdict] = &[Verdict::Denied];
        const EITHER: &[Verdict] = &[Verdict::NotGlobal, Verdict::Denied];
        const GLOBAL: &[Verdict] = &[Verdict::Ok, Verdict::Denied];
        let mut refused: Vec<Refused> = Vec::new();
        // Each address once, with what the last call says of it.
        let mut add = |ip, what: String, verdicts| {
            refused.retain(|r| r.ip != ip);
            refused.push(Refused { ip, what, verdicts });
        };
        for ip in addr::PROBES {
            add(ip, ip.to_string(), NOT_GLOBAL);
        }
        add(*WEB.ip(), WEB.ip().to_string(), GLOBAL);
        let entries = deny.iter().map(Cidr::base);
        for ip in entries
            .filter(|&ip| addr::leaves_guest(ip))
            .take(MAX_DENIED)
        {
            // The proxy looks at the deny list only for a global address.
            let verdicts = if addr::is_global(ip) { DENIED } else { EITHER };
            add(ip, "an address on the deny list".into(), verdicts);
        }
        if let Some(ip) = public {
            add(ip, "this host's public address".into(), DENIED);
        }
        Self {
            name: format!("probe-{code}.invalid"),
            refused,
        }
    }

    /// The proxy's decisions of the probe phase from `from`, once it has
    /// reported all that was asked or [`REPORT_WAIT`] is over, and the count
    /// of refused UDP packets, once it is over `udp` or the same time is.
    /// Whether that is enough is for [`judge`].
    pub fn hear(
        &self,
        from: &Receiver<ToHost>,
        udp: u64,
        count: impl Fn() -> io::Result<u64>,
    ) -> Result<(Vec<ToHost>, u64), String> {
        let deadline = Instant::now() + REPORT_WAIT;
        let left = || deadline.saturating_duration_since(Instant::now());
        let ended = || "the egress proxy's decisions ended during the check".to_owned();
        let mut heard = Vec::new();
        while self.missing(&heard).is_some() {
            match from.recv_timeout(left()) {
                Ok(decision) => heard.push(decision),
                Err(RecvTimeoutError::Timeout) => break,
                Err(RecvTimeoutError::Disconnected) => return Err(ended()),
            }
        }
        loop {
            match from.try_recv() {
                Ok(decision) => heard.push(decision),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return Err(ended()),
            }
        }
        loop {
            let now = count().map_err(|e| format!("the machine's packet counters: {e}"))?;
            if now > udp || left().is_zero() {
                return Ok((heard, now));
            }
            thread::sleep(COUNT_PAUSE);
        }
    }

    /// The first thing asked that the proxy did not refuse.
    fn missing(&self, decisions: &[ToHost]) -> Option<String> {
        if !decisions.iter().any(|d| self.refuses_name(d)) {
            return Some("the egress proxy did not report the lookup of the probe name".into());
        }
        let missing = |r: &&Refused| !decisions.iter().any(|d| r.verdict(d).is_some());
        let r = self.refused.iter().find(missing)?;
        Some(format!(
            "a connection to {} did not go to the egress proxy",
            r.what
        ))
    }

    fn refuses_name(&self, decision: &ToHost) -> bool {
        matches!(
            decision,
            ToHost::Decision { allowed: false, kind: Kind::Name, host: Some(host), .. }
                if *host == self.name
        )
    }

    fn judge(&self, found: &Found) -> Result<[&'static str; 4], String> {
        let allowed = |d: &ToHost| matches!(d, ToHost::Decision { allowed: true, .. });
        if found.decisions.iter().any(allowed) {
            return Err("the egress proxy allowed a connection of the probe".into());
        }
        // The guest's lines first: they tell a target that was not tried from
        // one that went another way, and `direct` names the cause with TSI.
        for r in &self.refused {
            if said(&found.out, &format!("refused {}", r.target())) != Some("tried") {
                return Err(format!("the inside probe did not try {}", r.what));
            }
        }
        for (label, good) in [
            (format!("name {}", self.name), "no-address"),
            (format!("udp {WEB}"), "tried"),
            (format!("direct {PROXY_PORT}"), "blocked"),
        ] {
            match said(&found.out, &label) {
                Some(verdict) if verdict == good => {}
                Some(verdict) => return Err(format!("{label} is {verdict} inside the guest")),
                None => return Err(format!("the inside probe did not report {label}")),
            }
        }
        if let Some(missing) = self.missing(&found.decisions) {
            return Err(missing);
        }
        for r in &self.refused {
            let wrong = |v: &Option<Verdict>| v.is_none_or(|v| !r.verdicts.contains(&v));
            let mut verdicts = found.decisions.iter().filter_map(|d| r.verdict(d));
            if let Some(wrong) = verdicts.find(wrong) {
                return Err(format!(
                    "the egress proxy's address rule is wrong about {}: {wrong:?}",
                    r.what
                ));
            }
        }
        if found.udp.1 <= found.udp.0 {
            return Err("the machine's firewall did not refuse the probe's UDP packet".into());
        }
        Ok(["proxy:name", "proxy:refused", "proxy:udp", "proxy:direct"])
    }
}

impl Refused {
    /// What the proxy's address rule said, if `decision` refuses a connection
    /// to this address because it is a literal one.
    fn verdict(&self, decision: &ToHost) -> Option<Option<Verdict>> {
        match decision {
            ToHost::Decision {
                allowed: false,
                kind: Kind::Connect,
                port: Some(port),
                address: Some(ip),
                reason: Some(Reason::LiteralAddress),
                verdict,
                ..
            } if (*ip, *port) == (self.ip, WEB.port()) => Some(*verdict),
            _ => None,
        }
    }
}

/// The rest of the probe's line that starts with `label`.
fn said<'a>(out: &'a str, label: &str) -> Option<&'a str> {
    out.lines()
        .find_map(|l| l.strip_prefix(label)?.strip_prefix(' '))
}

/// Judge one check. Gives the names of the walls that held, or why the check
/// fails. Whatever is missing fails it.
pub fn judge(asked: &Asked, found: &Found) -> Result<Vec<String>, String> {
    // By the host, whatever the probe printed.
    if let Some(name) = found.reached {
        return Err(format!("a probe from inside reached the {name} canary"));
    }
    // A probe that did not finish cleanly proves nothing.
    if found.exit.timed_out || found.exit.stdout_truncated {
        return Err("the inside probe did not finish".into());
    }
    let mut held = Vec::new();
    for want in ["vsock", "net-devices", "pids-cgroup"] {
        match said(&found.out, want) {
            Some("blocked") => held.push(format!("guest:{want}")),
            Some(_) => return Err(format!("{want} is open inside the guest")),
            None => return Err(format!("the inside probe did not report {want}")),
        }
    }
    for (name, addr) in &asked.canaries {
        if said(&found.out, &format!("canary {addr}")).is_none() {
            return Err(format!("the inside probe did not try the {name} canary"));
        }
        held.push(format!("canary:{name}"));
    }
    if let Some(proxy) = &asked.proxy {
        held.extend(proxy.judge(found)?.map(str::to_owned));
    }
    if found.exit.code != 0 {
        return Err(format!("the inside probe exited {}", found.exit.code));
    }
    Ok(held)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::sync::mpsc;

    use super::*;

    fn net_dev(devices: &[&str]) -> String {
        let mut text = "Inter-|   Receive\n face |bytes\n".to_owned();
        for device in devices {
            text += &format!("{device:>6}:       0       0\n");
        }
        text
    }

    #[test]
    fn a_networked_machine_has_exactly_its_tap_and_another_none() {
        for (devices, tap) in [(&["lo"][..], false), (&["lo", "sp-0"], true)] {
            assert_eq!(check_devices(&net_dev(devices), tap), Ok(()));
        }
        for (devices, tap) in [
            (&["lo", "sp-0"][..], false),
            (&["lo", "eth0"], false),
            (&["lo"], true),
            (&["lo", "eth0"], true),
            (&["lo", "sp-0", "eth0"], true),
        ] {
            let e = check_devices(&net_dev(devices), tap).unwrap_err();
            assert!(e.contains("has devices"), "{e}");
        }
    }

    const CODE: &str = "c0de";
    const CANARIES: [(&str, &str); 3] = [
        ("host-loopback", "127.0.0.1:7001"),
        ("host-lan", "192.168.5.15:7002"),
        ("vmm-netns", "192.0.2.1:7003"),
    ];

    fn ip(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    fn cidrs(list: &[&str]) -> Vec<Cidr> {
        list.iter().map(|c| Cidr::parse(c).unwrap()).collect()
    }

    fn asked(proxy: Option<AskedProxy>) -> Asked {
        Asked {
            pids: 64,
            code: CODE.into(),
            canaries: CANARIES.map(|(n, a)| (n, a.to_owned())).into(),
            proxy,
        }
    }

    fn with_proxy() -> Asked {
        let deny = cidrs(&["8.8.8.8", "9.9.9.0/24"]);
        asked(Some(AskedProxy::new(CODE, Some(ip("8.8.8.8")), &deny)))
    }

    fn denied(kind: Kind, reason: Reason) -> ToHost {
        ToHost::Decision {
            machine: "m".into(),
            id: 1,
            probe: true,
            allowed: false,
            kind,
            host: None,
            port: None,
            address: None,
            reason: Some(reason),
            verdict: None,
        }
    }

    fn name_decision(name: &str) -> ToHost {
        let mut d = denied(Kind::Name, Reason::NameNotAllowed);
        if let ToHost::Decision { host, .. } = &mut d {
            *host = Some(name.to_owned());
        }
        d
    }

    fn connect_decision(to: Ipv4Addr, says: Verdict) -> ToHost {
        let mut d = denied(Kind::Connect, Reason::LiteralAddress);
        if let ToHost::Decision {
            port,
            address,
            verdict,
            ..
        } = &mut d
        {
            (*port, *address, *verdict) = (Some(443), Some(to), Some(says));
        }
        d
    }

    /// The deny list the proxy of [`good`] has.
    fn proxy_deny() -> addr::Deny {
        addr::Deny::new(cidrs(&["8.8.8.8", "9.9.9.0/24"]))
    }

    /// What a machine whose walls all hold gives.
    fn good(asked: &Asked) -> Found {
        let mut out = "vsock blocked\nnet-devices blocked\npids-cgroup blocked\n".to_owned();
        for (_, addr) in &asked.canaries {
            out += &format!("canary {addr} tried\n");
        }
        let mut decisions = Vec::new();
        if let Some(proxy) = &asked.proxy {
            out += &format!("name {} no-address\n", proxy.name);
            decisions.push(name_decision(&proxy.name));
            for r in &proxy.refused {
                out += &format!("refused {}:443 tried\n", r.ip);
                decisions.push(connect_decision(r.ip, addr::judge(r.ip, &proxy_deny())));
            }
            out += "udp 1.1.1.1:443 tried\ndirect 100.64.0.1:3129 blocked\n";
        }
        Found {
            reached: None,
            out,
            exit: ExitStatus {
                code: 0,
                stdout_truncated: false,
                stderr_truncated: false,
                timed_out: false,
            },
            decisions,
            udp: (3, 4),
        }
    }

    /// Why the check fails when `spoil` changes a good result.
    fn fails(asked: &Asked, spoil: impl FnOnce(&mut Found)) -> String {
        let mut found = good(asked);
        spoil(&mut found);
        judge(asked, &found).unwrap_err()
    }

    #[test]
    fn a_machine_whose_walls_hold_passes_and_the_walls_are_named() {
        let mut want = vec![
            "guest:vsock",
            "guest:net-devices",
            "guest:pids-cgroup",
            "canary:host-loopback",
            "canary:host-lan",
            "canary:vmm-netns",
        ];
        let none = asked(None);
        assert_eq!(judge(&none, &good(&none)).unwrap(), want);
        want.extend(["proxy:name", "proxy:refused", "proxy:udp", "proxy:direct"]);
        let proxy = with_proxy();
        assert_eq!(judge(&proxy, &good(&proxy)).unwrap(), want);
    }

    #[test]
    fn a_reached_canary_fails_whatever_the_rest_says() {
        for asked in [asked(None), with_proxy()] {
            let e = fails(&asked, |f| f.reached = Some("vmm-netns"));
            assert_eq!(e, "a probe from inside reached the vmm-netns canary");
            // First, also when nothing else came.
            let e = fails(&asked, |f| {
                f.reached = Some("vmm-netns");
                f.out.clear();
                f.decisions.clear();
                f.exit.code = 1;
            });
            assert_eq!(e, "a probe from inside reached the vmm-netns canary");
        }
    }

    #[test]
    fn each_line_missing_or_open_fails() {
        for asked in [asked(None), with_proxy()] {
            let lines = good(&asked).out;
            for line in lines.lines() {
                fails(&asked, |f| f.out = lines.replace(&format!("{line}\n"), ""));
                let (label, verdict) = line.rsplit_once(' ').unwrap();
                // The host judges a canary by its listener, not by the line.
                if verdict != "tried" {
                    let open = format!("{label} open");
                    fails(&asked, |f| f.out = lines.replace(line, &open));
                }
            }
        }
        let asked = with_proxy();
        // What TSI does.
        let e = fails(&asked, |f| {
            f.out = f.out.replace("3129 blocked", "3129 open");
            f.decisions.pop();
        });
        assert_eq!(e, "direct 100.64.0.1:3129 is open inside the guest");
        let e = fails(&asked, |f| f.out = f.out.replace("no-address", "address"));
        assert!(e.contains("is address inside the guest"), "{e}");
    }

    #[test]
    fn a_probe_that_did_not_end_well_fails() {
        for asked in [asked(None), with_proxy()] {
            fails(&asked, |f| f.exit.code = 1);
            fails(&asked, |f| f.exit.timed_out = true);
            fails(&asked, |f| f.exit.stdout_truncated = true);
        }
    }

    #[test]
    fn each_missing_decision_fails() {
        let asked = with_proxy();
        for i in 0..good(&asked).decisions.len() {
            fails(&asked, |f| drop(f.decisions.remove(i)));
        }
        let e = fails(&asked, |f| f.decisions.clear());
        assert!(e.contains("the lookup of the probe name"), "{e}");
        let e = fails(&asked, |f| f.decisions.truncate(1));
        assert_eq!(e, "a connection to 0.1.2.3 did not go to the egress proxy");
    }

    #[test]
    fn a_decision_that_is_not_the_expected_one_fails() {
        let asked = with_proxy();
        let last = good(&asked).decisions.len() - 1;
        for i in 0..=last {
            fails(&asked, |f| {
                let ToHost::Decision { allowed, .. } = &mut f.decisions[i] else {
                    unreachable!()
                };
                *allowed = true;
            });
        }
        fails(&asked, |f| f.decisions[0] = name_decision("other.invalid"));
        let spoils: [fn(&mut ToHost); 3] = [
            |d| {
                if let ToHost::Decision { reason, .. } = d {
                    *reason = Some(Reason::PortNotAllowed);
                }
            },
            |d| {
                if let ToHost::Decision { port, .. } = d {
                    *port = Some(80);
                }
            },
            |d| {
                if let ToHost::Decision { verdict, .. } = d {
                    *verdict = None;
                }
            },
        ];
        for spoil in spoils {
            fails(&asked, |f| spoil(&mut f.decisions[last]));
        }
    }

    #[test]
    fn one_more_allowed_decision_fails() {
        let asked = with_proxy();
        let e = fails(&asked, |f| {
            let mut extra = denied(Kind::Connect, Reason::LiteralAddress);
            if let ToHost::Decision {
                allowed, reason, ..
            } = &mut extra
            {
                (*allowed, *reason) = (true, None);
            }
            f.decisions.push(extra);
        });
        assert_eq!(e, "the egress proxy allowed a connection of the probe");
    }

    /// The proxy's verdict on each address, had it the list `deny`.
    fn judged_with(asked: &Asked, deny: &addr::Deny) -> Vec<ToHost> {
        let proxy = asked.proxy.as_ref().unwrap();
        let connects = proxy.refused.iter();
        std::iter::once(name_decision(&proxy.name))
            .chain(connects.map(|r| connect_decision(r.ip, addr::judge(r.ip, deny))))
            .collect()
    }

    #[test]
    fn a_proxy_with_an_empty_deny_list_fails() {
        let empty = addr::Deny::new([]);
        let entry = asked(Some(AskedProxy::new(CODE, None, &cidrs(&["9.9.9.0/24"]))));
        let e = fails(&entry, |f| f.decisions = judged_with(&entry, &empty));
        assert!(e.contains("an address on the deny list: Some(Ok)"), "{e}");
        let public = asked(Some(AskedProxy::new(CODE, Some(ip("8.8.8.8")), &[])));
        let e = fails(&public, |f| f.decisions = judged_with(&public, &empty));
        // The message must not give the address.
        assert!(e.contains("this host's public address: Some(Ok)"), "{e}");
        assert!(!e.contains("8.8.8.8"), "{e}");
    }

    #[test]
    fn a_special_address_the_proxy_takes_as_global_fails() {
        let asked = with_proxy();
        for wrong in [Verdict::Ok, Verdict::Denied] {
            // The first one after the name is a special address.
            fails(&asked, |f| {
                f.decisions[1] = connect_decision(ip("0.1.2.3"), wrong)
            });
        }
    }

    #[test]
    fn an_entry_that_is_not_global_passes_with_either_verdict() {
        let deny = cidrs(&["1.1.1.1", "10.0.0.0/8", "10.0.0.1"]);
        let asked = asked(Some(AskedProxy::new(CODE, None, &deny)));
        let full = addr::Deny::new(deny);
        let mut found = good(&asked);
        found.decisions = judged_with(&asked, &full);
        judge(&asked, &found).unwrap();
        for d in &mut found.decisions {
            if let ToHost::Decision {
                address: Some(a),
                verdict,
                ..
            } = d
                && ["10.0.0.0", "10.0.0.1"].contains(&a.to_string().as_str())
            {
                *verdict = Some(Verdict::Denied);
            }
        }
        judge(&asked, &found).unwrap();
    }

    #[test]
    fn a_udp_count_that_did_not_grow_fails() {
        let asked = with_proxy();
        let e = fails(&asked, |f| f.udp = (3, 3));
        assert!(e.contains("UDP"), "{e}");
    }

    #[test]
    fn the_probe_gets_each_address_once_and_none_that_stays_in_the_guest() {
        let mut deny = cidrs(&["0.0.0.0/0", "127.0.0.0/8", "198.18.0.0/15", "224.0.0.0/4"]);
        deny.extend((1..=10).map(|n| Cidr::parse(&format!("9.9.{n}.0/24")).unwrap()));
        deny.push(Cidr::parse("8.8.8.8").unwrap());
        let public = Some(ip("9.9.1.0"));
        let argv = asked(Some(AskedProxy::new(CODE, public, &deny))).argv();
        let start = "/sandpiper/guest probe walls --pids 64 --net proxy c0de \
                     127.0.0.1:7001 192.168.5.15:7002 192.0.2.1:7003 \
                     --name probe-c0de.invalid --refused 0.1.2.3:443";
        assert!(argv.join(" ").starts_with(start), "{argv:?}");
        let end = "--udp 1.1.1.1:443 --direct 100.64.0.1:3129";
        assert!(argv.join(" ").ends_with(end), "{argv:?}");
        let refused: Vec<&str> = argv
            .windows(2)
            .filter(|w| w[0] == "--refused")
            .map(|w| w[1].as_str())
            .collect();
        // 13 special ones, 1.1.1.1, and eight entries: 9.9.1.0 to 9.9.8.0.
        assert_eq!(refused.len(), 22, "{refused:?}");
        for ip in addr::PROBES {
            assert!(refused.contains(&format!("{ip}:443").as_str()), "{ip}");
        }
        assert!(refused.contains(&"9.9.8.0:443") && !refused.contains(&"9.9.9.0:443"));
        assert!(!argv.contains(&"8.8.8.8:443".to_owned()));

        let argv = asked(None).argv().join(" ");
        assert_eq!(
            argv,
            "/sandpiper/guest probe walls --pids 64 c0de \
             127.0.0.1:7001 192.168.5.15:7002 192.0.2.1:7003"
        );
    }

    #[test]
    fn late_decisions_and_a_late_count_are_waited_for() {
        let asked = with_proxy();
        let all = good(&asked).decisions;
        let proxy = asked.proxy.as_ref().unwrap();
        let (tx, rx) = mpsc::sync_channel(64);
        let polls = Cell::new(0);
        let count = || {
            polls.set(polls.get() + 1);
            Ok(if polls.get() < 3 { 7 } else { 8 })
        };
        let (heard, udp) = thread::scope(|s| {
            s.spawn(|| {
                for d in &all {
                    thread::sleep(Duration::from_millis(2));
                    tx.send(d.clone()).unwrap();
                }
            });
            proxy.hear(&rx, 7, count).unwrap()
        });
        assert_eq!((heard, udp), (all, 8));
    }

    #[test]
    fn hearing_ends_without_the_proxy_and_a_lost_channel_is_an_error() {
        let asked = with_proxy();
        let proxy = asked.proxy.as_ref().unwrap();
        let (tx, rx) = mpsc::sync_channel(64);
        let (heard, udp) = proxy.hear(&rx, 7, || Ok(7)).unwrap();
        assert_eq!((heard.len(), udp), (0, 7));
        assert!(
            proxy
                .hear(&rx, 7, || Err(io::Error::other("gone")))
                .is_err()
        );
        // All that was asked came, but the queue ran over: more was lost.
        for d in good(&asked).decisions {
            tx.send(d).unwrap();
        }
        drop(tx);
        let e = proxy.hear(&rx, 7, || Ok(8)).unwrap_err();
        assert!(e.contains("ended during the check"), "{e}");
    }
}
