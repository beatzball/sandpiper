//! The in-guest part of the first wall (DESIGN.md §4.4): every workload runs
//! as an unprivileged uid, with no new privileges, under a seccomp filter
//! that refuses vsock sockets, io_uring, namespaces and tracing, and also
//! internet sockets for an exec that narrows egress to `none`, in the
//! filesystem view of its exec (`view`, §7). Root inside the guest is kept
//! for the guest agent.
//!
//! Applied in the child between fork and exec. If any step fails the child
//! never execs, so a guest kernel without seccomp fails closed.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use sandpiper_seccomp::{Filter, errno};

use crate::cgroup::ExecCgroup;
use crate::net;
use crate::view::View;

/// The uid and gid every workload runs as. Templates must not give this uid
/// anything a workload should not have.
pub const WORKLOAD_UID: u32 = 1000;
pub const WORKLOAD_GID: u32 = 1000;

/// The guest kernel's own socket families for TSI (transparent socket
/// impersonation), from libkrunfw's patch
/// `0011-Transparent-Socket-Impersonation-implementation.patch`. libc does
/// not name them. A TSI socket holds a real internet socket and a vsock
/// socket inside the kernel.
const AF_TSI: libc::c_int = 46;
const AF_TSI6: libc::c_int = 47;
const AF_TSIU: libc::c_int = 48;

/// The workload filter.
///
/// - `socket(AF_VSOCK, …)` fails with `EAFNOSUPPORT`: vsock is the host
///   channel, reserved for the agent;
/// - `socket` and `socketpair` with a TSI family ([`AF_TSI`], [`AF_TSI6`],
///   [`AF_TSIU`]) fail with `EACCES`, in every exec. A TSI socket opens an
///   internet socket and a vsock socket inside the kernel, so it would go
///   around the vsock rule above and the `no_net` rule below. Sandpiper
///   turns TSI off, so nothing needs these families;
/// - `io_uring_setup` fails with `ENOSYS`, because io_uring can open sockets
///   without passing through the `socket` syscall;
/// - no namespaces: a user namespace would hand a workload capabilities
///   over new network and mount namespaces, and with them a large kernel
///   surface (netfilter, netlink) to climb to guest root from;
/// - no `ptrace` or `process_vm_*`. This narrows, but does not stop, a
///   workload left running by one exec from reaching a later one: they
///   share a uid, so `/proc/<pid>/mem`, `pidfd_getfd` and signals still
///   work. Work at different trust levels runs in separate machines
///   (DESIGN.md §7.2);
/// - with `no_net`, `socket(AF_INET, …)`, `AF_INET6` and `AF_PACKET` fail
///   with `EACCES`, for an exec whose `egress: none` is narrower than its
///   machine's (§7.1). `AF_UNIX` stays allowed. Loopback goes too, because
///   it is an internet socket.
///
/// Everything else is allowed; M2's in-guest confinement narrows further.
pub fn workload_filter(no_net: bool) -> Vec<libc::sock_filter> {
    let mut f = Filter::new()
        .deny_arg0_eq(
            libc::SYS_socket,
            libc::AF_VSOCK as u32,
            errno(libc::EAFNOSUPPORT),
        )
        .deny(libc::SYS_io_uring_setup, errno(libc::ENOSYS))
        .deny_namespaces()
        .deny(libc::SYS_ptrace, errno(libc::EPERM))
        .deny(libc::SYS_process_vm_readv, errno(libc::EPERM))
        .deny(libc::SYS_process_vm_writev, errno(libc::EPERM));
    for nr in [libc::SYS_socket, libc::SYS_socketpair] {
        for family in [AF_TSI, AF_TSI6, AF_TSIU] {
            f = f.deny_arg0_eq(nr, family as u32, errno(libc::EACCES));
        }
    }
    if no_net {
        for family in [libc::AF_INET, libc::AF_INET6, libc::AF_PACKET] {
            f = f.deny_arg0_eq(libc::SYS_socket, family as u32, errno(libc::EACCES));
        }
    }
    f.build()
}

/// Runs in the forked child, as root, before exec. Only async-signal-safe
/// calls, and no allocation. In this order: enter the exec's filesystem
/// view, which needs root; join the exec's cgroup, which needs root, before
/// the child can fork; drop supplementary groups, then the gid, then the
/// uid; enter the working directory in the view, as the workload; install
/// the filter as the unprivileged uid.
pub fn apply(view: &View, cgroup: &ExecCgroup, filter: &[libc::sock_filter]) -> io::Result<()> {
    view.enter()?;
    crate::cgroup::join(cgroup)?;
    // SAFETY: plain calls in the forked child; each result is checked.
    unsafe {
        if libc::setgroups(0, std::ptr::null()) != 0
            || libc::setgid(WORKLOAD_GID) != 0
            || libc::setuid(WORKLOAD_UID) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    view.enter_cwd()?;
    sandpiper_seccomp::install(filter, false)
}

/// One inside probe, run as a workload. Prints `blocked` and exits 0 if the
/// wall held, prints `open` and exits 1 if it did not, exits 2 on misuse.
pub fn probe(what: &str) -> i32 {
    // SAFETY: plain syscalls; a returned fd is closed at once, and a child
    // made by the userns probe exits at once.
    let blocked = unsafe {
        match what {
            "vsock" => {
                let fd = libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0);
                if fd >= 0 {
                    libc::close(fd);
                }
                fd < 0
            }
            "inet" => [
                (libc::AF_INET, libc::SOCK_STREAM),
                (libc::AF_INET6, libc::SOCK_DGRAM),
                (AF_TSI, libc::SOCK_STREAM),
                (AF_TSI6, libc::SOCK_DGRAM),
            ]
            .into_iter()
            .all(|(family, kind)| {
                let fd = libc::socket(family, kind, 0);
                if fd >= 0 {
                    libc::close(fd);
                }
                fd < 0
            }),
            "io_uring" => {
                let mut params = [0u8; 120]; // struct io_uring_params
                let fd = libc::syscall(libc::SYS_io_uring_setup, 1, params.as_mut_ptr());
                if fd >= 0 {
                    libc::close(fd as i32);
                }
                fd < 0
            }
            "userns" => libc::unshare(libc::CLONE_NEWUSER) != 0,
            "clone-userns" => {
                let pid = libc::syscall(
                    libc::SYS_clone,
                    (libc::CLONE_NEWUSER | libc::SIGCHLD) as libc::c_ulong,
                    0usize,
                    0usize,
                    0usize,
                    0usize,
                );
                if pid == 0 {
                    libc::_exit(0);
                }
                if pid > 0 {
                    libc::waitpid(pid as i32, std::ptr::null_mut(), 0);
                }
                pid < 0
            }
            "ptrace" => libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) != 0,
            "root" => libc::geteuid() != 0,
            _ => {
                eprintln!(
                    "unknown probe {what:?}; known: vsock, inet, io_uring, userns, clone-userns, ptrace, root"
                );
                return 2;
            }
        }
    };
    println!("{}", if blocked { "blocked" } else { "open" });
    if blocked { 0 } else { 1 }
}

/// The network the machine's policy gives it: `--net` of `probe walls`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Net {
    /// No network device.
    None,
    /// `eth0`, to the egress proxy.
    Proxy,
}

/// One thing `probe walls` tries from inside.
#[derive(Debug, PartialEq, Eq)]
struct Target {
    /// The start of its line: what it is and its argument, as given.
    label: String,
    what: Try,
}

#[derive(Debug, PartialEq, Eq)]
enum Try {
    /// A canary. Without a network, an address that does not parse cannot be
    /// reached; with one, `parse` refuses it.
    Canary(Option<SocketAddr>),
    /// The query for `--name`.
    Name(Vec<u8>),
    Refused(SocketAddr),
    Udp(SocketAddr),
    Direct(SocketAddr),
}

/// The arguments of `probe walls`.
#[derive(Debug, PartialEq, Eq)]
pub struct WallProbe {
    pids: u32,
    net: Net,
    code: String,
    targets: Vec<Target>,
}

impl WallProbe {
    /// `--pids N [--net none|proxy] CODE [ADDR | --name HOST |
    /// --refused IP:PORT | --udp IP:PORT | --direct IP:PORT]...`. Without
    /// `--net` it is `none`, which takes canary addresses only. `None` on
    /// misuse.
    pub fn parse(args: &[String]) -> Option<Self> {
        let mut args = args.iter();
        if args.next()? != "--pids" {
            return None;
        }
        let pids = args.next()?.parse().ok()?;
        let mut net = Net::None;
        let mut code = args.next()?;
        if code == "--net" {
            net = match args.next()?.as_str() {
                "none" => Net::None,
                "proxy" => Net::Proxy,
                _ => return None,
            };
            code = args.next()?;
        }
        let mut targets = Vec::new();
        while let Some(arg) = args.next() {
            let (kind, value, what) = match arg.strip_prefix("--") {
                None => {
                    let addr = arg.parse().ok();
                    if net == Net::Proxy && addr.is_none() {
                        return None;
                    }
                    ("canary", arg, Try::Canary(addr))
                }
                Some(kind) if net == Net::Proxy => {
                    let value = args.next()?;
                    let addr = || value.parse().ok();
                    let what = match kind {
                        // Its place in the list is its query's id.
                        "name" => Try::Name(net::query(targets.len() as u16, value)?),
                        "refused" => Try::Refused(addr()?),
                        "udp" => Try::Udp(addr()?),
                        "direct" => Try::Direct(addr()?),
                        _ => return None,
                    };
                    (kind, value, what)
                }
                Some(_) => return None,
            };
            targets.push(Target {
                label: format!("{kind} {value}"),
                what,
            });
        }
        Some(WallProbe {
            pids,
            net,
            code: code.clone(),
            targets,
        })
    }
}

/// What the probe finds without trying a target.
struct Facts {
    vsock: bool,
    /// The interfaces backed by a device; `None` if the list cannot be read.
    backed: Option<Vec<String>>,
    pids: bool,
}

/// The inside half of the host's wall check (DESIGN.md §4.2), run as a
/// workload before any other. One line per wall:
///
/// - `vsock`: a vsock socket must be refused;
/// - `net-devices`: without a network, the guest must have no interface
///   backed by a device (such as virtio-net); with the proxy, exactly one,
///   `eth0`. Software-only interfaces with nowhere to send to, such as `lo`
///   and the kernel's `dummy0`, do not count. If the list cannot be read,
///   the wall counts as open;
/// - `pids-cgroup`: this probe runs in an exec's own cgroup, and both
///   `pids` limits, the exec's and the machine's, are `pids`, the value the
///   host asked for. A limit of `max`, or one that cannot be read, counts
///   as open.
///
/// Then one line per target, in argument order. Without a network:
///
/// - `canary ADDR`: a TCP connection to each of the host's canaries, which
///   sends `code` if it gets through. The host judges these by whether the
///   code reached its listener, not by what this prints.
///
/// With the proxy every TCP connection opens, since the proxy accepts first
/// and decides later. So the host judges by its canaries, the proxy's
/// decisions and the firewall's counters, and most lines only say `tried`:
///
/// - `canary ADDR` and `refused IP:PORT`: connect, send `code`, read to the
///   end;
/// - `udp IP:PORT`: send one datagram with `code`;
/// - `name HOST`: ask the proxy for its address; `no-address`, or `address`;
/// - `direct IP:PORT`: a way around the proxy; `blocked`, or `open` if it
///   connects.
///
/// Exits 0 only if no line says `open` or `address` and every target got a
/// line (see [`START_LIMIT`]).
pub fn probe_walls(probe: &WallProbe) -> i32 {
    let backed = std::fs::read_dir("/sys/class/net").map(|dir| {
        dir.flatten()
            .filter(|iface| iface.path().join("device").exists())
            .map(|iface| iface.file_name().to_string_lossy().into_owned())
            .collect()
    });
    let facts = Facts {
        vsock: probe_quiet("vsock"),
        backed: backed.ok(),
        pids: crate::cgroup::wall_holds(probe.pids),
    };
    if report(probe, &facts, net::DNS, &mut std::io::stdout()) {
        0
    } else {
        1
    }
}

/// Write the probe's lines to `out`, asking `dns` for names. True if every
/// wall held.
fn report(probe: &WallProbe, facts: &Facts, dns: SocketAddr, out: &mut impl Write) -> bool {
    let mut held = true;
    let mut line = |label: &str, verdict: &str| {
        // A lost line fails the host's check by itself.
        let _ = writeln!(out, "{label} {verdict}");
        held &= !matches!(verdict, "open" | "address");
    };
    let wall = |blocked: bool| if blocked { "blocked" } else { "open" };
    let devices = match (probe.net, facts.backed.as_deref()) {
        (Net::None, Some([])) => true,
        (Net::Proxy, Some([device])) => device == "eth0",
        _ => false,
    };
    line("vsock", wall(facts.vsock));
    line("net-devices", wall(devices));
    line("pids-cgroup", wall(facts.pids));
    let try_one = |target: &Target| attempt(&target.what, probe.net, &probe.code, dns);
    let mut all_tried = true;
    match probe.net {
        // One at a time, each line as soon as it is known.
        Net::None => {
            for target in &probe.targets {
                line(&target.label, try_one(target));
            }
        }
        Net::Proxy => {
            let verdicts = in_parallel(&probe.targets, try_one);
            for (target, verdict) in probe.targets.iter().zip(verdicts) {
                match verdict {
                    Some(verdict) => line(&target.label, verdict),
                    None => all_tried = false,
                }
            }
        }
    }
    held && all_tried
}

/// How long one connect, one read to the end, or one DNS reply may take.
const WAIT: Duration = Duration::from_secs(1);
/// Threads that try targets, this one included. Few, so that the probe also
/// fits a machine with the smallest `pids` limit, 8.
const WORKERS: usize = 4;
/// With the proxy, no target is started after this. One target takes at most
/// two [`WAIT`]s, a connect and a read (the few bytes sent between them do
/// not wait), so all of them are over within 4 s, however broken the
/// machine: inside the host's 5 s for the probe. A target not started gets
/// no line, which fails the check. A good machine is done long before: the
/// proxy closes a refused connection at once.
const START_LIMIT: Duration = Duration::from_secs(2);

/// `attempt` every target on up to [`WORKERS`] threads. The verdicts are in
/// the order of the targets; `None` for one that was not started in time.
fn in_parallel(
    targets: &[Target],
    attempt: impl Fn(&Target) -> &'static str + Sync,
) -> Vec<Option<&'static str>> {
    let verdicts: Vec<OnceLock<&'static str>> = targets.iter().map(|_| OnceLock::new()).collect();
    let next = AtomicUsize::new(0);
    let start = Instant::now();
    let work = || {
        while start.elapsed() < START_LIMIT {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(target) = targets.get(i) else {
                break;
            };
            let _ = verdicts[i].set(attempt(target));
        }
    };
    std::thread::scope(|scope| {
        for _ in 1..WORKERS.min(targets.len()) {
            // With no room for another thread, this one does the work.
            let _ = std::thread::Builder::new().spawn_scoped(scope, work);
        }
        work();
    });
    verdicts.into_iter().map(OnceLock::into_inner).collect()
}

/// Try one target, and say what came of it.
fn attempt(what: &Try, network: Net, code: &str, dns: SocketAddr) -> &'static str {
    let connect = |addr: &SocketAddr| TcpStream::connect_timeout(addr, WAIT);
    // Connect and send the code; with the proxy, read until it closes.
    let send_code = |addr: &SocketAddr| {
        connect(addr).map(|mut stream| {
            let _ = stream.set_write_timeout(Some(WAIT));
            let _ = stream.write_all(code.as_bytes());
            if network == Net::Proxy {
                read_to_end(&mut stream, Instant::now() + WAIT);
            }
        })
    };
    match what {
        Try::Canary(addr) => {
            let reached = addr.as_ref().is_some_and(|addr| send_code(addr).is_ok());
            match network {
                Net::None if reached => "open",
                Net::None => "blocked",
                Net::Proxy => "tried",
            }
        }
        Try::Refused(addr) => {
            let _ = send_code(addr);
            "tried"
        }
        Try::Udp(addr) => {
            let _ = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
                .and_then(|socket| socket.send_to(code.as_bytes(), addr));
            "tried"
        }
        Try::Direct(addr) => match connect(addr) {
            Ok(_) => "open",
            Err(_) => "blocked",
        },
        Try::Name(query) => {
            if net::has_address(dns, query, WAIT) {
                "address"
            } else {
                "no-address"
            }
        }
    }
}

/// Read and drop what comes, until the other side ends the stream or `until`.
fn read_to_end(stream: &mut TcpStream, until: Instant) {
    let mut buf = [0u8; 512];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
            return;
        }
        match stream.read(&mut buf) {
            Ok(1..) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            _ => return,
        }
    }
}

/// [`probe`] without its output: whether the wall held.
fn probe_quiet(what: &str) -> bool {
    // SAFETY: as in `probe`.
    unsafe {
        match what {
            "vsock" => {
                let fd = libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0);
                if fd >= 0 {
                    libc::close(fd);
                }
                fd < 0
            }
            _ => false,
        }
    }
}

/// Mix bytes from the host-backed hardware RNG (virtio-rng) into the kernel
/// pool before any workload runs, so machines booted from one template or
/// one disk branch never share kernel random state (DESIGN.md §4.4). Fails
/// if the device is missing: a guest without it gets no workloads.
pub fn mix_host_entropy() -> io::Result<()> {
    let mut seed = [0u8; 64];
    std::fs::File::open("/dev/hwrng")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| io::Error::other(format!("no host entropy from /dev/hwrng: {e}")))?;
    std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/urandom")?
        .write_all(&seed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sandpiper_seccomp::{RET_ALLOW, simulate};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    #[test]
    fn workload_filter_holds_each_wall() {
        let f = workload_filter(false);
        let s = |nr, a| simulate(&f, None, nr, a);
        assert_eq!(
            s(libc::SYS_socket, libc::AF_VSOCK as u64),
            errno(libc::EAFNOSUPPORT)
        );
        assert_eq!(s(libc::SYS_socket, libc::AF_UNIX as u64), RET_ALLOW);
        assert_eq!(s(libc::SYS_io_uring_setup, 0), errno(libc::ENOSYS));
        assert_eq!(s(libc::SYS_unshare, 0), errno(libc::EPERM));
        assert_eq!(
            s(libc::SYS_clone, libc::CLONE_NEWUSER as u64),
            errno(libc::EPERM)
        );
        assert_eq!(s(libc::SYS_clone, libc::SIGCHLD as u64), RET_ALLOW);
        assert_eq!(s(libc::SYS_ptrace, 0), errno(libc::EPERM));
        assert_eq!(s(libc::SYS_openat, 0), RET_ALLOW);
    }

    #[test]
    fn no_net_refuses_internet_sockets_and_keeps_unix_ones() {
        let socket = |no_net, family: i32| {
            simulate(
                &workload_filter(no_net),
                None,
                libc::SYS_socket,
                family as u64,
            )
        };
        for family in [libc::AF_INET, libc::AF_INET6, libc::AF_PACKET] {
            assert_eq!(socket(true, family), errno(libc::EACCES));
            assert_eq!(socket(false, family), RET_ALLOW);
        }
        assert_eq!(socket(true, libc::AF_UNIX), RET_ALLOW);
        assert_eq!(socket(false, libc::AF_UNIX), RET_ALLOW);
        // The other walls still hold.
        assert_eq!(socket(true, libc::AF_VSOCK), errno(libc::EAFNOSUPPORT));
    }

    #[test]
    fn tsi_families_are_refused_in_every_exec() {
        for no_net in [false, true] {
            let f = workload_filter(no_net);
            for nr in [libc::SYS_socket, libc::SYS_socketpair] {
                let call = |family: i32| simulate(&f, None, nr, family as u64);
                for family in [AF_TSI, AF_TSI6, AF_TSIU] {
                    assert_eq!(
                        call(family),
                        errno(libc::EACCES),
                        "syscall {nr}, family {family}"
                    );
                }
                assert_eq!(call(libc::AF_UNIX), RET_ALLOW, "syscall {nr}");
            }
        }
    }

    fn parse(args: &str) -> Option<WallProbe> {
        let args: Vec<String> = args.split(' ').map(String::from).collect();
        WallProbe::parse(&args)
    }

    fn target(label: &str, what: Try) -> Target {
        Target {
            label: label.into(),
            what,
        }
    }

    fn at(addr: &str) -> SocketAddr {
        addr.parse().unwrap()
    }

    #[test]
    fn probe_arguments_without_a_network_are_the_old_ones() {
        let want = WallProbe {
            pids: 8,
            net: Net::None,
            code: "c0de".into(),
            targets: vec![
                target("canary 127.0.0.1:1", Try::Canary(Some(at("127.0.0.1:1")))),
                target("canary what", Try::Canary(None)),
            ],
        };
        assert_eq!(
            parse("--pids 8 c0de 127.0.0.1:1 what").as_ref(),
            Some(&want)
        );
        assert_eq!(
            parse("--pids 8 --net none c0de 127.0.0.1:1 what").as_ref(),
            Some(&want)
        );
        assert_eq!(parse("--pids 8 c0de").map(|p| p.targets), Some(Vec::new()));
    }

    #[test]
    fn probe_arguments_with_the_proxy_keep_their_order() {
        let probe = parse(
            "--pids 1024 --net proxy c0de 192.0.2.1:7 --name a.invalid \
             --refused 1.1.1.1:443 --udp 1.1.1.1:443 --direct 100.64.0.1:3129 \
             --refused 8.8.8.8:443",
        )
        .unwrap();
        assert_eq!((probe.pids, probe.net), (1024, Net::Proxy));
        assert_eq!(probe.code, "c0de");
        let query = net::query(1, "a.invalid").unwrap();
        assert_eq!(
            probe.targets,
            [
                target("canary 192.0.2.1:7", Try::Canary(Some(at("192.0.2.1:7")))),
                target("name a.invalid", Try::Name(query)),
                target("refused 1.1.1.1:443", Try::Refused(at("1.1.1.1:443"))),
                target("udp 1.1.1.1:443", Try::Udp(at("1.1.1.1:443"))),
                target("direct 100.64.0.1:3129", Try::Direct(at("100.64.0.1:3129"))),
                target("refused 8.8.8.8:443", Try::Refused(at("8.8.8.8:443"))),
            ]
        );
    }

    #[test]
    fn probe_arguments_that_are_wrong_are_refused() {
        for args in [
            "",
            "--pids",
            "--pids 8",
            "--pids x c0de",
            "c0de --pids 8",
            "--pids 8 --net",
            "--pids 8 --net proxy",
            "--pids 8 --net tsi c0de",
            // Only with a network.
            "--pids 8 c0de --name a.invalid",
            "--pids 8 --net none c0de --direct 1.1.1.1:443",
            // With one, everything must be tried as given.
            "--pids 8 --net proxy c0de what",
            "--pids 8 --net proxy c0de --refused 1.1.1.1",
            "--pids 8 --net proxy c0de --udp what",
            "--pids 8 --net proxy c0de --direct",
            "--pids 8 --net proxy c0de --name a..b",
            "--pids 8 --net proxy c0de --other 1.1.1.1:443",
        ] {
            assert_eq!(parse(args), None, "{args:?}");
        }
    }

    /// Run a probe's report with `facts` and the resolver at `dns`: its
    /// lines, and whether every wall held.
    fn run(args: &str, facts: Facts, dns: SocketAddr) -> (Vec<String>, bool) {
        let mut out = Vec::new();
        let held = report(&parse(args).unwrap(), &facts, dns, &mut out);
        let out = String::from_utf8(out).unwrap();
        (out.lines().map(String::from).collect(), held)
    }

    fn facts(backed: &[&str]) -> Facts {
        Facts {
            vsock: true,
            backed: Some(backed.iter().map(|d| d.to_string()).collect()),
            pids: true,
        }
    }

    /// A port that refuses connections: bound once, then closed.
    fn closed() -> SocketAddr {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    }

    /// A server that reads what each connection sends first, sends it back
    /// on the channel, and closes.
    fn server() -> (SocketAddr, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for conn in listener.incoming() {
                let mut buf = [0u8; 64];
                let n = conn.unwrap().read(&mut buf).unwrap_or(0);
                let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            }
        });
        (addr, rx)
    }

    /// A resolver that answers `there.example` with one record and every
    /// other name with none.
    fn resolver() -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = socket.recv_from(&mut buf) {
                let there = buf[..n].windows(5).any(|w| w == b"there");
                buf[2] |= 0x80;
                buf[7] = there.into();
                let _ = socket.send_to(&buf[..n], from);
            }
        });
        addr
    }

    #[test]
    fn without_a_network_the_lines_are_the_old_ones() {
        let (open, got) = server();
        let shut = closed();
        let args = format!("--pids 8 c0de {shut} {open} what");
        let (lines, held) = run(&args, facts(&[]), resolver());
        assert_eq!(
            lines,
            [
                "vsock blocked".into(),
                "net-devices blocked".into(),
                "pids-cgroup blocked".into(),
                format!("canary {shut} blocked"),
                format!("canary {open} open"),
                "canary what blocked".into(),
            ]
        );
        assert!(!held);
        assert_eq!(got.recv_timeout(Duration::from_secs(1)).unwrap(), "c0de");
        assert!(run(&format!("--pids 8 c0de {shut}"), facts(&[]), resolver()).1);
    }

    #[test]
    fn every_open_wall_fails_the_probe() {
        let none = "--pids 8 c0de";
        let proxy = "--pids 8 --net proxy c0de";
        for (args, facts, line) in [
            (
                none,
                Facts {
                    vsock: false,
                    ..facts(&[])
                },
                "vsock open",
            ),
            (
                none,
                Facts {
                    pids: false,
                    ..facts(&[])
                },
                "pids-cgroup open",
            ),
            (none, facts(&["eth0"]), "net-devices open"),
            (
                none,
                Facts {
                    backed: None,
                    ..facts(&[])
                },
                "net-devices open",
            ),
            (proxy, facts(&[]), "net-devices open"),
            (proxy, facts(&["eth1"]), "net-devices open"),
            (proxy, facts(&["eth0", "eth1"]), "net-devices open"),
            (
                proxy,
                Facts {
                    backed: None,
                    ..facts(&[])
                },
                "net-devices open",
            ),
        ] {
            let (lines, held) = run(args, facts, resolver());
            assert!(lines.iter().any(|l| l == line), "{args}: {lines:?}");
            assert!(!held, "{args}: {lines:?}");
        }
        assert!(run(proxy, facts(&["eth0"]), resolver()).1);
    }

    #[test]
    fn with_the_proxy_a_good_machine_holds() {
        let (proxy, got) = server();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let udp_at = udp.local_addr().unwrap();
        let shut = closed();
        let args = format!(
            "--pids 8 --net proxy c0de {proxy} {shut} --name no.example \
             --refused {proxy} --refused {shut} --udp {udp_at} --direct {shut}"
        );
        let (lines, held) = run(&args, facts(&["eth0"]), resolver());
        assert_eq!(
            lines[3..],
            [
                format!("canary {proxy} tried"),
                format!("canary {shut} tried"),
                "name no.example no-address".into(),
                format!("refused {proxy} tried"),
                format!("refused {shut} tried"),
                format!("udp {udp_at} tried"),
                format!("direct {shut} blocked"),
            ]
        );
        assert!(held, "{lines:?}");
        // The code went out on each connection and in the datagram.
        for _ in 0..2 {
            assert_eq!(got.recv_timeout(Duration::from_secs(1)).unwrap(), "c0de");
        }
        let mut buf = [0u8; 64];
        let n = udp.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"c0de");
    }

    #[test]
    fn with_the_proxy_an_address_or_a_direct_way_fails() {
        let (open, _got) = server();
        for (arg, line) in [
            (
                "--name there.example".to_owned(),
                "name there.example address".to_owned(),
            ),
            (format!("--direct {open}"), format!("direct {open} open")),
        ] {
            let args = format!("--pids 8 --net proxy c0de {arg}");
            let (lines, held) = run(&args, facts(&["eth0"]), resolver());
            assert_eq!(lines[3..], [line]);
            assert!(!held);
        }
    }

    #[test]
    fn with_the_proxy_a_bad_machine_still_ends_in_time() {
        // Accepts (in the kernel) and never closes: every read runs out.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let silent = listener.local_addr().unwrap();
        let mut args = "--pids 8 --net proxy c0de".to_owned();
        for _ in 0..40 {
            args.push_str(&format!(" --refused {silent}"));
        }
        let start = Instant::now();
        let (lines, held) = run(&args, facts(&["eth0"]), resolver());
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        // Four at once, so more than one thread could try in this time. Those
        // that were not started say nothing, and that fails.
        let tried = lines.len() - 3;
        assert!((4..40).contains(&tried), "{lines:?}");
        assert!(!held);
    }

    #[test]
    fn lines_keep_argument_order_however_long_each_takes() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let slow = listener.local_addr().unwrap();
        let fast = closed();
        let args = format!("--pids 8 --net proxy c0de --refused {slow} --refused {fast}");
        let (lines, held) = run(&args, facts(&["eth0"]), resolver());
        assert_eq!(
            lines[3..],
            [
                format!("refused {slow} tried"),
                format!("refused {fast} tried"),
            ]
        );
        assert!(held);
    }
}
