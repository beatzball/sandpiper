//! The guest's side of the network of an `egress: allowlist` machine
//! (DESIGN.md §7.3): one device, `eth0`, with the host at the other end.
//! The guest agent configures it at boot, with ioctls, since a template
//! need not hold an `ip` binary. The same file holds the hand-made DNS
//! query of the wall probe.
//!
//! None of this is a wall. The host's firewall holds the machine whatever
//! the guest does; a guest that is set up wrong only fails its wall check.

use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

/// The guest's end of the link, a `/30`.
const GUEST: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);
const NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 252);
/// The host's end: the default route, and the DNS server the proxy answers.
const HOST: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
pub const DNS: SocketAddr = SocketAddr::new(IpAddr::V4(HOST), 53);

/// Present only when `eth0` is backed by a device.
const DEVICE: &str = "/sys/class/net/eth0/device";
const IPV6_OFF: &str = "/proc/sys/net/ipv6/conf/eth0/disable_ipv6";
const RESOLV_CONF: &str = "/etc/resolv.conf";
/// Names [`HOST`].
const RESOLV: &str = "nameserver 100.64.0.1\noptions timeout:2 attempts:2\n";

/// Configure the machine's network, if it has one. A step that fails is
/// printed and the rest goes on: the wall check then fails the machine.
pub fn setup() {
    if !Path::new(DEVICE).exists() {
        return;
    }
    // In this order: IPv6 goes off before the link comes up.
    for (step, result) in [
        ("turn IPv6 off on eth0", disable_ipv6()),
        ("configure eth0", configure()),
        (
            "write /etc/resolv.conf",
            write_resolv_conf(Path::new(RESOLV_CONF)),
        ),
    ] {
        if let Err(e) = result {
            eprintln!("sandpiper-guest: cannot {step}: {e}");
        }
    }
}

/// Give `eth0` its address, bring it up and add the default route.
fn configure() -> io::Result<()> {
    // Any internet socket takes these ioctls.
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    // SAFETY: each request is given the struct it reads, which outlives the
    // call and is not written to.
    let ioctl = |request, arg: *const libc::c_void, what: &str| unsafe {
        if libc::ioctl(socket.as_raw_fd(), request as libc::Ioctl, arg) < 0 {
            let e = io::Error::last_os_error();
            Err(io::Error::new(e.kind(), format!("{what}: {e}")))
        } else {
            Ok(())
        }
    };
    // SAFETY: all zeroes is a valid `ifreq`.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (d, b) in req.ifr_name.iter_mut().zip(b"eth0\0") {
        *d = *b as libc::c_char;
    }
    let ifreq = |req: &libc::ifreq| (req as *const libc::ifreq).cast::<libc::c_void>();
    req.ifr_ifru.ifru_addr = sockaddr(GUEST);
    ioctl(libc::SIOCSIFADDR, ifreq(&req), "set the address")?;
    req.ifr_ifru.ifru_netmask = sockaddr(NETMASK);
    ioctl(libc::SIOCSIFNETMASK, ifreq(&req), "set the netmask")?;
    req.ifr_ifru.ifru_flags = (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    ioctl(libc::SIOCSIFFLAGS, ifreq(&req), "bring it up")?;

    // SAFETY: all zeroes is a valid `rtentry`.
    let mut route: libc::rtentry = unsafe { std::mem::zeroed() };
    route.rt_dst = sockaddr(Ipv4Addr::UNSPECIFIED);
    route.rt_genmask = sockaddr(Ipv4Addr::UNSPECIFIED);
    route.rt_gateway = sockaddr(HOST);
    route.rt_flags = libc::RTF_UP | libc::RTF_GATEWAY;
    let route = (&route as *const libc::rtentry).cast::<libc::c_void>();
    ioctl(libc::SIOCADDRT, route, "add the default route")
}

/// `ip` as the `sockaddr` the network ioctls take.
fn sockaddr(ip: Ipv4Addr) -> libc::sockaddr {
    let sin = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from(ip).to_be(),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: an internet address is a `sockaddr` of the same size, and both
    // are plain bytes.
    unsafe { std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(sin) }
}

/// A kernel without IPv6 has no such file, and nothing to turn off.
fn disable_ipv6() -> io::Result<()> {
    match OpenOptions::new().write(true).open(IPV6_OFF) {
        Ok(mut f) => f.write_all(b"1"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Replace `path` with a file that names the host as the DNS server. The new
/// file is made beside it and renamed over it, so a symlink at `path` is
/// replaced and never written through.
fn write_resolv_conf(path: &Path) -> io::Result<()> {
    let new = path.with_extension("conf.sandpiper");
    match fs::remove_file(&new) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = OpenOptions::new().write(true).create_new(true).open(&new)?;
    file.write_all(RESOLV.as_bytes())?;
    // Set here: the umask would narrow a mode given to `open`. The workload
    // must be able to read it.
    file.set_permissions(Permissions::from_mode(0o644))?;
    fs::rename(&new, path)
}

/// A DNS query with `id`, for the IPv4 address of `host`. `None` if `host`
/// is not a name a query can hold.
pub fn query(id: u16, host: &str) -> Option<Vec<u8>> {
    let mut q = id.to_be_bytes().to_vec();
    // Recursion desired; one question, no other records.
    q.extend([0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    let header = q.len();
    for label in host.strip_suffix('.').unwrap_or(host).split('.') {
        let len = u8::try_from(label.len())
            .ok()
            .filter(|len| (1..=63).contains(len))?;
        q.push(len);
        q.extend(label.as_bytes());
    }
    q.push(0);
    if q.len() - header > 255 {
        return None;
    }
    q.extend([0, 1, 0, 1]); // type A, class IN
    Some(q)
}

/// Whether `reply` has an answer record, if it is a reply to query `id`.
fn reply_has_answer(reply: &[u8], id: u16) -> Option<bool> {
    let header = reply.get(..12)?;
    let is_reply = header[2] & 0x80 != 0;
    (header[..2] == id.to_be_bytes() && is_reply).then(|| header[6..8] != [0, 0])
}

/// Send `query`, made by [`query`], to `server` and wait for its reply. True
/// only if a reply with an answer record comes within `wait`.
pub fn has_address(server: SocketAddr, query: &[u8], wait: Duration) -> bool {
    let ask = || -> io::Result<bool> {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        // Connected: only the server's datagrams arrive.
        socket.connect(server)?;
        socket.send(query)?;
        let id = u16::from_be_bytes([query[0], query[1]]);
        let until = Instant::now() + wait;
        let mut buf = [0u8; 512];
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(false);
            }
            socket.set_read_timeout(Some(left))?;
            let n = socket.recv(&mut buf)?;
            if let Some(answered) = reply_has_answer(&buf[..n], id) {
                return Ok(answered);
            }
        }
    };
    ask().unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::net::UdpSocket;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::process::Command;
    use std::thread;
    use std::time::Instant;

    /// A reply header: `id`, the flags' first byte, and the answer count.
    fn reply(id: u16, flags: u8, answers: u16) -> Vec<u8> {
        let mut r = id.to_be_bytes().to_vec();
        r.extend([flags, 0, 0, 1]);
        r.extend(answers.to_be_bytes());
        r.extend([0, 0, 0, 0]);
        r
    }

    #[test]
    fn query_is_one_question_for_an_a_record() {
        let want = [
            0x12, 0x34, // id
            0x01, 0x00, // recursion desired
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // one question
            0x02, b'a', b'b', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x00, // name
            0x00, 0x01, 0x00, 0x01, // A, IN
        ];
        assert_eq!(query(0x1234, "ab.example").as_deref(), Some(&want[..]));
        assert_eq!(query(0x1234, "ab.example.").as_deref(), Some(&want[..]));
    }

    #[test]
    fn query_refuses_what_is_not_a_name() {
        let long_label = "a".repeat(64);
        let long_name = format!("{0}.{0}.{0}.{0}", "a".repeat(63));
        for host in ["", ".", "a..b", ".a", &long_label, &long_name] {
            assert_eq!(query(1, host), None, "{host:?}");
        }
        assert!(query(1, &"a".repeat(63)).is_some());
    }

    #[test]
    fn a_reply_with_an_answer_record_is_an_address() {
        assert_eq!(reply_has_answer(&reply(7, 0x81, 1), 7), Some(true));
        assert_eq!(reply_has_answer(&reply(7, 0x81, 0x100), 7), Some(true));
        assert_eq!(reply_has_answer(&reply(7, 0x81, 0), 7), Some(false));
    }

    #[test]
    fn what_is_not_a_reply_to_the_query_is_passed_over() {
        for other in [
            reply(8, 0x81, 1),                // another id
            reply(7, 0x01, 1),                // a query, not a reply
            reply(7, 0x81, 1)[..11].to_vec(), // cut short
            Vec::new(),
        ] {
            assert_eq!(reply_has_answer(&other, 7), None, "{other:?}");
        }
    }

    /// A resolver on loopback that answers one query with `replies`.
    fn resolver(replies: Vec<Vec<u8>>) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (_, from) = socket.recv_from(&mut buf).unwrap();
            for r in replies {
                socket.send_to(&r, from).unwrap();
            }
        });
        addr
    }

    #[test]
    fn has_address_waits_for_its_own_reply() {
        let q = query(7, "a.example").unwrap();
        let wait = Duration::from_secs(1);
        let server = resolver(vec![reply(8, 0x81, 0), reply(7, 0x81, 1)]);
        assert!(has_address(server, &q, wait));
        let server = resolver(vec![reply(7, 0x81, 0)]);
        assert!(!has_address(server, &q, wait));
    }

    #[test]
    fn has_address_gives_up_after_its_wait() {
        let q = query(7, "a.example").unwrap();
        // Only replies to another query: they do not stretch the wait.
        let server = resolver(vec![reply(8, 0x81, 1); 3]);
        let start = Instant::now();
        assert!(!has_address(server, &q, Duration::from_millis(200)));
        assert!(start.elapsed() >= Duration::from_millis(200));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    /// An empty directory of this test's own.
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sandpiper-net-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        dir
    }

    const WANT: &str = "nameserver 100.64.0.1\noptions timeout:2 attempts:2\n";

    #[test]
    fn resolv_conf_names_the_proxy() {
        let dir = scratch("resolv");
        let path = dir.join("resolv.conf");
        fs::write(&path, "nameserver 1.1.1.1\n").unwrap();
        write_resolv_conf(&path).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), WANT);
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o644);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn resolv_conf_never_writes_through_a_link() {
        let dir = scratch("link");
        let target = dir.join("target");
        fs::write(&target, "keep").unwrap();
        let path = dir.join("resolv.conf");
        // A link at the file, and one at the name the new file is made under.
        symlink(&target, &path).unwrap();
        symlink(&target, dir.join("resolv.conf.sandpiper")).unwrap();
        write_resolv_conf(&path).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
        assert!(fs::symlink_metadata(&path).unwrap().is_file());
        assert_eq!(fs::read_to_string(&path).unwrap(), WANT);
        fs::remove_dir_all(&dir).unwrap();
    }

    fn ip(args: &str) -> String {
        let out = Command::new("ip").args(args.split(' ')).output().unwrap();
        assert!(out.status.success(), "ip {args}: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    }

    /// Against the real kernel, in a network namespace of its own, with one
    /// end of a veth pair in place of the virtio device.
    #[test]
    #[ignore = "needs root and `ip`"]
    fn root_eth0_gets_its_address_and_default_route() {
        // SAFETY: a new network namespace for this thread, and the commands
        // it starts, only.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        ip("link add eth0 type veth peer name sp-0");
        ip("link set sp-0 up");
        disable_ipv6().unwrap();
        configure().unwrap();
        assert!(ip("-4 -o addr show dev eth0").contains("inet 100.64.0.2/30 "));
        assert!(ip("-o link show dev eth0").contains(",UP"));
        let route = ip("-4 route show default");
        assert!(
            route.starts_with("default via 100.64.0.1 dev eth0"),
            "{route:?}"
        );
        assert_eq!(ip("-6 addr show dev eth0"), "");
    }
}
