//! The proxy's own wall (DESIGN.md §4.2, §7.3), Linux only. The proxy parses
//! what guests send, and later it holds keys. So it runs with no view of the
//! host's files, as its own unprivileged uid, with no capabilities, and under
//! a seccomp filter that allows only the syscalls it needs.
//!
//! The process must start as root, with one thread. It stays in the host's
//! network namespace, because it connects out from there. The host firewall
//! limits what its uid can reach.

use std::ffi::CStr;
use std::io::{self, Write};
use std::os::fd::RawFd;

use sandpiper_seccomp::{AllowList, Arg, errno};

/// The proxy's uid and gid: one below the first uid of a machine.
pub const ID: u32 = 1_899_999_999;

/// The new root is mounted here. Only the proxy's own mount namespace sees
/// that, and only until the old root is gone.
const MOUNT_POINT: &CStr = c"/tmp";

/// Enter the jail. Every descriptor but stdio and `keep` is closed. There is
/// no way back; after an error the process must exit.
///
/// `set_up` runs inside every other wall, just before the syscall filter goes
/// on. It is for what the process needs once and the filter refuses, such as
/// the sockets of its event loop. It must read nothing from outside.
pub fn enter<T>(keep: Option<RawFd>, set_up: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    confine(keep)?;
    let made = set_up()?;
    install_filter()?;
    Ok(made)
}

/// The whole jail but the filter.
fn confine(keep: Option<RawFd>) -> io::Result<()> {
    // SAFETY: getppid has no preconditions.
    let parent = unsafe { libc::getppid() };
    die_with(parent)?;
    close_all_but(keep)?;
    // Not the network namespace: see the top of this file.
    // SAFETY: unshare with valid flags, in a process with one thread.
    os(unsafe { libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS) })
        .map_err(|e| context("unshare", e))?;
    empty_root()?;
    limit_resources()?;
    drop_privileges().map_err(|e| context("drop privileges", e))?;
    // A uid change resets dumpability. A piped core_pattern ignores RLIMIT_CORE.
    // SAFETY: prctl with integer arguments.
    os(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) })
        .map_err(|e| context("disable core dumps", e))?;
    // The change of uid cleared the death signal.
    die_with(parent)
}

fn os(rc: libc::c_int) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn context(what: &str, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// SIGKILL this process when its parent dies, and fail if `parent` is
/// already gone. (A parent that died before the first `getppid` is not seen
/// here. Its end of the control channel is then closed, which also ends the
/// proxy.)
fn die_with(parent: libc::pid_t) -> io::Result<()> {
    // SAFETY: prctl and getppid with valid arguments.
    unsafe {
        os(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0))
            .map_err(|e| context("death signal", e))?;
        if libc::getppid() != parent {
            return Err(io::Error::other("the parent process is gone"));
        }
    }
    Ok(())
}

/// An inherited directory descriptor would reach around `pivot_root`.
fn close_all_but(keep: Option<RawFd>) -> io::Result<()> {
    const FIRST: libc::c_uint = 3;
    let close = |first: libc::c_uint, last: libc::c_uint| {
        // SAFETY: close_range takes no pointers. No value in this process
        // owns a descriptor in the range; the caller's is `keep`.
        os(unsafe { libc::syscall(libc::SYS_close_range, first, last, 0) } as libc::c_int)
            .map_err(|e| context("close_range", e))
    };
    let Some(keep) = keep else {
        return close(FIRST, libc::c_uint::MAX);
    };
    let keep = libc::c_uint::try_from(keep).map_err(io::Error::other)?;
    if keep > FIRST {
        close(FIRST, keep - 1)?;
    }
    close(FIRST.max(keep + 1), libc::c_uint::MAX)
}

fn mount(
    src: Option<&CStr>,
    dst: &CStr,
    fstype: Option<&CStr>,
    flags: libc::c_ulong,
    data: Option<&CStr>,
) -> io::Result<()> {
    let ptr = |s: Option<&CStr>| s.map_or(std::ptr::null(), CStr::as_ptr);
    // SAFETY: every pointer is a valid C string or NULL, alive for the call.
    os(unsafe { libc::mount(ptr(src), dst.as_ptr(), ptr(fstype), flags, ptr(data).cast()) })
        .map_err(|e| context(&format!("mount {}", dst.to_string_lossy()), e))
}

/// Swap the host's files for an empty root that is read-only.
fn empty_root() -> io::Result<()> {
    const FLAGS: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    // Nothing done in here may reach the host's mount table.
    mount(None, c"/", None, libc::MS_REC | libc::MS_PRIVATE, None)?;
    mount(
        Some(c"tmpfs"),
        MOUNT_POINT,
        Some(c"tmpfs"),
        FLAGS,
        Some(c"size=64k,mode=0755"),
    )?;
    // SAFETY: path arguments are valid C strings; pivot_root has no libc
    // wrapper, so it goes through syscall().
    unsafe {
        os(libc::chdir(MOUNT_POINT.as_ptr())).map_err(|e| context("chdir", e))?;
        os(libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) as libc::c_int)
            .map_err(|e| context("pivot_root", e))?;
        os(libc::umount2(c".".as_ptr(), libc::MNT_DETACH))
            .map_err(|e| context("detach the old root", e))?;
        os(libc::chdir(c"/".as_ptr())).map_err(|e| context("chdir", e))?;
    }
    mount(
        None,
        c"/",
        None,
        libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | FLAGS,
        None,
    )
}

/// `FSIZE` 0 means that a write to a regular file kills the process. So its
/// output must be a pipe or a terminal.
fn limit_resources() -> io::Result<()> {
    for (resource, most) in [
        (libc::RLIMIT_NOFILE, 8192),
        (libc::RLIMIT_NPROC, 1),
        (libc::RLIMIT_FSIZE, 0),
        (libc::RLIMIT_CORE, 0),
    ] {
        let limit = libc::rlimit {
            rlim_cur: most,
            rlim_max: most,
        };
        // SAFETY: setrlimit with a valid struct.
        os(unsafe { libc::setrlimit(resource, &limit) }).map_err(|e| context("setrlimit", e))?;
    }
    Ok(())
}

/// Give up every capability, then root.
fn drop_privileges() -> io::Result<()> {
    for cap in 0.. {
        // SAFETY: prctl with integer arguments.
        match os(unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) }) {
            Ok(()) => {}
            // One past the last capability that this kernel has.
            Err(e) if cap > 0 && e.raw_os_error() == Some(libc::EINVAL) => break,
            Err(e) => return Err(e),
        }
    }
    // SAFETY: setgroups with an empty list, and integer arguments.
    unsafe {
        os(libc::setgroups(0, std::ptr::null()))?;
        os(libc::setresgid(ID, ID, ID))?;
        os(libc::setresuid(ID, ID, ID))?;
    }
    // The change of uid cleared the effective and permitted sets, unless an
    // inherited securebit stopped it. This clears them in every case, and the
    // inheritable set too.
    set_no_capabilities()
}

/// `struct __user_cap_header_struct`.
#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

/// `struct __user_cap_data_struct`. Version 3 uses two, for 64 bits.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// `_LINUX_CAPABILITY_VERSION_3`, for the calling thread.
const CAP_HEADER: CapHeader = CapHeader {
    version: 0x2008_0522,
    pid: 0,
};

fn set_no_capabilities() -> io::Result<()> {
    let mut header = CAP_HEADER;
    let data = [CapData::default(); 2];
    // SAFETY: both structs have the layout of capset(2), version 3.
    os(unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) } as libc::c_int)
}

/// Whether the effective, permitted and bounding sets are all empty.
fn has_no_capabilities() -> io::Result<bool> {
    let mut header = CAP_HEADER;
    let mut data = [CapData::default(); 2];
    // SAFETY: both structs have the layout of capget(2), version 3.
    os(unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) } as libc::c_int)?;
    let empty = data.iter().all(|d| d.effective == 0 && d.permitted == 0);
    // SAFETY: prctl with integer arguments. It is 1 for a capability in the
    // set, 0 for one that is not, and -1 for one the kernel does not have.
    let bound = |cap: libc::c_ulong| unsafe { libc::prctl(libc::PR_CAPBSET_READ, cap, 0, 0, 0) };
    if bound(0) < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(empty && (0..64).all(|cap| bound(cap) != 1))
}

/// What a tokio runtime with one thread, TCP and UDP needs, and nothing that
/// opens a file or starts a process. The syscalls with a rule on their
/// arguments are in [`filter`].
const ALLOWED: &[libc::c_long] = &[
    // Events.
    libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl,
    libc::SYS_epoll_pwait,
    libc::SYS_epoll_pwait2,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_epoll_create,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_epoll_wait,
    libc::SYS_eventfd2,
    // Bytes.
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_readv,
    libc::SYS_writev,
    libc::SYS_recvfrom,
    libc::SYS_recvmsg,
    libc::SYS_sendto,
    libc::SYS_sendmsg,
    // Sockets. No `listen`: the listeners come from the host agent.
    libc::SYS_accept4,
    libc::SYS_connect,
    libc::SYS_bind,
    libc::SYS_getsockopt,
    libc::SYS_setsockopt,
    libc::SYS_getsockname,
    libc::SYS_getpeername,
    libc::SYS_shutdown,
    libc::SYS_close,
    libc::SYS_fcntl,
    // Memory.
    libc::SYS_munmap,
    libc::SYS_mremap,
    libc::SYS_madvise,
    libc::SYS_brk,
    // Time, locks and random numbers.
    libc::SYS_futex,
    libc::SYS_clock_gettime,
    libc::SYS_clock_nanosleep,
    libc::SYS_getrandom,
    libc::SYS_sched_yield,
    libc::SYS_restart_syscall,
    // Signals: `rt_sig*`, but not the two that queue a signal with made-up
    // sender data.
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_rt_sigpending,
    libc::SYS_rt_sigsuspend,
    libc::SYS_rt_sigtimedwait,
    libc::SYS_sigaltstack,
    // `abort` uses these three.
    libc::SYS_getpid,
    libc::SYS_gettid,
    libc::SYS_tgkill,
    libc::SYS_getppid,
    libc::SYS_exit,
    libc::SYS_exit_group,
];

/// The proxy's filter: [`ALLOWED`], and four syscalls with a rule on their
/// arguments. Any other syscall fails with `EPERM`.
fn filter() -> Vec<libc::sock_filter> {
    const ANY_BIT: u32 = u32::MAX;
    // The kernel's SOCK_TYPE_MASK. The flags are above it.
    const TYPE: u32 = 0xf;
    let no_exec = [Arg {
        index: 2,
        mask: libc::PROT_EXEC as u32,
        values: &[0],
    }];
    ALLOWED
        .iter()
        .fold(AllowList::new(errno(libc::EPERM)), |f, &nr| f.allow(nr))
        .allow_if(
            libc::SYS_socket,
            &[
                Arg {
                    index: 0,
                    mask: ANY_BIT,
                    values: &[libc::AF_INET as u32],
                },
                Arg {
                    index: 1,
                    mask: TYPE,
                    values: &[libc::SOCK_STREAM as u32, libc::SOCK_DGRAM as u32],
                },
                Arg {
                    index: 2,
                    mask: ANY_BIT,
                    values: &[0, libc::IPPROTO_TCP as u32, libc::IPPROTO_UDP as u32],
                },
            ],
        )
        .allow_if(
            libc::SYS_ioctl,
            &[Arg {
                index: 1,
                mask: ANY_BIT,
                values: &[libc::FIONBIO as u32],
            }],
        )
        .allow_if(libc::SYS_mmap, &no_exec)
        .allow_if(libc::SYS_mprotect, &no_exec)
        .build()
}

fn install_filter() -> io::Result<()> {
    sandpiper_seccomp::install(&filter(), true).map_err(|e| context("seccomp", e))
}

/// The name of a wall, and the call that it stops.
type Call = (&'static str, fn() -> bool);

/// Calls that must fail in the jail. Each gives true when the call works.
/// They run in this order, and `exec` is last: if it works, this process is
/// `/bin/false`, which exits 1.
const CALLS: [Call; 10] = [
    ("host-files", || opens(c"/etc/passwd")),
    ("fork", forks),
    // SAFETY: PTRACE_TRACEME takes no pointers.
    ("ptrace", || unsafe {
        libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) == 0
    }),
    // The jail has a root directory, so only the filter refuses this.
    ("open", || opens(c"/")),
    ("raw-socket", || {
        makes_socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP)
    }),
    ("mptcp", || {
        makes_socket(libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_MPTCP)
    }),
    ("packet-socket", || {
        makes_socket(libc::AF_PACKET, libc::SOCK_RAW, 0)
    }),
    ("unix-socket", || {
        makes_socket(libc::AF_UNIX, libc::SOCK_STREAM, 0)
    }),
    ("vsock", || {
        makes_socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0)
    }),
    ("exec", || {
        let argv = [EXEC.as_ptr(), std::ptr::null()];
        // SAFETY: the path and the list are valid and end with NULL.
        unsafe { libc::execve(EXEC.as_ptr(), argv.as_ptr(), std::ptr::null()) == 0 }
    }),
];

const EXEC: &CStr = c"/bin/false";

/// The exit status of a control child whose call failed. `/bin/false` exits
/// 1, so any other status than this one means that the call worked.
const FAILED: libc::c_int = 9;

fn closes(fd: libc::c_int) -> bool {
    if fd >= 0 {
        // SAFETY: the caller just made this descriptor.
        unsafe { libc::close(fd) };
    }
    fd >= 0
}

fn opens(path: &CStr) -> bool {
    // SAFETY: a valid C string.
    closes(unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) })
}

fn makes_socket(domain: libc::c_int, kind: libc::c_int, protocol: libc::c_int) -> bool {
    // SAFETY: socket takes no pointers.
    closes(unsafe { libc::socket(domain, kind, protocol) })
}

fn forks() -> bool {
    // SAFETY: this process has one thread; the child exits at once.
    unsafe {
        let pid = libc::fork();
        if pid == 0 {
            libc::_exit(0);
        }
        if pid > 0 {
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        }
        pid > 0
    }
}

/// Whether a call works, tried in a child, so that a traced or replaced
/// process is not this one.
fn works_in_child(call: fn() -> bool) -> io::Result<bool> {
    // SAFETY: this process has one thread, so the child may run any code.
    unsafe {
        let pid = libc::fork();
        os(pid)?;
        if pid == 0 {
            libc::_exit(if call() { 0 } else { FAILED });
        }
        let mut status = 0;
        os(libc::waitpid(pid, &mut status, 0))?;
        Ok(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) != FAILED)
    }
}

/// Test the walls from inside the jail. Prints one line per wall: `blocked`,
/// `open`, or `inconclusive` when the call fails outside the jail too, so
/// that its failure inside proves nothing. Returns true if no wall is `open`.
///
/// The first try is before the whole jail, not only before the filter: most
/// of these calls have two walls or more, and the question here is whether
/// the jail as a whole stops them.
pub fn probe() -> io::Result<bool> {
    let mut works_outside = [false; CALLS.len()];
    for (works, (_, call)) in works_outside.iter_mut().zip(CALLS) {
        *works = works_in_child(call)?;
    }
    confine(None)?;
    // The filter refuses the syscalls that read these.
    // SAFETY: these calls have no preconditions.
    let is_root = unsafe {
        [
            libc::getuid(),
            libc::geteuid(),
            libc::getgid(),
            libc::getegid(),
        ]
        .contains(&0)
    };
    let no_capabilities = has_no_capabilities()?;
    install_filter()?;

    let mut lines = vec![("root", wall(is_root)), ("caps", wall(!no_capabilities))];
    for ((name, call), works_outside) in CALLS.into_iter().zip(works_outside) {
        let works = call();
        lines.push((
            name,
            if works || works_outside {
                wall(works)
            } else {
                "inconclusive"
            },
        ));
    }
    let mut out = io::stdout().lock();
    for (name, word) in &lines {
        writeln!(out, "{name} {word}")?;
    }
    out.flush()?;
    Ok(lines.iter().all(|(_, word)| *word != OPEN))
}

const OPEN: &str = "open";

fn wall(open: bool) -> &'static str {
    if open { OPEN } else { "blocked" }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::time::Duration;

    use sandpiper_seccomp::{RET_ALLOW, simulate_args};

    use super::*;

    const REFUSED: u32 = errno(libc::EPERM);

    fn with(nr: libc::c_long, args: [i64; 3]) -> u32 {
        let [a, b, c] = args.map(|a| a as u64);
        simulate_args(&filter(), None, nr, [a, b, c, 0, 0, 0])
    }

    #[test]
    fn the_filter_allows_what_it_lists() {
        for &nr in ALLOWED {
            assert_eq!(with(nr, [0; 3]), RET_ALLOW, "{nr}");
        }
    }

    #[test]
    fn the_filter_refuses_files_processes_and_privilege() {
        for nr in [
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_openat,
            libc::SYS_openat2,
            libc::SYS_clone,
            libc::SYS_clone3,
            libc::SYS_ptrace,
            libc::SYS_socketpair,
            libc::SYS_listen,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_mount,
            libc::SYS_setresuid,
            libc::SYS_prctl,
            libc::SYS_seccomp,
            libc::SYS_io_uring_setup,
            libc::SYS_bpf,
            libc::SYS_pkey_mprotect,
            libc::SYS_memfd_create,
            libc::SYS_rt_sigqueueinfo,
        ] {
            assert_eq!(with(nr, [0; 3]), REFUSED, "{nr}");
        }
    }

    #[test]
    fn only_ipv4_tcp_and_udp_sockets_are_allowed() {
        let socket = |domain: libc::c_int, kind: libc::c_int| {
            with(libc::SYS_socket, [domain.into(), kind.into(), 0])
        };
        let flags = libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        for kind in [libc::SOCK_STREAM, libc::SOCK_DGRAM] {
            assert_eq!(socket(libc::AF_INET, kind), RET_ALLOW);
            assert_eq!(socket(libc::AF_INET, kind | flags), RET_ALLOW);
            for domain in [
                libc::AF_INET6,
                libc::AF_UNIX,
                libc::AF_VSOCK,
                libc::AF_NETLINK,
                libc::AF_PACKET,
            ] {
                assert_eq!(socket(domain, kind), REFUSED, "{domain}");
            }
        }
        for kind in [libc::SOCK_RAW, libc::SOCK_SEQPACKET, libc::SOCK_RDM] {
            assert_eq!(socket(libc::AF_INET, kind), REFUSED, "{kind}");
            assert_eq!(socket(libc::AF_INET, kind | flags), REFUSED, "{kind}");
        }
    }

    #[test]
    fn ioctl_only_sets_non_blocking() {
        let ioctl = |request: i64| with(libc::SYS_ioctl, [0, request, 0]);
        assert_eq!(ioctl(libc::FIONBIO as i64), RET_ALLOW);
        assert_eq!(ioctl(libc::TIOCSTI as i64), REFUSED);
        assert_eq!(ioctl(0), REFUSED);
    }

    #[test]
    fn memory_is_never_executable() {
        let rw = libc::PROT_READ | libc::PROT_WRITE;
        for nr in [libc::SYS_mmap, libc::SYS_mprotect] {
            for prot in [libc::PROT_NONE, libc::PROT_READ, rw] {
                assert_eq!(with(nr, [0, 0, prot.into()]), RET_ALLOW, "{prot}");
                let exec = prot | libc::PROT_EXEC;
                assert_eq!(with(nr, [0, 0, exec.into()]), REFUSED, "{exec}");
            }
        }
    }

    /// The real filter, on one thread of the test process.
    #[test]
    fn tcp_udp_and_timers_work_under_the_filter() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        std::thread::spawn(move || {
            sandpiper_seccomp::install(&filter(), false).unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            client.set_nonblocking(true).unwrap();
            client.set_nonblocking(false).unwrap();
            client.set_nodelay(true).unwrap();
            let (mut server, _) = listener.accept().unwrap();
            client.write_all(b"tcp").unwrap();
            client.shutdown(std::net::Shutdown::Write).unwrap();
            let mut got = String::new();
            server.read_to_string(&mut got).unwrap();
            assert_eq!(got, "tcp");

            let query = UdpSocket::bind("127.0.0.1:0").unwrap();
            query.connect(udp.local_addr().unwrap()).unwrap();
            query.send(b"udp").unwrap();
            let mut buf = [0; 8];
            assert_eq!(udp.recv(&mut buf).unwrap(), 3);

            // Over the size at which malloc uses mmap.
            let mut big = vec![1u8; 1 << 20];
            big.resize(8 << 20, 1);
            assert_eq!(big.len(), 8 << 20);
            std::thread::sleep(Duration::from_millis(1));

            assert!(!opens(c"/"));
            assert!(!makes_socket(libc::AF_UNIX, libc::SOCK_STREAM, 0));
            for (kind, protocol) in [
                (libc::SOCK_STREAM, 0),
                (libc::SOCK_STREAM, libc::IPPROTO_TCP),
                (libc::SOCK_DGRAM, 0),
                (libc::SOCK_DGRAM, libc::IPPROTO_UDP),
            ] {
                assert!(makes_socket(
                    libc::AF_INET,
                    kind | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    protocol
                ));
            }
            for (kind, protocol) in [
                (libc::SOCK_DGRAM, libc::IPPROTO_ICMP),
                (libc::SOCK_STREAM, libc::IPPROTO_SCTP),
                (libc::SOCK_DGRAM, 115), // L2TP
                (libc::SOCK_STREAM, libc::IPPROTO_MPTCP),
                (libc::SOCK_STREAM, i32::MIN | libc::IPPROTO_TCP),
            ] {
                // SAFETY: socket takes no pointers.
                let fd = unsafe { libc::socket(libc::AF_INET, kind, protocol) };
                assert_eq!(fd, -1, "protocol {protocol}");
                assert_eq!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(libc::EPERM),
                    "protocol {protocol}"
                );
            }
            let e = std::fs::File::open("/etc/passwd").unwrap_err();
            assert_eq!(e.raw_os_error(), Some(libc::EPERM));
        })
        .join()
        .unwrap();
    }
}
