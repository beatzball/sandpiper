//! `sandpiperd` — the host agent (DESIGN.md §4.2). Runs machines on this
//! host and serves the API (§6).
//!
//! ```text
//! sandpiperd [--listen ADDR] [--state DIR] [--vmm PATH] [--max-machines N]
//!            [--cpus N] [--mem MIB] [--pool-policy PATH]
//!            [--resolver IP[:PORT]] [--proxy PATH] [--egress-deny CIDR]...
//!            [--public-address auto|none|IP]
//!            [--public-address-from NAME@IP] [--allow-weak-host]
//! ```
//!
//! Templates are disk images at `<state>/templates/<name>.img`, each with
//! an optional policy layer beside it at `<name>.policy.json` (§7.1). The
//! pool policy is the `--pool-policy` file, which may only narrow what the
//! flags allow; without one, machines have no network. `--resolver`
//! is the DNS server the egress proxy asks (§7.3), port 53 if left out;
//! without it, the first IPv4 `nameserver` in `/etc/resolv.conf`. `--proxy`
//! is the egress proxy binary, `sandpiper-proxy` beside this one if left
//! out. It runs only if the pool policy allows egress, and then the host
//! agent does not start without it.
//!
//! The proxy never connects to an address on its deny list: each
//! `--egress-deny` block (at most 200), the host's own global addresses, a
//! global `--listen` address, and its public address. With
//! `--public-address auto`, the default, the proxy asks the DNS server of
//! `--public-address-from` (port 53) for that address, and no allowlist
//! machine starts before the answer. An IP in its place gives the address,
//! and `none` says that the host has none.
//!
//! The API token is read from `<state>/token`, made on first start. On
//! Linux the host agent runs as root and sandboxes every VMM; setting
//! `SANDPIPER_UNSANDBOXED=1` skips the sandbox, for development only.
//!
//! A sandboxing host agent refuses to start on a host with SMT
//! (hyper-threads) on or CPU side-channel mitigations off (DESIGN.md §12),
//! unless `--allow-weak-host` says that is known and accepted.

mod api;
#[cfg(target_os = "linux")]
mod cgroup;
mod deny;
mod events;
#[cfg(target_os = "linux")]
mod firewall;
mod ids;
mod machines;
#[cfg(target_os = "linux")]
mod netns;
mod policy;
#[cfg(target_os = "linux")]
mod proxy;
#[cfg(target_os = "linux")]
mod walls;

use std::fs;
use std::future::IntoFuture;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use machines::{Config, Manager};

/// The host's time limits: the ceiling of every machine's `time` (§7).
const IDLE: Duration = Duration::from_secs(15 * 60);
const MAX: Duration = Duration::from_secs(4 * 3600);
const EXEC_MAX: Duration = Duration::from_secs(3600);

const DNS_PORT: u16 = 53;

struct Opts {
    listen: String,
    state: PathBuf,
    vmm: Option<PathBuf>,
    max_machines: usize,
    cpus: u8,
    mem: u32,
    pool_policy: Option<PathBuf>,
    resolver: Option<SocketAddrV4>,
    proxy: Option<PathBuf>,
    egress: deny::Settings,
    allow_weak_host: bool,
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        listen: "127.0.0.1:7171".into(),
        state: PathBuf::from("/var/lib/sandpiper"),
        vmm: None,
        max_machines: 16,
        cpus: 1,
        mem: 512,
        pool_policy: None,
        resolver: None,
        proxy: None,
        egress: deny::Settings::default(),
        allow_weak_host: false,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = |name: &str| it.next().cloned().ok_or(format!("{name} needs a value"));
        match a.as_str() {
            "--listen" => o.listen = val("--listen")?,
            "--state" => o.state = val("--state")?.into(),
            "--vmm" => o.vmm = Some(val("--vmm")?.into()),
            "--max-machines" => {
                o.max_machines = val("--max-machines")?
                    .parse()
                    .map_err(|_| "--max-machines must be a number")?
            }
            "--cpus" => {
                o.cpus = val("--cpus")?
                    .parse()
                    .map_err(|_| "--cpus must be a number")?
            }
            "--mem" => {
                o.mem = val("--mem")?
                    .parse()
                    .map_err(|_| "--mem must be a number")?
            }
            "--pool-policy" => o.pool_policy = Some(val("--pool-policy")?.into()),
            "--resolver" => o.resolver = Some(parse_resolver(&val("--resolver")?)?),
            "--proxy" => o.proxy = Some(val("--proxy")?.into()),
            "--egress-deny" => o.egress.add_deny(&val("--egress-deny")?)?,
            "--public-address" => {
                o.egress.public = deny::parse_public_address(&val("--public-address")?)?
            }
            "--public-address-from" => {
                o.egress.from = deny::parse_lookup(&val("--public-address-from")?)?
            }
            "--allow-weak-host" => o.allow_weak_host = true,
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(o)
}

/// `IP[:PORT]`, IPv4 only, as the proxy connects on IPv4 only (§7.3).
fn parse_resolver(s: &str) -> Result<SocketAddrV4, String> {
    s.parse()
        .or_else(|_| s.parse().map(|ip| SocketAddrV4::new(ip, DNS_PORT)))
        .ok()
        .filter(|r| r.port() != 0)
        .ok_or_else(|| "--resolver must be an IPv4 address, as IP or IP:PORT".into())
}

/// The first IPv4 `nameserver` in the text of `/etc/resolv.conf`.
fn first_ipv4_nameserver(resolv_conf: &str) -> Option<SocketAddrV4> {
    resolv_conf.lines().find_map(|line| {
        let rest = line.strip_prefix("nameserver")?;
        let value = rest.strip_prefix([' ', '\t'])?.split_whitespace().next()?;
        let ip: Ipv4Addr = value.parse().ok()?;
        Some(SocketAddrV4::new(ip, DNS_PORT))
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = match parse(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("sandpiperd: {e}");
            eprintln!(
                "usage: sandpiperd [--listen ADDR] [--state DIR] [--vmm PATH] [--max-machines N] [--cpus N] [--mem MIB] [--pool-policy PATH] [--resolver IP[:PORT]] [--proxy PATH] [--egress-deny CIDR]... [--public-address auto|none|IP] [--public-address-from NAME@IP] [--allow-weak-host]"
            );
            return ExitCode::from(2);
        }
    };
    match run(opts) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sandpiperd: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(o: Opts) -> io::Result<()> {
    // First, so a bad pool file fails on any host, before the sandbox checks.
    let ceiling = policy::host_ceiling(o.cpus, o.mem, IDLE, MAX, EXEC_MAX);
    let pool = policy::pool_policy(o.pool_policy.as_deref(), &ceiling)?;
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    let unsandboxed = std::env::var_os("SANDPIPER_UNSANDBOXED").is_some();
    let sandbox = cfg!(target_os = "linux") && !unsandboxed;
    if sandbox && !root {
        return Err(io::Error::other(
            "the host agent sandboxes machines, which needs root; set SANDPIPER_UNSANDBOXED=1 for development",
        ));
    }
    if !sandbox {
        eprintln!("sandpiperd: machines are NOT sandboxed (development only)");
    }
    if sandbox {
        let weak = weak_host();
        if !weak.is_empty() {
            let list = weak.join("; ");
            if !o.allow_weak_host {
                return Err(io::Error::other(format!(
                    "this host is not hardened for untrusted machines: {list}. Fix it (docs/host-setup.md), or pass --allow-weak-host"
                )));
            }
            eprintln!("sandpiperd: WARNING: weak host accepted: {list}");
        }
    }
    let resolver = o.resolver.or_else(|| {
        let text = fs::read("/etc/resolv.conf").unwrap_or_default();
        first_ipv4_nameserver(&String::from_utf8_lossy(&text))
    });
    let beside = |given: Option<PathBuf>, name: &str| -> io::Result<PathBuf> {
        match given {
            Some(path) => Ok(path),
            None => Ok(std::env::current_exe()?.with_file_name(name)),
        }
    };
    if o.egress.public == deny::PublicAddress::None {
        eprintln!(
            "sandpiperd: --public-address none: this host has no public address of its own, so the egress deny list gets none"
        );
    }
    let vmm = beside(o.vmm, "sandpiper-vmm")?;
    let proxy = beside(o.proxy, "sandpiper-proxy")?;
    #[cfg(feature = "wall-tests")]
    {
        eprintln!("sandpiperd: TEST BUILD (wall-tests): never use this binary for real machines");
        if o.state == Path::new("/var/lib/sandpiper") {
            return Err(io::Error::other(
                "a wall-tests build refuses the real state directory",
            ));
        }
    }
    fs::DirBuilder::new().recursive(true).create(&o.state)?;
    let state = fs::canonicalize(&o.state)?;
    let token = load_token(&state.join("token"))?;
    let log = Arc::new(events::Log::open(&state.join("events.db"))?);
    let mgr = Manager::start(
        Config {
            state: state.clone(),
            vmm,
            sandbox,
            max_machines: o.max_machines,
            pool,
            resolver,
            proxy,
            egress: o.egress,
        },
        Arc::clone(&log),
    )?;
    {
        let log = Arc::clone(&log);
        std::thread::spawn(move || {
            loop {
                if let Err(e) = log.purge() {
                    eprintln!("sandpiperd: {e}");
                }
                std::thread::sleep(Duration::from_secs(3600));
            }
        });
    }
    let app = Arc::new(api::App {
        mgr: Arc::clone(&mgr),
        log,
        token,
    });
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind(&o.listen).await?;
        // Before the first request: no machine exists yet.
        mgr.deny_listen(listener.local_addr()?.ip());
        eprintln!(
            "sandpiperd: listening on {}; token in {}",
            listener.local_addr()?,
            state.join("token").display()
        );
        let (drain_tx, drain_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(
            axum::serve(listener, api::router(app))
                .with_graceful_shutdown(async {
                    let _ = drain_rx.await;
                })
                .into_future(),
        );
        shutdown_signal().await;
        // Machines first: their `machine.destroyed` events end the event
        // streams still open, so the server can then drain.
        eprintln!("sandpiperd: stopping; destroying every machine");
        let m = Arc::clone(&mgr);
        let _ = tokio::task::spawn_blocking(move || {
            m.destroy_all("host agent stopping");
            if !m.wait_empty(Duration::from_secs(15)) {
                eprintln!("sandpiperd: some machines were still stopping at exit");
            }
            // After the machines: they may use it until the end.
            m.stop_proxy();
        })
        .await;
        let _ = drain_tx.send(());
        if tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .is_err()
        {
            eprintln!("sandpiperd: some connections did not close; stopping anyway");
        }
        io::Result::Ok(())
    })?;
    Ok(())
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("signal handler");
    let mut int = signal(SignalKind::interrupt()).expect("signal handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}

/// What makes this host weaker against side channels than DESIGN.md §12
/// asks: SMT on, or any CPU issue the kernel itself reports as
/// `Vulnerable` (which covers every way a mitigation can be turned off).
fn weak_host() -> Vec<String> {
    let mut weak = Vec::new();
    let smt = fs::read_to_string("/sys/devices/system/cpu/smt/active").unwrap_or_default();
    if smt.trim() == "1" {
        weak.push("SMT (hyper-threading) is on; boot with nosmt".to_owned());
    }
    if let Ok(dir) = fs::read_dir("/sys/devices/system/cpu/vulnerabilities") {
        let mut open: Vec<String> = dir
            .flatten()
            .filter(|e| fs::read_to_string(e.path()).is_ok_and(|s| s.starts_with("Vulnerable")))
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        open.sort();
        if !open.is_empty() {
            weak.push(format!(
                "the kernel reports these CPU issues as Vulnerable: {}",
                open.join(", ")
            ));
        }
    }
    weak
}

/// Read the API token, or make one: 32 random bytes as hex, readable by
/// the owner only.
fn load_token(path: &Path) -> io::Result<String> {
    use std::os::unix::fs::MetadataExt;
    match fs::metadata(path) {
        // SAFETY: geteuid has no preconditions.
        Ok(m) if m.mode() & 0o077 != 0 || m.uid() != unsafe { libc::geteuid() } => {
            return Err(io::Error::other(format!(
                "{} must belong to this user and be readable by no one else (chmod 600)",
                path.display()
            )));
        }
        _ => {}
    }
    match fs::read_to_string(path) {
        Ok(t) if t.trim().len() >= 32 => return Ok(t.trim().to_owned()),
        Ok(_) => {
            return Err(io::Error::other(format!(
                "{} holds a token shorter than 32 characters",
                path.display()
            )));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let token = ids::random_hex(32);
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(format!("{token}\n").as_bytes())?;
    Ok(token)
}

/// Cut guest-supplied text to `max` bytes and escape control characters,
/// so it cannot send a terminal escape sequences.
pub fn sanitize(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if out.len() >= max {
            out.push('…');
            break;
        }
        if c.is_control() && c != '\t' && c != '\n' {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolver_flag(value: &str) -> Result<Option<SocketAddrV4>, String> {
        parse(&["--resolver".into(), value.into()]).map(|o| o.resolver)
    }

    fn addr(s: &str) -> Option<SocketAddrV4> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn resolver_flag_takes_an_ipv4_address_and_a_port() {
        assert_eq!(resolver_flag("1.1.1.1"), Ok(addr("1.1.1.1:53")));
        assert_eq!(resolver_flag("127.0.0.53:53"), Ok(addr("127.0.0.53:53")));
        assert_eq!(resolver_flag("10.0.0.2:5353"), Ok(addr("10.0.0.2:5353")));
    }

    #[test]
    fn resolver_flag_refuses_all_else() {
        for bad in [
            "",
            "::1",
            "[::1]:53",
            "1.1.1.1:0",
            "1.1.1.1:",
            "1.1.1.1:65536",
            "1.1.1",
            "dns.example",
        ] {
            assert!(resolver_flag(bad).is_err(), "{bad:?} was accepted");
        }
        assert!(parse(&["--resolver".into()]).is_err());
    }

    fn flags(args: &[&str]) -> Result<Opts, String> {
        parse(&args.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn deny_flags_default_to_a_looked_up_public_address() {
        assert_eq!(flags(&[]).unwrap().egress, deny::Settings::default());
    }

    #[test]
    fn deny_flags_are_read() {
        let egress = flags(&[
            "--egress-deny",
            "9.9.9.0/24",
            "--egress-deny",
            "1.1.1.1",
            "--public-address",
            "none",
            "--public-address-from",
            "a.example.com@8.8.8.8",
        ])
        .unwrap()
        .egress;
        let deny: Vec<String> = egress.operator.iter().map(ToString::to_string).collect();
        assert_eq!(deny, ["9.9.9.0/24", "1.1.1.1/32"]);
        assert_eq!(egress.public, deny::PublicAddress::None);
        assert_eq!(egress.from.name, "a.example.com");
        assert_eq!(egress.from.server, "8.8.8.8:53".parse().unwrap());
        for name in ["--egress-deny", "--public-address", "--public-address-from"] {
            assert!(flags(&[name]).is_err(), "{name} without a value");
            assert!(flags(&[name, "nonsense"]).is_err(), "{name} nonsense");
        }
    }

    #[test]
    fn resolv_conf_gives_the_first_ipv4_nameserver() {
        let text = "# nameserver 9.9.9.9\n; nameserver 9.9.9.9\nsearch lan\nnameserver fe80::1%eth0\nnameserver ::1\nnameserver\t10.0.0.2  \nnameserver 1.1.1.1\n";
        assert_eq!(first_ipv4_nameserver(text), addr("10.0.0.2:53"));
    }

    #[test]
    fn resolv_conf_without_an_ipv4_nameserver_gives_none() {
        for text in [
            "",
            "# nameserver 9.9.9.9\noptions edns0\n",
            "nameserver ::1\n",
            "nameserver\n",
            "nameservers 1.1.1.1\n",
        ] {
            assert_eq!(first_ipv4_nameserver(text), None, "{text:?}");
        }
    }
}
