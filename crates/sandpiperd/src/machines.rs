//! Machines on this host (DESIGN.md §4.2, §5): create, exec and destroy,
//! with time limits. Everything here blocks; the API calls it from blocking
//! tasks.
//!
//! Each machine is one `sandpiper-vmm boot` process. On a Linux host it is
//! sandboxed: its own uid from [`UID_BASE`], a jail, its own cgroup. The
//! host agent never reads the guest's raw frames: it talks to the relay in
//! the VMM process (see `sandpiper-vmm`'s `relay`) over a socket the host
//! agent made, in a directory only root can reach.
//!
//! A machine with `net.egress: "allowlist"` also has a network namespace
//! that the host agent makes before the VMM starts (§7.3, [`Link`]). The
//! egress proxy serves it, and [`record`] writes what the proxy decides. The
//! host agent keeps the proxy's deny list ([`crate::deny`]).
//!
//! What a machine sends is still untrusted here: a VMM taken over could
//! send anything the frame format allows. So the host keeps its own limits
//! on each exec's output and on all a machine may write to the event log.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fs;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
#[cfg(target_os = "linux")]
use std::sync::Weak;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use sandpiper_policy::{Egress, Fs, Layer, LayerName, Policy, Resources, normalise_path, under};
use sandpiper_proto::{
    Confine, DEFAULT_OUTPUT_CAP, ExecRequest, ExitStatus, Frame, PROTOCOL_VERSION, read_frame,
    write_frame,
};
use sandpiper_proxy::addr::Cidr;
#[cfg(target_os = "linux")]
use sandpiper_proxy::control::{Rule, ToHost};
use serde_json::json;

use crate::deny::{self, HostDeny, Status};
use crate::events::{Log, now_ms};
#[cfg(target_os = "linux")]
use crate::netns::{Counters, Net};
#[cfg(target_os = "linux")]
use crate::proxy::Proxy;
use crate::{ids, policy};

/// Per-machine uids and gids are `UID_BASE + slot`: far above login users,
/// the usual /etc/subuid ranges, and the ids `sandpiper-vmm run` uses.
pub const UID_BASE: u32 = 1_900_000_000;

const BOOT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the inside wall probe may take.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// How often the firewall tables, the host's and each machine's, are compared
/// with what was installed.
#[cfg(target_os = "linux")]
const FIREWALL_CHECK: Duration = Duration::from_secs(10);
/// Why a machine stops when its own table changed (§4.2).
#[cfg(target_os = "linux")]
const TABLE_CHANGED: &str = "its firewall table changed";
/// The reason in `net.down` when the host's table changed.
#[cfg(target_os = "linux")]
const HOST_TABLE_CHANGED: &str = "the host firewall table changed";
/// How long an exec waits for the relay's Ready. Longer than boot: a busy
/// guest answers only after its previous exchange is done.
const EXEC_READY_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a machine gets to stop after its lifeline closes, before
/// `cgroup.kill`.
const STOP_GRACE: Duration = Duration::from_secs(2);
/// How long past an exec's timeout the host waits for the guest to stop it.
/// The guest is the real enforcer; this only catches one that never answers.
const HOST_TIMEOUT_GRACE: Duration = Duration::from_secs(15);
/// How long a destroy waits for an exec in flight to record its end.
const EXEC_SETTLE: Duration = Duration::from_secs(5);
const CONSOLE_TAIL: usize = 16 * 1024;
const STDIN_CHUNK: usize = 32 * 1024;
/// Output is written to the log in pieces of at most this size, or after
/// [`FLUSH_EVERY`], whichever comes first.
const OUTPUT_PIECE: usize = 64 * 1024;
const FLUSH_EVERY: Duration = Duration::from_millis(100);
/// Most `Error` frames one exec may send.
const MAX_ERRORS: usize = 16;
/// Most bytes of guest data one machine may put into the event log.
const MACHINE_LOG_QUOTA: u64 = 64 << 20;
/// How often the refused packets of an `allowlist` machine are counted
/// (D17).
#[cfg(target_os = "linux")]
const COUNTERS_EVERY: Duration = Duration::from_secs(1);
/// How long a destroy waits for the network records still queued.
#[cfg(target_os = "linux")]
const RECORD_SETTLE: Duration = Duration::from_secs(5);
/// How often the host's own addresses are read again, for the deny list.
#[cfg(target_os = "linux")]
const ADDRESSES_EVERY: Duration = Duration::from_secs(60);
/// Why an allowlist create waits for the first answer (D18).
const NO_PUBLIC_ADDRESS: &str = "the host's public address is not known yet; see --public-address";
/// Most bytes of command, environment and working directory in one exec.
pub const MAX_REQUEST: usize = 256 << 10;

#[derive(Clone)]
pub struct Config {
    pub state: PathBuf,
    pub vmm: PathBuf,
    /// Sandbox each VMM (Linux, as root). Off only for development.
    pub sandbox: bool,
    pub max_machines: usize,
    /// The top layer of every machine's policy (§7.1).
    pub pool: Policy,
    /// The upstream DNS resolver of the egress proxy (§7.3), if one is known.
    pub resolver: Option<SocketAddrV4>,
    /// The `sandpiper-proxy` binary.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub proxy: PathBuf,
    /// The deny list flags of the egress proxy (§7.3).
    pub egress: deny::Settings,
}

/// An error with the HTTP status it maps to.
#[derive(Debug)]
pub struct Error {
    pub status: u16,
    pub message: String,
}

impl Error {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::new(500, e.to_string())
    }
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Starting,
    Running,
    Stopping,
}

struct Machine {
    id: String,
    template: String,
    slot: u32,
    uid: Option<u32>,
    dir: PathBuf,
    created: Instant,
    created_ms: u64,
    /// The resolved policy (§7.1): its resources and time limits apply.
    policy: Policy,
    /// The `fs` of pool and template, which no workload wrote. It tops
    /// every exec's `fs_chain`.
    template_fs: Fs,
    child: Mutex<Child>,
    /// Closing it tells the VMM's supervisor to kill the machine.
    lifeline: Mutex<Option<io::PipeWriter>>,
    cgroup: Option<CgroupGroup>,
    state: Mutex<State>,
    /// Why the machine is stopping, once it is.
    reason: Mutex<Option<String>>,
    last_active: Mutex<Instant>,
    busy: AtomicBool,
    /// The exec whose end is not yet recorded. Whoever takes it records
    /// the end, exactly once: the exec itself, or a destroy.
    active: Mutex<Option<String>>,
    execs: AtomicU64,
    /// Bytes of guest data this machine has put into the event log.
    logged: AtomicU64,
    console: Arc<Mutex<VecDeque<u8>>>,
    /// The network of an `allowlist` machine, until its destroy drops it.
    link: Mutex<Option<Arc<Link>>>,
}

impl Machine {
    fn relay(&self) -> PathBuf {
        self.dir.join("host.sock")
    }

    fn state(&self) -> State {
        *self.state.lock().expect("state lock")
    }

    fn idle(&self) -> Duration {
        Duration::from_millis(self.policy.time.idle_ms)
    }

    fn max(&self) -> Duration {
        Duration::from_millis(self.policy.time.max_ms)
    }

    fn info(&self) -> serde_json::Value {
        let state = match self.state() {
            State::Starting => "starting",
            State::Running => "running",
            State::Stopping => "stopping",
        };
        json!({
            "id": self.id,
            "state": state,
            "reason": *self.reason.lock().expect("reason lock"),
            "template": self.template,
            "createdAt": self.created_ms,
            "expiresAt": self.created_ms.saturating_add(self.policy.time.max_ms),
            "idleMs": self.policy.time.idle_ms,
            "policy": self.policy,
        })
    }

    fn console_tail(&self) -> String {
        let t = self.console.lock().expect("console lock");
        let bytes: Vec<u8> = t.iter().copied().collect();
        crate::sanitize(&String::from_utf8_lossy(&bytes), CONSOLE_TAIL)
    }

    /// Count `n` bytes against the machine's log quota; false once over.
    fn charge(&self, n: usize) -> bool {
        self.logged.fetch_add(n as u64, Ordering::SeqCst) + n as u64 <= MACHINE_LOG_QUOTA
    }
}

/// Spawns VMM processes from one thread that never exits. A sandboxed
/// VMM's supervisor dies with the *thread* that spawned it
/// (`PR_SET_PDEATHSIG`), so short-lived worker threads cannot do it.
type SpawnJob = (Command, mpsc::Sender<io::Result<Child>>);

struct Spawner(Mutex<mpsc::Sender<SpawnJob>>);

impl Spawner {
    fn start() -> Self {
        let (tx, rx) = mpsc::channel::<SpawnJob>();
        thread::Builder::new()
            .name("vmm-spawner".into())
            .spawn(move || {
                for (mut cmd, reply) in rx {
                    let _ = reply.send(cmd.spawn());
                }
            })
            .expect("spawn thread");
        Self(Mutex::new(tx))
    }

    fn spawn(&self, cmd: Command) -> io::Result<Child> {
        let (tx, rx) = mpsc::channel();
        self.0
            .lock()
            .expect("spawner lock")
            .send((cmd, tx))
            .map_err(|_| io::Error::other("spawner thread is gone"))?;
        rx.recv()
            .map_err(|_| io::Error::other("spawner thread is gone"))?
    }
}

pub struct Manager {
    cfg: Config,
    log: Arc<Log>,
    machines: Mutex<HashMap<String, Arc<Machine>>>,
    /// Slots in use, by live machines and by quarantined uids.
    slots: Mutex<BTreeSet<u32>>,
    /// Machines whose cgroup could not be emptied: their uid is not handed
    /// out again until it is.
    /// Each with the slots it holds, which may be none.
    quarantine: Mutex<Vec<(Vec<u32>, CgroupGroup)>>,
    spawner: Spawner,
    /// Set at shutdown: no new machines or execs.
    stopping: AtomicBool,
    /// Creates in progress, which shutdown waits for.
    creating: AtomicUsize,
    /// Why this host must not start machines, once something is wrong
    /// with it (its firewall table changed).
    degraded: Mutex<Option<String>>,
    /// The addresses the egress proxy refuses (§7.3).
    deny: HostDeny,
    #[cfg(target_os = "linux")]
    cgroups: Option<crate::cgroup::Root>,
    /// Set only on a host that may give a machine egress: a sandboxing one
    /// whose pool allows it.
    #[cfg(target_os = "linux")]
    proxy: std::sync::OnceLock<Proxy>,
    /// From the proxy's decisions to each machine's events.
    #[cfg(target_os = "linux")]
    records: record::Recorders,
}

/// The network of one `allowlist` machine: its namespace, which the proxy
/// serves, and the counts of refused packets already in the log.
#[cfg(target_os = "linux")]
struct Link {
    net: Net,
    /// Held over each report, so that no packet is reported twice. `None`
    /// until the wall check has passed: before that, nothing is reported.
    seen: Mutex<Option<Counters>>,
    /// Whether the last look at the table could not read it.
    unreadable: AtomicBool,
}

#[cfg(target_os = "linux")]
impl Link {
    /// Record the packets the namespace refused since the last report (D17).
    fn report(&self, records: &record::Records) {
        let mut seen = self.seen.lock().expect("counters lock");
        let Some(before) = *seen else { return };
        // A table that cannot be read is the watch's business (§4.2).
        let Ok(now) = self.net.counters() else {
            return;
        };
        if let Some(data) = dropped(before, now) {
            records.write("net.dropped", data);
        }
        *seen = Some(now);
    }
}

/// Whether a look at a machine's table counts as a change (§4.2). Other
/// rules count at once. A look that could not read the table, gone or not,
/// counts only the second time in a row; `unreadable` keeps that between
/// looks.
#[cfg(any(target_os = "linux", test))]
fn counts_as_changed(look: &io::Result<bool>, unreadable: &AtomicBool) -> bool {
    match look {
        Ok(same) => {
            unreadable.store(false, Ordering::SeqCst);
            !same
        }
        Err(_) => unreadable.swap(true, Ordering::SeqCst),
    }
}

/// Off Linux no machine gets a network.
#[cfg(not(target_os = "linux"))]
enum Link {}

/// The data of a `net.dropped` event: the packets refused between two counts.
/// `None` if there are none.
#[cfg(target_os = "linux")]
fn dropped(before: Counters, now: Counters) -> Option<serde_json::Value> {
    let new = |a: u64, b: u64| b.saturating_sub(a);
    let udp = new(before.udp, now.udp);
    let icmp = new(before.icmp, now.icmp);
    let ipv6 = new(before.ipv6, now.ipv6);
    let connections = new(before.connections, now.connections);
    let other = new(before.other, now.other);
    (udp | icmp | ipv6 | connections | other != 0).then(|| {
        json!({
            "udp": udp,
            "icmp": icmp,
            "ipv6": ipv6,
            "connections": connections,
            "other": other,
        })
    })
}

/// A machine, as the recorder of its network records sees it.
#[cfg(target_os = "linux")]
struct Owned {
    manager: Weak<Manager>,
    machine: Arc<Machine>,
}

#[cfg(target_os = "linux")]
impl record::Owner for Owned {
    fn stopping(&self) -> bool {
        self.machine.state() == State::Stopping
    }

    fn charge(&self, n: usize) -> bool {
        self.machine.charge(n)
    }

    fn answer(&self, from: u64, id: u64, ok: bool) {
        if let Some(manager) = self.manager.upgrade() {
            manager.answer_proxy(from, &self.machine.id, id, ok);
        }
    }

    fn stop(&self, reason: &'static str) {
        let Some(manager) = self.manager.upgrade() else {
            return;
        };
        if !manager.begin_stop(&self.machine, reason) {
            return;
        }
        let machine = Arc::clone(&self.machine);
        // On its own thread: the teardown waits for the thread that reads
        // from the proxy and for the recorder, and both may be calling.
        thread::spawn(move || manager.teardown(&machine, reason, true));
    }
}

pub struct CreateRequest {
    pub template: String,
    /// The machine layer of its policy (§7.1).
    pub policy: Layer,
    /// The caller's own data, kept with the machine's first event.
    pub metadata: Option<serde_json::Value>,
}

pub struct ExecArgs {
    pub cmd: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: Option<String>,
    pub stdin: Vec<u8>,
    /// The exec layer of its policy (§7.1), which holds its timeout.
    pub policy: Layer,
}

impl ExecArgs {
    /// Bytes of command, environment and working directory, as JSON.
    pub fn request_size(&self) -> usize {
        serde_json::to_vec(&(&self.cmd, &self.env, &self.cwd)).map_or(usize::MAX, |v| v.len())
    }
}

impl Manager {
    /// Set up the host: state directories, cgroups, and cleanup of anything
    /// a previous run left behind.
    pub fn start(cfg: Config, log: Arc<Log>) -> io::Result<Arc<Self>> {
        if cfg.sandbox && cfg.pool.net.egress == Egress::Allowlist && cfg.resolver.is_none() {
            eprintln!(
                "sandpiperd: WARNING: the pool allows egress, but there is no IPv4 nameserver in /etc/resolv.conf; machines get no egress until you pass --resolver IP[:PORT]"
            );
        }
        for dir in ["machines", "templates"] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(cfg.state.join(dir))?;
        }
        // A machine's uid is free only once its processes are gone. Uids of
        // leftovers that survive cgroup.kill stay taken until they are.
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut slots = BTreeSet::new();
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut quarantine = Vec::new();
        #[cfg(target_os = "linux")]
        let cgroups = if cfg.sandbox {
            let root = crate::cgroup::Root::setup(&cfg.state.join("machines"))?;
            for (uids, g) in root.remove_leftovers() {
                let mine: Vec<u32> = uids
                    .into_iter()
                    .filter_map(|u| u.checked_sub(UID_BASE))
                    .collect();
                eprintln!(
                    "sandpiperd: a leftover machine cgroup keeps processes; slots {mine:?} wait for it"
                );
                slots.extend(&mine);
                // Kept even with no slot, so the reaper goes on removing it.
                quarantine.push((mine, g));
            }
            Some(root)
        } else {
            None
        };
        // Machines die with the host agent; their files and records stay.
        for entry in fs::read_dir(cfg.state.join("machines"))?.flatten() {
            let _ = fs::remove_dir_all(entry.path());
        }
        for id in log.unfinished()? {
            log.append(
                &id,
                "machine.failed",
                json!({"reason": "host agent restarted"}),
            )?;
            log.append(
                &id,
                "machine.destroyed",
                json!({"reason": "host agent restarted"}),
            )?;
        }
        let m = Arc::new(Self {
            deny: HostDeny::new(&cfg.egress),
            cfg,
            log,
            machines: Mutex::new(HashMap::new()),
            slots: Mutex::new(slots),
            quarantine: Mutex::new(quarantine),
            spawner: Spawner::start(),
            stopping: AtomicBool::new(false),
            creating: AtomicUsize::new(0),
            degraded: Mutex::new(None),
            #[cfg(target_os = "linux")]
            cgroups,
            #[cfg(target_os = "linux")]
            proxy: std::sync::OnceLock::new(),
            #[cfg(target_os = "linux")]
            records: record::Recorders::default(),
        });
        #[cfg(target_os = "linux")]
        if m.cfg.sandbox {
            let installed = crate::firewall::install(m.cfg.resolver)?;
            let watch = Arc::downgrade(&m);
            thread::Builder::new()
                .name("firewall-watch".into())
                .spawn(move || {
                    let mut host_changed = false;
                    loop {
                        thread::sleep(FIREWALL_CHECK);
                        let Some(m) = watch.upgrade() else { return };
                        if !host_changed {
                            let problem = match crate::firewall::listing() {
                                Ok(now) if now == installed => None,
                                Ok(_) => Some(
                                    "another program changed the sandpiper firewall table".into(),
                                ),
                                Err(e) => Some(e.to_string()),
                            };
                            if let Some(problem) = problem {
                                host_changed = true;
                                m.degrade(problem);
                            }
                        }
                        m.check_tables();
                    }
                })
                .expect("spawn thread");
            // After the firewall table, which limits the proxy's uid (D22).
            if m.cfg.pool.net.egress == Egress::Allowlist {
                m.start_proxy()?;
            }
        }
        let reaper = Arc::downgrade(&m);
        thread::Builder::new()
            .name("reaper".into())
            .spawn(move || {
                while let Some(m) = reaper.upgrade() {
                    m.reap();
                    drop(m);
                    thread::sleep(Duration::from_millis(250));
                }
            })
            .expect("spawn thread");
        Ok(m)
    }

    /// The host's table is not as installed (§4.2): from now on no machine
    /// starts, and no machine keeps its network.
    #[cfg(target_os = "linux")]
    fn degrade(&self, problem: String) {
        eprintln!(
            "sandpiperd: ALERT: {problem}; no new machines will start, and running ones lose their network"
        );
        // Set before the list is taken: a create whose machine is not in it
        // yet sees this after `activate`.
        *self.degraded.lock().expect("degraded lock") = Some(problem);
        let all = self.all_machines();
        thread::scope(|s| {
            for m in &all {
                s.spawn(|| self.cut_network(m, HOST_TABLE_CHANGED));
            }
        });
    }

    /// Take a machine's network away, and say so in a last `net.down` event.
    /// The machine goes on.
    #[cfg(target_os = "linux")]
    fn cut_network(&self, m: &Machine, reason: &str) {
        // Held to the end: a destroy takes the link before it records the
        // machine's end, so `net.down` cannot follow that.
        let link = m.link.lock().expect("link lock");
        let Some(link) = &*link else { return };
        self.take_link_down(&m.id, link);
        // None: a destroy is ending the records itself.
        if let Some(records) = self.records.close(&m.id, RECORD_SETTLE) {
            link.report(&records);
            records.write_last("net.down", json!({"reason": reason}));
        }
    }

    /// The link first, then the proxy lets go of the machine.
    #[cfg(target_os = "linux")]
    fn take_link_down(&self, id: &str, link: &Link) {
        if let Err(e) = link.net.link_down() {
            eprintln!("sandpiperd: ALERT: machine {id}: its link did not go down: {e}");
        }
        self.unserve(id);
    }

    /// Stop, as failed, each running machine whose own table changed (§4.2).
    #[cfg(target_os = "linux")]
    fn check_tables(self: &Arc<Self>) {
        for m in self.all_machines() {
            if m.state() != State::Running {
                continue;
            }
            // Not held over the look: a destroy must not wait for `nft`.
            let Some(link) = m.link.lock().expect("link lock").clone() else {
                continue;
            };
            let look = link.net.intact();
            if !counts_as_changed(&look, &link.unreadable) {
                continue;
            }
            let found = look.err().map(|e| format!(": {e}")).unwrap_or_default();
            eprintln!(
                "sandpiperd: ALERT: machine {}: {TABLE_CHANGED}{found}",
                m.id
            );
            self.take_link_down(&m.id, &link);
            // On its own thread: a slow stop must not hold up the watch.
            let manager = Arc::clone(self);
            thread::spawn(move || manager.destroy_machine(&m, TABLE_CHANGED, true));
        }
    }

    #[cfg(target_os = "linux")]
    fn all_machines(&self) -> Vec<Arc<Machine>> {
        let machines = self.machines.lock().expect("machines lock");
        machines.values().cloned().collect()
    }

    #[cfg(target_os = "linux")]
    fn start_proxy(self: &Arc<Self>) -> io::Result<()> {
        let Some(cgroups) = &self.cgroups else {
            return Ok(());
        };
        let manager = Arc::downgrade(self);
        // Read here first: the proxy starts with the host's own addresses.
        self.deny
            .set_interfaces(deny::interface_addresses()?, |_| {});
        let given = self.deny.list();
        let lookup = self.cfg.egress.lookup();
        if let Some(lookup) = &lookup {
            eprintln!(
                "sandpiperd: asking {}@{} for this host's public address; no allowlist machine starts before the answer",
                lookup.name,
                lookup.server.ip()
            );
        }
        let proxy = match self.cfg.resolver {
            // The start has warned already (#57).
            None => Proxy::without_resolver(),
            Some(resolver) => Proxy::start(
                crate::proxy::Config {
                    max_machines: self.cfg.max_machines,
                    binary: self.cfg.proxy.clone(),
                    resolver,
                    deny: given.clone(),
                    public_address: lookup,
                    cgroup: cgroups.create_proxy(self.cfg.max_machines)?,
                },
                move |message: crate::proxy::Message| {
                    let Some(m) = manager.upgrade() else { return };
                    if let ToHost::PublicAddress { address } = message.body {
                        m.public_address(address);
                        return;
                    }
                    let from = message.from;
                    if let Some((machine, id)) = m.records.take(from, message.body) {
                        m.answer_proxy(from, &machine, id, false);
                    }
                },
            )?,
        };
        let _ = self.proxy.set(proxy);
        // An answer may have come before the proxy was set here.
        self.deny.catch_up(&given, |list| self.send_deny(list));
        let watch = Arc::downgrade(self);
        thread::Builder::new()
            .name("host-addresses".into())
            .spawn(move || {
                loop {
                    thread::sleep(ADDRESSES_EVERY);
                    let Some(m) = watch.upgrade() else { return };
                    match deny::interface_addresses() {
                        Ok(a) => m.deny.set_interfaces(a, |list| m.send_deny(list)),
                        Err(e) => eprintln!(
                            "sandpiperd: cannot read this host's addresses; the egress deny list keeps the old ones: {e}"
                        ),
                    }
                }
            })?;
        Ok(())
    }

    /// Give the proxy a new deny list.
    fn send_deny(&self, list: Vec<Cidr>) {
        #[cfg(target_os = "linux")]
        if let Some(proxy) = self.proxy.get() {
            proxy.set_deny(list);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = list;
    }

    /// The proxy looked up the host's public address.
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    fn public_address(&self, address: Option<Ipv4Addr>) {
        let before = self.deny.public_address();
        self.deny.looked_up(address, |list| self.send_deny(list));
        // Not the address itself: a log gets copied around.
        if before == Status::Unknown && self.deny.public_address() == Status::Known {
            eprintln!("sandpiperd: this host's public address is on the egress deny list");
        }
    }

    /// The API listens on `ip`, which no machine may reach.
    pub fn deny_listen(&self, ip: IpAddr) {
        self.deny.set_listen(ip, |list| self.send_deny(list));
    }

    /// Stop the egress proxy. For shutdown, once the machines are gone.
    pub fn stop_proxy(&self) {
        #[cfg(target_os = "linux")]
        if let Some(proxy) = self.proxy.get() {
            proxy.shutdown();
        }
    }

    /// Whether the egress proxy can take a machine now, or why not.
    #[cfg(target_os = "linux")]
    fn proxy_ready(&self) -> std::result::Result<(), String> {
        match self.proxy.get() {
            Some(proxy) => proxy.ready().map_err(|e| e.to_string()),
            None => Err("the egress proxy does not run".into()),
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn proxy_ready(&self) -> std::result::Result<(), String> {
        Err("the egress proxy needs Linux".into())
    }

    fn host_egress(&self) -> HostEgress {
        if !self.cfg.sandbox {
            return HostEgress::NoSandbox;
        }
        match self.proxy_ready() {
            Ok(()) => proxy_is_up(self.deny.public_address()),
            Err(why) => HostEgress::Down(why),
        }
    }

    /// Make the namespace of a machine whose VMM runs as `uid`, give its
    /// sockets to the proxy in the probe phase, and tell `cmd` to join it
    /// (D25).
    #[cfg(target_os = "linux")]
    fn connect(
        &self,
        id: &str,
        uid: u32,
        policy: &Policy,
        cmd: &mut Command,
    ) -> io::Result<Arc<Link>> {
        let proxy = self
            .proxy
            .get()
            .ok_or_else(|| io::Error::other("the egress proxy does not run"))?;
        let net = Net::create(uid)?;
        let ns = net.ns.as_raw_fd();
        pass_fd(cmd, ns);
        cmd.args(["--netns-fd", &ns.to_string()]);
        proxy.add(id, proxy_rules(policy), &net, true)?;
        Ok(Arc::new(Link {
            net,
            seen: Mutex::default(),
            unreadable: AtomicBool::new(false),
        }))
    }

    #[cfg(not(target_os = "linux"))]
    fn connect(&self, _: &str, _: u32, _: &Policy, _: &mut Command) -> io::Result<Arc<Link>> {
        Err(io::Error::other("egress needs Linux"))
    }

    /// The proxy stops serving a machine, and its connections close. For a
    /// machine it does not serve, this does nothing.
    fn unserve(&self, id: &str) {
        #[cfg(target_os = "linux")]
        if let Some(proxy) = self.proxy.get()
            && let Err(e) = proxy.remove(id)
        {
            eprintln!("sandpiperd: machine {id}: {e}");
        }
        #[cfg(not(target_os = "linux"))]
        let _ = id;
    }

    /// End a machine's probe phase: from now on its connections may leave.
    fn activate(&self, id: &str) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(proxy) = self.proxy.get() {
            return proxy.activate(id);
        }
        Err(io::Error::other(format!("no egress proxy serves {id}")))
    }

    #[cfg(target_os = "linux")]
    fn answer_proxy(&self, from: u64, machine: &str, id: u64, ok: bool) {
        if let Some(proxy) = self.proxy.get() {
            proxy.recorded(from, machine, id, ok);
        }
    }

    /// Write the network records of `machine` from now on: the proxy's
    /// decisions, and the packets its namespace refuses.
    #[cfg(target_os = "linux")]
    fn keep_records(self: &Arc<Self>, machine: &Arc<Machine>) -> io::Result<()> {
        let owner = Owned {
            manager: Arc::downgrade(self),
            machine: Arc::clone(machine),
        };
        let records = self
            .records
            .open(&machine.id, Arc::clone(&self.log), Box::new(owner))?;
        if let Some(link) = &*machine.link.lock().expect("link lock") {
            // Weak: the thread ends once the destroy has dropped the link.
            let link = Arc::downgrade(link);
            thread::Builder::new()
                .name("counters".into())
                .spawn(move || {
                    loop {
                        thread::sleep(COUNTERS_EVERY);
                        let Some(link) = link.upgrade() else { return };
                        link.report(&records);
                    }
                })?;
        }
        Ok(())
    }

    /// The network of a machine that stops: the proxy lets go of it, then
    /// its records are written to their end. No `net.*` event follows.
    #[cfg(target_os = "linux")]
    fn end_records(&self, m: &Machine) {
        self.unserve(&m.id);
        if let Some(records) = self.records.close(&m.id, RECORD_SETTLE) {
            if let Some(link) = &*m.link.lock().expect("link lock") {
                link.report(&records);
            }
            records.seal();
        }
    }

    pub fn create(self: &Arc<Self>, req: CreateRequest) -> Result<serde_json::Value> {
        // Counted before the check, so a shutdown that sets `stopping` either
        // turns this away or waits for it.
        self.creating.fetch_add(1, Ordering::SeqCst);
        let _done = Decrement(&self.creating);
        if self.stopping.load(Ordering::SeqCst) {
            return Err(Error::new(503, "the host agent is stopping"));
        }
        if let Some(problem) = &*self.degraded.lock().expect("degraded lock") {
            return Err(Error::new(503, format!("this host is degraded: {problem}")));
        }
        // The name is checked here, before it names a policy file.
        let image = self.template_image(&req.template)?;
        let template = policy::template_layer(&self.cfg.state, &req.template)?;
        let image_bytes = fs::metadata(&image)?.len();
        let MachinePolicy {
            policy,
            template_fs,
        } = resolve_policy(&self.cfg.pool, &template, &req.policy, image_bytes)?;
        let allowlist = policy.net.egress == Egress::Allowlist;
        check_egress(&policy, &self.host_egress())?;
        let slot = self.alloc_slot()?;
        let uid = self.cfg.sandbox.then_some(UID_BASE + slot);
        let id = ids::new_id("m");
        if let Err(e) = self.log.append(
            &id,
            "machine.created",
            json!({"template": req.template, "metadata": req.metadata, "policy": policy}),
        ) {
            self.free_slot(slot);
            return Err(e.into());
        }
        let started = Instant::now();
        let dir = self.cfg.state.join("machines").join(&id);
        let launched = match self.launch(&id, &dir, &image, uid, &policy) {
            Ok(launched) => launched,
            Err(e) => {
                let _ = fs::remove_dir_all(&dir);
                self.free_slot(slot);
                let _ = self.finish(&id, Some(&e.to_string()), "failed to start");
                return Err(Error::new(500, format!("machine failed to start: {e}")));
            }
        };
        let machine = Arc::new(Machine {
            id: id.clone(),
            template: req.template,
            slot,
            uid,
            dir,
            created: started,
            created_ms: now_ms(),
            policy,
            template_fs,
            child: Mutex::new(launched.child),
            lifeline: Mutex::new(Some(launched.lifeline)),
            cgroup: launched.cgroup,
            state: Mutex::new(State::Starting),
            reason: Mutex::new(None),
            last_active: Mutex::new(Instant::now()),
            busy: AtomicBool::new(false),
            active: Mutex::new(None),
            execs: AtomicU64::new(0),
            logged: AtomicU64::new(0),
            console: launched.console,
            link: Mutex::new(launched.link),
        });
        // Before the machine is in the map: nothing can destroy it yet, so no
        // destroy misses the recorder.
        #[cfg(target_os = "linux")]
        if allowlist && let Err(e) = self.keep_records(&machine) {
            let reason = format!("machine failed to start: {e}");
            self.destroy_machine(&machine, &reason, true);
            return Err(Error::new(500, reason));
        }
        self.machines
            .lock()
            .expect("machines lock")
            .insert(id.clone(), Arc::clone(&machine));
        // A shutdown that took its list of machines before this one was in
        // it set `stopping` first, so this sees it and cleans up itself.
        if self.stopping.load(Ordering::SeqCst) {
            self.destroy_machine(&machine, "host agent stopping", false);
            return Err(Error::new(503, "the host agent is stopping"));
        }
        if let Err(e) = self.wait_ready(&machine) {
            let reason = format!("machine failed to start: {e}");
            self.destroy_machine(&machine, &reason, true);
            return Err(Error::new(500, reason));
        }
        if self.cfg.sandbox {
            match self.check_walls(&machine) {
                Ok(passed) => {
                    let _ = self.log.append(&id, "machine.checked", passed);
                }
                Err(e) => {
                    let reason = format!("wall check failed: {e}");
                    self.destroy_machine(&machine, &reason, true);
                    return Err(Error::new(500, reason));
                }
            }
        }
        // The wall check passed. An error means that the proxy restarted
        // during it, and no longer serves this machine.
        let activated = if allowlist {
            self.activate(&id)
        } else {
            Ok(())
        };
        // The host's table changed during this create: the watch may have
        // looked before this machine had its link (§4.2). Ask again, so that
        // no create ends with a live one.
        // A copy, so that the lock is not held over a destroy.
        let degraded = self.degraded.lock().expect("degraded lock").clone();
        if allowlist && let Some(problem) = degraded {
            let reason = format!("this host is degraded: {problem}");
            self.destroy_machine(&machine, &reason, true);
            return Err(Error::new(503, reason));
        }
        if let Err(e) = activated {
            let reason = format!("machine failed to start: {e}");
            self.destroy_machine(&machine, &reason, true);
            return Err(Error::new(500, reason));
        }
        // Under the state lock, so a destroy cannot slip its events between
        // the check and the record.
        let mut state = machine.state.lock().expect("state lock");
        if *state != State::Starting {
            return Err(Error::new(409, "machine was destroyed while it started"));
        }
        let ready_ms = started.elapsed().as_millis() as u64;
        if let Err(e) = self
            .log
            .append(&id, "machine.running", json!({"readyMs": ready_ms}))
        {
            drop(state);
            self.destroy_machine(&machine, &format!("event log failed: {e}"), true);
            return Err(e.into());
        }
        *state = State::Running;
        drop(state);
        *machine.last_active.lock().expect("lock") = Instant::now();
        Ok(machine.info())
    }

    /// Whether this host may start machines, and why not.
    pub fn health(&self) -> serde_json::Value {
        let mut h = match &*self.degraded.lock().expect("degraded lock") {
            None => json!({"ok": true}),
            Some(problem) => json!({"ok": false, "reason": problem}),
        };
        if self.cfg.pool.net.egress == Egress::Allowlist {
            // No token guards this route: whether, never which.
            h["egress"] = json!({ "publicAddress": self.deny.public_address().as_str() });
        }
        if cfg!(feature = "wall-tests") {
            h["build"] = json!("wall-tests");
        }
        h
    }

    /// The wall check (see `walls`): outside checks, then the inside probe
    /// against fresh canaries and, for an `allowlist` machine, the egress
    /// proxy. Returns what passed, for the record.
    #[cfg(target_os = "linux")]
    fn check_walls(&self, m: &Machine) -> std::result::Result<serde_json::Value, String> {
        use crate::walls;
        let supervisor = m.child.lock().expect("child lock").id();
        let vmm = walls::Vmm::of(supervisor).map_err(|e| e.to_string())?;
        let uid = m.uid.ok_or("a sandboxed machine has no uid")?;
        let link = m.link.lock().expect("link lock").clone();
        if link.is_some() != (m.policy.net.egress == Egress::Allowlist) {
            return Err("the machine's network is not the one its policy gives".into());
        }
        let net = link.as_ref().map(|l| &l.net);
        let mut passed: Vec<String> = walls::outside(&vmm, &m.id, uid, net)?
            .into_iter()
            .map(String::from)
            .collect();
        let canaries = walls::Canaries::open(&vmm).map_err(|e| format!("canaries: {e}"))?;
        let asked = walls::Asked {
            pids: m.policy.resources.pids,
            code: canaries.code.clone(),
            canaries: canaries.targets().map_err(|e| format!("canaries: {e}"))?,
            proxy: link.as_ref().map(|_| {
                let (public, deny) = self.deny.for_wall_check();
                walls::AskedProxy::new(&canaries.code, public, &deny)
            }),
        };
        let counters = |net: &Net| {
            net.counters()
                .map_err(|e| format!("the machine's packet counters: {e}"))
        };
        // Before the probe, so that no decision and no packet is missed.
        let watched = match (&asked.proxy, net) {
            (Some(proxy), Some(net)) => {
                let decisions = self.records.watch_probe(&m.id).ok_or("no records")?;
                Some((proxy, net, decisions, counters(net)?.udp))
            }
            _ => None,
        };
        let (out, exit) = self
            .probe(m, asked.argv(), asked.pids)
            .map_err(|e| format!("inside probe: {e}"))?;
        let mut found = walls::Found {
            reached: canaries.reached().map_err(|e| format!("canaries: {e}"))?,
            out,
            exit,
            decisions: Vec::new(),
            udp: (0, 0),
        };
        // A reached canary decides alone, so nothing waits then.
        if let Some((proxy, net, decisions, before)) = &watched
            && found.reached.is_none()
        {
            let count = || Ok(net.counters()?.udp);
            let (heard, after) = proxy.hear(decisions, *before, count)?;
            found.decisions = heard;
            found.udp = (*before, after);
        }
        passed.extend(walls::judge(&asked, &found)?);
        if let Some(link) = &link {
            // The probe's own packets are no event.
            *link.seen.lock().expect("counters lock") = Some(counters(&link.net)?);
        }
        Ok(json!({"walls": passed}))
    }

    #[cfg(not(target_os = "linux"))]
    fn check_walls(&self, _: &Machine) -> std::result::Result<serde_json::Value, String> {
        Err("wall checks need Linux".into())
    }

    /// Run a host command in the machine as a workload, outside the event
    /// log, within [`PROBE_TIMEOUT`] in all, under `Confine::wall_probe`
    /// with both `pids` limits `pids`. Returns its stdout (first 64 KiB) and
    /// how it exited.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn probe(&self, m: &Machine, argv: Vec<String>, pids: u32) -> io::Result<(String, ExitStatus)> {
        let mut conn = UnixStream::connect(m.relay())?;
        // One deadline for the whole exchange, on the host's clock: a guest
        // that trickles output cannot stretch it.
        let _deadline = Deadline::start(conn.try_clone()?, PROBE_TIMEOUT);
        expect_ready(&mut conn)?;
        write_frame(
            &mut conn,
            &Frame::Exec(ExecRequest {
                argv,
                env: Vec::new(),
                cwd: None,
                timeout_ms: Some(PROBE_TIMEOUT.as_millis() as u64 / 2),
                // Never the machine's own: the probe must reach the network
                // wall it tests and read what it inspects, whatever the
                // machine's `fs` says.
                confine: Confine::wall_probe(pids),
            }),
        )?;
        write_frame(&mut conn, &Frame::Stdin(Vec::new()))?;
        let mut out = Vec::new();
        let mut cut = false;
        loop {
            match read_frame(&mut conn)? {
                Some(Frame::Stdout(b)) => {
                    let room = (64usize << 10).saturating_sub(out.len());
                    cut |= b.len() > room;
                    out.extend_from_slice(&b[..b.len().min(room)]);
                }
                Some(Frame::Stderr(_) | Frame::Error(_)) => {}
                Some(Frame::Exit(mut s)) => {
                    s.stdout_truncated |= cut;
                    return Ok((String::from_utf8_lossy(&out).into_owned(), s));
                }
                Some(other) => {
                    return Err(io::Error::other(format!("unexpected {}", other.kind())));
                }
                None => return Err(io::Error::other("the machine closed the connection")),
            }
        }
    }

    fn template_image(&self, name: &str) -> Result<PathBuf> {
        let ok = !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.'))
            && !name.starts_with('.');
        let path = self.cfg.state.join("templates").join(format!("{name}.img"));
        if !ok || !path.is_file() {
            return Err(Error::new(404, format!("no template named {name:?}")));
        }
        Ok(path)
    }

    /// Reserve a machine slot, which also fixes its uid.
    fn alloc_slot(&self) -> Result<u32> {
        let live = self.machines.lock().expect("machines lock").len();
        let mut slots = self.slots.lock().expect("slots lock");
        if live >= self.cfg.max_machines || slots.len() >= self.cfg.max_machines * 2 {
            return Err(Error::new(503, "this host is full"));
        }
        let slot = (0..u32::MAX)
            .find(|s| !slots.contains(s))
            .expect("fewer machines than slots");
        slots.insert(slot);
        Ok(slot)
    }

    fn free_slot(&self, slot: u32) {
        self.slots.lock().expect("slots lock").remove(&slot);
    }

    fn launch(
        &self,
        id: &str,
        dir: &Path,
        image: &Path,
        uid: Option<u32>,
        policy: &Policy,
    ) -> io::Result<Launched> {
        let resources = &policy.resources;
        // Only root can reach the machine's directory. The VMM sees just
        // its disk image, which is the one file its uid owns.
        fs::DirBuilder::new().mode(0o700).create(dir)?;
        let disk = dir.join("root.img");
        copy_image(image, &disk)?;
        let listener = UnixListener::bind(dir.join("host.sock"))?;

        let mut cmd = Command::new(&self.cfg.vmm);
        cmd.arg("boot")
            .arg("--disk")
            .arg(&disk)
            .args(["--cpus", &resources.cpus.to_string()])
            .args(["--mem", &resources.memory_mb.to_string()])
            .arg("--die-with-parent");
        // Test builds only: open a wall on purpose, to show the check
        // catches it.
        #[cfg(feature = "wall-tests")]
        if let Ok(wall) = std::env::var("SANDPIPER_BREAK_WALL")
            // These two are walls of the namespace, which `netns` makes.
            && !["redirect", "rules"].contains(&wall.as_str())
        {
            cmd.args(["--break-wall", &wall]);
        }
        let cgroup = match uid {
            Some(uid) => {
                std::os::unix::fs::chown(&disk, Some(uid), Some(uid))?;
                cmd.arg("--jail").arg(dir).args([
                    "--uid",
                    &uid.to_string(),
                    "--gid",
                    &uid.to_string(),
                ]);
                self.make_cgroup(id, &mut cmd, resources)?
            }
            None => {
                cmd.arg("--socket")
                    .arg(dir.join("agent.sock"))
                    .env("SANDPIPER_UNSANDBOXED", "1");
                None
            }
        };
        let (mut child, lifeline, link) = match self.start_vmm(id, cmd, &listener, uid, policy) {
            Ok(started) => started,
            Err(e) => {
                if let Some(g) = &cgroup {
                    remove_group(g);
                }
                return Err(e);
            }
        };
        drop(listener); // the child holds it now
        let console = Arc::new(Mutex::new(VecDeque::new()));
        capture(child.stdout.take().expect("piped"), &console);
        capture(child.stderr.take().expect("piped"), &console);
        Ok(Launched {
            child,
            lifeline,
            console,
            cgroup,
            link,
        })
    }

    /// Start `cmd`, the VMM of `id`, with the relay on `listener`. For an
    /// `allowlist` machine the namespace comes first and the VMM joins it. A
    /// failure leaves no namespace and nothing in the proxy.
    fn start_vmm(
        &self,
        id: &str,
        mut cmd: Command,
        listener: &UnixListener,
        uid: Option<u32>,
        policy: &Policy,
    ) -> io::Result<(Child, io::PipeWriter, Option<Arc<Link>>)> {
        pass_fd(&mut cmd, listener.as_raw_fd());
        cmd.args(["--relay-fd", &listener.as_raw_fd().to_string()]);
        let (lifeline_r, lifeline_w) = io::pipe()?;
        cmd.stdin(lifeline_r)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // Last: nothing that can fail comes between it and the spawn.
        let link = if policy.net.egress == Egress::Allowlist {
            let uid = uid.ok_or_else(|| io::Error::other("egress needs the Linux sandbox"))?;
            Some(self.connect(id, uid, policy, &mut cmd)?)
        } else {
            None
        };
        match self.spawner.spawn(cmd) {
            Ok(child) => Ok((child, lifeline_w, link)),
            Err(e) => {
                if link.is_some() {
                    self.unserve(id);
                }
                Err(e)
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn make_cgroup(
        &self,
        id: &str,
        cmd: &mut Command,
        resources: &Resources,
    ) -> io::Result<Option<CgroupGroup>> {
        let Some(root) = &self.cgroups else {
            return Ok(None);
        };
        let group = root.create(
            id,
            crate::cgroup::Limits {
                cpus: resources.cpus,
                mem_mib: resources.memory_mb,
            },
        )?;
        group.join(cmd)?;
        Ok(Some(group))
    }

    #[cfg(not(target_os = "linux"))]
    fn make_cgroup(
        &self,
        _: &str,
        _: &mut Command,
        _: &Resources,
    ) -> io::Result<Option<CgroupGroup>> {
        Ok(None)
    }

    /// Wait until the relay answers Ready, which it sends once the guest
    /// agent has.
    fn wait_ready(&self, m: &Machine) -> io::Result<()> {
        let mut conn = UnixStream::connect(m.relay())?;
        conn.set_read_timeout(Some(BOOT_TIMEOUT))?;
        match expect_ready(&mut conn) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                Err(io::Error::other("timed out waiting for the guest agent"))
            }
            r => r,
        }
    }

    /// A machine in the map, in any state.
    fn lookup(&self, id: &str) -> Option<Arc<Machine>> {
        self.machines
            .lock()
            .expect("machines lock")
            .get(id)
            .cloned()
    }

    /// A machine's current info, or its last known state from the log.
    pub fn info(&self, id: &str) -> Result<serde_json::Value> {
        if let Some(m) = self.lookup(id) {
            return Ok(m.info());
        }
        let Some(last) = self.log.last_of(id, "machine.")? else {
            return Err(Error::new(404, format!("no machine {id}")));
        };
        let created = self.log.read(id, 1, 1)?.pop();
        let failed = self.log.last_of(id, "machine.failed")?.is_some();
        let state = match last.kind.as_str() {
            "machine.destroyed" if failed => "failed",
            "machine.destroyed" => "destroyed",
            // Between the log's first event and the machine's entry.
            _ => "starting",
        };
        Ok(json!({
            "id": id,
            "state": state,
            "template": created.as_ref().and_then(|e| e.str("template")),
            "createdAt": created.map(|e| e.time),
            "reason": last.str("reason"),
        }))
    }

    /// Resolve an exec's policy, record its start, and return its ID, the
    /// sequence number of its first event and its plan. The exec itself
    /// runs in [`Self::run_exec`].
    pub fn begin_exec(&self, id: &str, args: &ExecArgs) -> Result<(String, u64, ExecPlan)> {
        if args.cmd.is_empty() {
            return Err(Error::new(400, "cmd must not be empty"));
        }
        if args.request_size() > MAX_REQUEST {
            return Err(Error::new(
                400,
                format!("cmd, env and cwd are over {MAX_REQUEST} bytes"),
            ));
        }
        if self.stopping.load(Ordering::SeqCst) {
            return Err(Error::new(503, "the host agent is stopping"));
        }
        let not_running = || Error::new(404, format!("no running machine {id}"));
        let m = self.lookup(id).ok_or_else(not_running)?;
        let plan = resolve_exec(&m.template_fs, &m.policy, &args.policy, args.cwd.as_deref())?;
        // Under the state lock: a destroy either sees this exec as busy and
        // waits for its end, or this sees the machine stopping.
        let state = m.state.lock().expect("state lock");
        match *state {
            State::Starting => return Err(Error::new(409, "the machine is still starting")),
            State::Stopping => return Err(not_running()),
            State::Running => {}
        }
        if m.busy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(Error::new(
                409,
                "an exec is already running on this machine",
            ));
        }
        let exec = format!("e{}", m.execs.fetch_add(1, Ordering::SeqCst) + 1);
        *m.active.lock().expect("active lock") = Some(exec.clone());
        drop(state);
        *m.last_active.lock().expect("lock") = Instant::now();
        let started = json!({
            "exec": exec,
            "cmd": args.cmd,
            "fs": plan.policy.fs,
            "pids": plan.policy.resources.pids,
            "noNet": plan.confine.no_net,
        });
        match self.log.append(id, "exec.started", started) {
            Ok(e) => Ok((exec, e.seq, plan)),
            Err(e) => {
                *m.active.lock().expect("active lock") = None;
                m.busy.store(false, Ordering::SeqCst);
                Err(e.into())
            }
        }
    }

    /// Run an exec that [`Self::begin_exec`] recorded. Its output and
    /// result go to the event log; this returns when it has ended. Always
    /// records an end (`exec.exited`, `exec.timedout` or `exec.failed`).
    pub fn run_exec(&self, id: &str, exec: &str, args: ExecArgs, plan: ExecPlan) {
        // Gone already: its destroy recorded this exec's end.
        let Some(m) = self.lookup(id) else {
            return;
        };
        let timeout = plan.timeout();
        let timed_out = Arc::new(AtomicBool::new(false));
        let result = self.exchange(&m, exec, args, plan.confine, timeout, &timed_out);
        let stopping = m.state() == State::Stopping;
        let backstop = timed_out.load(Ordering::SeqCst);
        let timed_out_event = || {
            (
                "exec.timedout",
                json!({"exec": exec, "timeoutMs": timeout.as_millis() as u64}),
            )
        };
        let (kind, data) = match &result {
            Ok(Ended::Exited(data)) => ("exec.exited", data.clone()),
            Ok(Ended::OverQuota) => (
                "exec.failed",
                json!({"exec": exec, "reason": "machine wrote too much to the event log"}),
            ),
            Ok(Ended::TimedOut) => timed_out_event(),
            Err(_) if backstop => timed_out_event(),
            Err(_) if stopping => (
                "exec.failed",
                json!({"exec": exec, "reason": "machine stopped"}),
            ),
            Err(e) => (
                "exec.failed",
                json!({"exec": exec, "reason": e.to_string()}),
            ),
        };
        let doom = match &result {
            _ if stopping => None,
            Ok(Ended::OverQuota) => Some("event log quota reached".to_owned()),
            // The guest did not stop the command at its timeout: it is not
            // doing its job, so the machine goes.
            Err(_) if backstop => Some("an exec did not stop at its timeout".to_owned()),
            // The relay did not even answer: the machine is wedged, and no
            // later exec would get through either.
            Err(Failure::NoAnswer(e)) => Some(format!("machine stopped answering: {e}")),
            _ => None,
        };
        // A doomed machine stops taking execs before this one lets go.
        let claimed = doom.as_ref().is_some_and(|r| self.begin_stop(&m, r));
        self.end_exec(&m, exec, kind, data);
        *m.last_active.lock().expect("lock") = Instant::now();
        m.busy.store(false, Ordering::SeqCst);
        if let (true, Some(reason)) = (claimed, doom) {
            self.teardown(&m, &reason, true);
        }
    }

    /// Record an exec's end, unless a destroy has already recorded it.
    fn end_exec(&self, m: &Machine, exec: &str, kind: &str, data: serde_json::Value) {
        let mut active = m.active.lock().expect("active lock");
        if active.as_deref() == Some(exec) {
            let _ = self.log.append(&m.id, kind, data);
            *active = None;
        }
    }

    fn exchange(
        &self,
        m: &Machine,
        exec: &str,
        args: ExecArgs,
        confine: Confine,
        timeout: Duration,
        timed_out: &Arc<AtomicBool>,
    ) -> std::result::Result<Ended, Failure> {
        let mut conn = UnixStream::connect(m.relay()).map_err(Failure::NoAnswer)?;
        conn.set_read_timeout(Some(EXEC_READY_TIMEOUT))
            .map_err(Failure::Other)?;
        expect_ready(&mut conn).map_err(Failure::NoAnswer)?;
        conn.set_read_timeout(None).map_err(Failure::Other)?;

        // The guest kills the command at `timeout`. As a backstop, hanging
        // up a little later ends the exchange whatever it is blocked on.
        let hangup = conn.try_clone().map_err(Failure::Other)?;
        let _hangup_on_return = ShutdownOnDrop(conn.try_clone().map_err(Failure::Other)?);
        let done = Arc::new(AtomicBool::new(false));
        let _done_on_return = SetOnDrop(Arc::clone(&done));
        {
            let (done, timed_out) = (Arc::clone(&done), Arc::clone(timed_out));
            let deadline = Instant::now() + timeout + HOST_TIMEOUT_GRACE;
            thread::spawn(move || {
                while !done.load(Ordering::SeqCst) {
                    if Instant::now() >= deadline {
                        timed_out.store(true, Ordering::SeqCst);
                        let _ = hangup.shutdown(Shutdown::Both);
                        return;
                    }
                    thread::sleep(Duration::from_millis(20));
                }
            });
        }

        write_frame(
            &mut conn,
            &Frame::Exec(ExecRequest {
                argv: args.cmd,
                env: args.env,
                cwd: args.cwd,
                timeout_ms: Some(timeout.as_millis() as u64),
                confine,
            }),
        )
        .map_err(Failure::Other)?;
        // Fed from its own thread so output is read while input is sent. It
        // ends when the input is sent or the connection is shut down.
        let mut feeder = conn.try_clone().map_err(Failure::Other)?;
        let stdin = args.stdin;
        let feeding = thread::spawn(move || -> io::Result<()> {
            for chunk in stdin.chunks(STDIN_CHUNK) {
                write_frame(&mut feeder, &Frame::Stdin(chunk.to_vec()))?;
            }
            write_frame(&mut feeder, &Frame::Stdin(Vec::new()))
        });
        let result = self.pass_output(m, exec, conn);
        drop(_hangup_on_return);
        let _ = feeding.join();
        result
    }

    /// Read the relay's frames and log them, with the host's own limits:
    /// each stream is cut at [`DEFAULT_OUTPUT_CAP`], at most [`MAX_ERRORS`]
    /// errors, and the machine's log quota. Output is gathered into pieces
    /// so that many small frames do not make many events.
    fn pass_output(
        &self,
        m: &Machine,
        exec: &str,
        conn: UnixStream,
    ) -> std::result::Result<Ended, Failure> {
        let frames = read_frames(conn);
        let mut out = OutputBuffer::new("exec.stdout");
        let mut err = OutputBuffer::new("exec.stderr");
        let mut errors = 0;
        let log = |kind: &str, data: serde_json::Value, size: usize| -> io::Result<bool> {
            if !m.charge(size) {
                return Ok(false);
            }
            self.log.append(&m.id, kind, data).map(|_| true)
        };
        let flush = |b: &mut OutputBuffer| -> io::Result<bool> {
            match b.take() {
                Some(data) => log(
                    b.kind,
                    json!({"exec": exec, "data": B64.encode(&data)}),
                    data.len(),
                ),
                None => Ok(true),
            }
        };
        loop {
            let frame = match frames.recv_timeout(FLUSH_EVERY) {
                Ok(f) => f,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if !(flush(&mut out).map_err(Failure::Other)?
                        && flush(&mut err).map_err(Failure::Other)?)
                    {
                        return Ok(Ended::OverQuota);
                    }
                    continue;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(Failure::Other(io::Error::other(
                        "the reader stopped without a reason",
                    )));
                }
            };
            let frame = frame.map_err(Failure::Other)?;
            let (b, other) = match frame {
                Some(Frame::Stdout(b)) => (b, &mut out),
                Some(Frame::Stderr(b)) => (b, &mut err),
                Some(Frame::Error(msg)) => {
                    errors += 1;
                    if errors > MAX_ERRORS {
                        return Err(Failure::Other(io::Error::other(
                            "machine sent too many errors",
                        )));
                    }
                    let msg = crate::sanitize(&msg, 4096);
                    let n = msg.len();
                    if !log("exec.error", json!({"exec": exec, "message": msg}), n)
                        .map_err(Failure::Other)?
                    {
                        return Ok(Ended::OverQuota);
                    }
                    continue;
                }
                Some(Frame::Exit(s)) => {
                    if !(flush(&mut out).map_err(Failure::Other)?
                        && flush(&mut err).map_err(Failure::Other)?)
                    {
                        return Ok(Ended::OverQuota);
                    }
                    if s.timed_out {
                        return Ok(Ended::TimedOut);
                    }
                    return Ok(Ended::Exited(json!({
                        "exec": exec,
                        "code": s.code,
                        "stdoutTruncated": s.stdout_truncated || out.cut,
                        "stderrTruncated": s.stderr_truncated || err.cut,
                    })));
                }
                Some(other) => {
                    return Err(Failure::Other(io::Error::other(format!(
                        "unexpected {} frame",
                        other.kind()
                    ))));
                }
                None => {
                    return Err(Failure::Other(io::Error::other(
                        "the machine closed the connection",
                    )));
                }
            };
            other.push(&b);
            // Both streams, every frame: a steady trickle on one must not
            // hold back the other, nor itself.
            for b in [&mut out, &mut err] {
                if b.due() && !flush(b).map_err(Failure::Other)? {
                    return Ok(Ended::OverQuota);
                }
            }
        }
    }

    pub fn destroy(&self, id: &str) -> Result<()> {
        let m = self
            .lookup(id)
            .ok_or_else(|| Error::new(404, format!("no running machine {id}")))?;
        self.destroy_machine(&m, "destroyed by request", false);
        Ok(())
    }

    /// Wait until no machine is left and no create is in progress, or the
    /// timeout passes. For shutdown, after [`Self::destroy_all`]: a create
    /// that finished late tears its machine down on its own thread.
    pub fn wait_empty(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            let empty = self.machines.lock().expect("machines lock").is_empty()
                && self.creating.load(Ordering::SeqCst) == 0;
            if empty || Instant::now() >= deadline {
                return empty;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Refuse new machines and execs, wait for creates in progress, then
    /// destroy every machine. For shutdown.
    pub fn destroy_all(&self, reason: &str) {
        self.stopping.store(true, Ordering::SeqCst);
        #[cfg(target_os = "linux")]
        if let Some(proxy) = self.proxy.get() {
            proxy.stop_restarts();
        }
        // A create that finishes later sees `stopping` and cleans up itself.
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.creating.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        let all: Vec<_> = self
            .machines
            .lock()
            .expect("machines lock")
            .values()
            .cloned()
            .collect();
        thread::scope(|s| {
            for m in &all {
                s.spawn(|| self.destroy_machine(m, reason, false));
            }
        });
    }

    /// Stop a machine and remove everything it had. Safe to call twice;
    /// the second call returns at once. Its last event is always
    /// `machine.destroyed`.
    fn destroy_machine(&self, m: &Machine, reason: &str, failed: bool) {
        if self.begin_stop(m, reason) {
            self.teardown(m, reason, failed);
        }
    }

    /// Mark a machine stopping, so it takes no more execs. False if
    /// something else is already stopping it.
    fn begin_stop(&self, m: &Machine, reason: &str) -> bool {
        let mut state = m.state.lock().expect("state lock");
        if *state == State::Stopping {
            return false;
        }
        *state = State::Stopping;
        *m.reason.lock().expect("reason lock") = Some(reason.to_owned());
        true
    }

    /// The rest of a destroy, for whoever won [`Self::begin_stop`].
    fn teardown(&self, m: &Machine, reason: &str, failed: bool) {
        let console = failed.then(|| m.console_tail());
        // The network first, so that no `net.*` event follows the machine's
        // last.
        #[cfg(target_os = "linux")]
        self.end_records(m);
        // The supervisor kills the machine when its lifeline closes.
        drop(m.lifeline.lock().expect("lifeline lock").take());
        let mut child = m.child.lock().expect("child lock");
        let deadline = Instant::now() + STOP_GRACE;
        while Instant::now() < deadline && matches!(child.try_wait(), Ok(None)) {
            thread::sleep(Duration::from_millis(20));
        }
        // The final stop needs nothing from the VMM or its supervisor.
        if let Some(g) = &m.cgroup {
            kill_group(g);
        }
        let _ = child.kill();
        let _ = child.wait();
        drop(child);
        // The namespace ends with its last holder; the VMM is gone.
        drop(m.link.lock().expect("link lock").take());
        // The machine is gone, so an exec in flight ends at once; let it
        // record its end before the machine's.
        let deadline = Instant::now() + EXEC_SETTLE;
        while m.busy.load(Ordering::SeqCst) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        // An exec that has not recorded its end by now (its worker never
        // got to run) ends here, before the machine.
        {
            let mut active = m.active.lock().expect("active lock");
            if let Some(exec) = active.take() {
                let _ = self.log.append(
                    &m.id,
                    "exec.failed",
                    json!({"exec": exec, "reason": "machine stopped"}),
                );
            }
        }
        let freed = m.cgroup.as_ref().is_none_or(|g| {
            kill_group(g); // anything that raced in
            remove_group(g)
        });
        let _ = fs::remove_dir_all(&m.dir);
        if freed {
            self.free_slot(m.slot);
        } else {
            eprintln!(
                "sandpiperd: machine {}: processes are left in its cgroup; uid {} is quarantined",
                m.id,
                m.uid.unwrap_or_default()
            );
        }
        let _ = self.finish(&m.id, failed.then_some(reason), reason);
        self.machines.lock().expect("machines lock").remove(&m.id);
        if !freed && let Some(g) = &m.cgroup {
            // Keep the cgroup to try again; the slot stays taken.
            self.quarantine
                .lock()
                .expect("quarantine lock")
                .push((vec![m.slot], g.clone()));
        }
        if let Some(console) = console
            && !console.is_empty()
        {
            eprintln!("sandpiperd: machine {} failed: {reason}\n{console}", m.id);
        }
    }

    /// Record the end of a machine: `failed` first if it failed.
    fn finish(&self, id: &str, failure: Option<&str>, reason: &str) -> io::Result<()> {
        if let Some(f) = failure {
            self.log
                .append(id, "machine.failed", json!({"reason": f}))?;
        }
        self.log
            .append(id, "machine.destroyed", json!({"reason": reason}))?;
        Ok(())
    }

    /// Stop machines whose time is up or whose VMM has exited, and retry
    /// quarantined cgroups.
    fn reap(&self) {
        let all: Vec<_> = self
            .machines
            .lock()
            .expect("machines lock")
            .values()
            .cloned()
            .collect();
        let mut ending = Vec::new();
        for m in all {
            if m.state() == State::Stopping {
                continue;
            }
            let exited = m
                .child
                .lock()
                .expect("child lock")
                .try_wait()
                .ok()
                .flatten();
            let idle = m.state() == State::Running
                && !m.busy.load(Ordering::SeqCst)
                && m.last_active.lock().expect("lock").elapsed() >= m.idle();
            let (reason, failed) = if let Some(status) = exited {
                (format!("VMM exited ({status})"), true)
            } else if m.created.elapsed() >= m.max() {
                ("max TTL reached".to_owned(), false)
            } else if idle {
                ("idle TTL reached".to_owned(), false)
            } else {
                continue;
            };
            ending.push((m, reason, failed));
        }
        // Each in its own thread: one slow stop must not hold up the rest.
        thread::scope(|s| {
            for (m, reason, failed) in &ending {
                s.spawn(|| self.destroy_machine(m, reason, *failed));
            }
        });
        let mut q = self.quarantine.lock().expect("quarantine lock");
        q.retain(|(slots, g)| {
            kill_group(g);
            if remove_group(g) {
                for slot in slots {
                    self.free_slot(*slot);
                }
                false
            } else {
                true
            }
        });
    }
}

/// A machine's policy, resolved at create (§7.1).
#[derive(Debug)]
struct MachinePolicy {
    /// Pool, template and machine.
    policy: Policy,
    /// The `fs` of pool and template alone, which no workload wrote.
    template_fs: Fs,
}

/// Resolves a machine's policy, pool → template → machine (§7.1), then
/// refuses what this host cannot honour yet. `image_bytes` is the size of
/// the template image, which must fit in `resources.diskMb` (D11).
fn resolve_policy(
    pool: &Policy,
    template: &Layer,
    machine: &Layer,
    image_bytes: u64,
) -> Result<MachinePolicy> {
    let resolve = |top: &Policy, layer: (LayerName, &Layer)| {
        sandpiper_policy::resolve(top, &[layer]).map_err(|e| Error::new(400, e.to_string()))
    };
    // In two steps, the same as one, to keep the template result.
    let templated = resolve(pool, (LayerName::Template, template))?;
    let policy = resolve(&templated, (LayerName::Machine, machine))?;
    // `net.expose: true` cannot get here: the pool says `false`.
    // The proxy cannot see into TLS before part 3 (D7).
    let needs_http = |r: &sandpiper_policy::NetRule| r.methods.is_some() || r.path_prefix.is_some();
    if policy.net.egress == Egress::Allowlist && policy.net.allow.iter().any(needs_http) {
        return Err(Error::new(
            501,
            "rules with methods or pathPrefix arrive in M2 part 3",
        ));
    }
    if !policy.secrets.is_empty() {
        return Err(Error::new(501, "secret grants arrive in M3"));
    }
    let disk_mb = policy.resources.disk_mb;
    if image_bytes > u64::from(disk_mb) << 20 {
        return Err(Error::new(
            400,
            format!(
                "the template image is {} MiB, larger than resources.diskMb {disk_mb}",
                image_bytes.div_ceil(1 << 20)
            ),
        ));
    }
    Ok(MachinePolicy {
        policy,
        template_fs: templated.fs,
    })
}

/// What this host can do for an `allowlist` machine.
enum HostEgress {
    /// It does not sandbox, so a machine has no namespace of its own.
    NoSandbox,
    /// The egress proxy takes no machine now, and why.
    Down(String),
    Up,
}

/// What a host whose proxy runs can do: nothing before it knows its public
/// address, which the deny list must hold.
fn proxy_is_up(address: Status) -> HostEgress {
    match address {
        Status::Unknown => HostEgress::Down(NO_PUBLIC_ADDRESS.into()),
        Status::Known | Status::None => HostEgress::Up,
    }
}

/// Refuses an `allowlist` machine that this host cannot give a network
/// (§7.3).
fn check_egress(policy: &Policy, host: &HostEgress) -> Result<()> {
    if policy.net.egress != Egress::Allowlist {
        return Ok(());
    }
    match host {
        HostEgress::NoSandbox => Err(Error::new(501, "egress needs the Linux sandbox")),
        HostEgress::Down(why) => Err(Error::new(503, why.clone())),
        HostEgress::Up => Ok(()),
    }
}

/// The rules of an `allowlist` machine, as the proxy takes them.
#[cfg(target_os = "linux")]
fn proxy_rules(policy: &Policy) -> Vec<Rule> {
    let rule = |r: &sandpiper_policy::NetRule| Rule {
        host: r.host.clone(),
        port: r.port.unwrap_or(443),
    };
    policy.net.allow.iter().map(rule).collect()
}

/// A VMM that was started, and what its machine keeps of it.
struct Launched {
    child: Child,
    lifeline: io::PipeWriter,
    console: Arc<Mutex<VecDeque<u8>>>,
    cgroup: Option<CgroupGroup>,
    link: Option<Arc<Link>>,
}

/// What one exec runs under (§7.1, §7.2).
#[derive(Debug)]
pub struct ExecPlan {
    /// The machine's policy, narrowed by the exec layer.
    policy: Policy,
    /// What the guest applies, built from `policy` and the levels above it.
    confine: Confine,
}

impl ExecPlan {
    /// The exec's timeout: its resolved `time.execMaxMs`.
    fn timeout(&self) -> Duration {
        Duration::from_millis(self.policy.time.exec_max_ms)
    }
}

/// Resolves an exec layer against its machine's policy (§7.1) and builds
/// the guest's `Confine` from the result. A widening layer, or a `cwd`
/// outside the exec's `fs`, is refused with 400. The `cwd` is compared as a
/// normalised path, like the `fs` prefixes, and a relative one from `/`; the
/// guest gets it as given.
fn resolve_exec(
    template_fs: &Fs,
    machine: &Policy,
    exec: &Layer,
    cwd: Option<&str>,
) -> Result<ExecPlan> {
    let policy = sandpiper_policy::resolve(machine, &[(LayerName::Exec, exec)])
        .map_err(|e| Error::new(400, e.to_string()))?;
    if let Some(cwd) = cwd {
        check_cwd(cwd, &policy.fs)?;
    }
    let confine = Confine {
        // Top first. The template level holds what no workload wrote.
        fs_chain: [template_fs, &machine.fs, &policy.fs]
            .into_iter()
            .map(confine_fs)
            .collect(),
        pids_machine: machine.resources.pids,
        pids_exec: policy.resources.pids,
        // Only when the exec is narrower than its machine (D3): the guest
        // then refuses internet sockets, loopback included.
        no_net: policy.net.egress == Egress::None && machine.net.egress == Egress::Allowlist,
    };
    Ok(ExecPlan { policy, confine })
}

/// Refuses a `cwd` that is not in the view of `fs`: it must be under a
/// `read` or `write` prefix, and not under a `deny` prefix, which wins (§7).
/// The guest starts at `/`, so a relative `cwd` is read from there.
fn check_cwd(cwd: &str, fs: &Fs) -> Result<()> {
    let path = if cwd.is_empty() || cwd.starts_with('/') {
        normalise_path(cwd)
    } else {
        normalise_path(&format!("/{cwd}"))
    };
    let path = path.map_err(|reason| Error::new(400, format!("cwd {reason}")))?;
    if fs.deny.iter().any(|p| under(&path, p)) {
        return Err(Error::new(
            400,
            format!("cwd {cwd:?} is under an fs.deny prefix of the exec's policy"),
        ));
    }
    if !fs.read.iter().chain(&fs.write).any(|p| under(&path, p)) {
        return Err(Error::new(
            400,
            format!("cwd {cwd:?} is not under an fs.read or fs.write prefix of the exec's policy"),
        ));
    }
    Ok(())
}

fn confine_fs(fs: &Fs) -> sandpiper_proto::Fs {
    sandpiper_proto::Fs {
        read: fs.read.clone(),
        write: fs.write.clone(),
        deny: fs.deny.clone(),
    }
}

/// How an exchange ended, short of an error.
enum Ended {
    /// The command exited; the data of its `exec.exited` event.
    Exited(serde_json::Value),
    /// The guest stopped the command at its timeout.
    TimedOut,
    OverQuota,
}

enum Failure {
    /// The relay did not answer at all.
    NoAnswer(io::Error),
    Other(io::Error),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::NoAnswer(e) | Failure::Other(e) => e.fmt(f),
        }
    }
}

/// One output stream of an exec, gathered into pieces and cut at the cap.
struct OutputBuffer {
    kind: &'static str,
    pending: Vec<u8>,
    /// When the oldest pending byte came.
    since: Option<Instant>,
    total: usize,
    cut: bool,
}

impl OutputBuffer {
    fn new(kind: &'static str) -> Self {
        Self {
            kind,
            pending: Vec::new(),
            since: None,
            total: 0,
            cut: false,
        }
    }

    fn push(&mut self, b: &[u8]) {
        let room = DEFAULT_OUTPUT_CAP.saturating_sub(self.total);
        let take = b.len().min(room);
        self.cut |= take < b.len();
        if take > 0 {
            self.pending.extend_from_slice(&b[..take]);
            self.since.get_or_insert_with(Instant::now);
        }
        self.total += take;
    }

    /// A full piece, or output that has waited [`FLUSH_EVERY`].
    fn due(&self) -> bool {
        self.pending.len() >= OUTPUT_PIECE || self.since.is_some_and(|t| t.elapsed() >= FLUSH_EVERY)
    }

    fn take(&mut self) -> Option<Vec<u8>> {
        self.since = None;
        (!self.pending.is_empty()).then(|| std::mem::take(&mut self.pending))
    }
}

/// Read frames on their own thread, so the reader can wait with a timeout
/// without ever stopping mid-frame.
fn read_frames(mut conn: UnixStream) -> mpsc::Receiver<io::Result<Option<Frame>>> {
    let (tx, rx) = mpsc::sync_channel(16);
    thread::spawn(move || {
        loop {
            let f = read_frame(&mut conn);
            let last = !matches!(f, Ok(Some(_)));
            if tx.send(f).is_err() || last {
                return;
            }
        }
    });
    rx
}

#[cfg(target_os = "linux")]
type CgroupGroup = crate::cgroup::Group;
/// Machines get no cgroup off Linux.
#[cfg(not(target_os = "linux"))]
#[derive(Clone)]
struct CgroupGroup;

#[cfg(target_os = "linux")]
fn kill_group(g: &CgroupGroup) {
    let _ = g.kill();
}

/// Remove an emptied cgroup; false if processes are still in it.
#[cfg(target_os = "linux")]
fn remove_group(g: &CgroupGroup) -> bool {
    !g.populated() && g.remove().is_ok()
}

#[cfg(not(target_os = "linux"))]
fn kill_group(_: &CgroupGroup) {}

#[cfg(not(target_os = "linux"))]
fn remove_group(_: &CgroupGroup) -> bool {
    true
}

struct Decrement<'a>(&'a AtomicUsize);

impl Drop for Decrement<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct SetOnDrop(Arc<AtomicBool>);

impl Drop for SetOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Shuts a connection down when its time is up, unless dropped first.
struct Deadline(Arc<AtomicBool>);

impl Deadline {
    fn start(conn: UnixStream, after: Duration) -> Self {
        let done = Arc::new(AtomicBool::new(false));
        let watch = Arc::clone(&done);
        let deadline = Instant::now() + after;
        thread::spawn(move || {
            while !watch.load(Ordering::SeqCst) {
                if Instant::now() >= deadline {
                    let _ = conn.shutdown(Shutdown::Both);
                    return;
                }
                thread::sleep(Duration::from_millis(20));
            }
        });
        Self(done)
    }
}

impl Drop for Deadline {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

struct ShutdownOnDrop(UnixStream);

impl Drop for ShutdownOnDrop {
    fn drop(&mut self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

/// Keep `fd` open across exec in the child, at the same number. Nothing
/// else moves: a `dup2` onto a fixed number could close a descriptor the
/// spawn itself still uses.
pub(crate) fn pass_fd(cmd: &mut Command, fd: i32) {
    use std::os::unix::process::CommandExt;
    // SAFETY: one fcntl call, which is safe between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
}

fn expect_ready(conn: &mut UnixStream) -> io::Result<()> {
    match read_frame(conn)? {
        Some(Frame::Ready { version }) if version == PROTOCOL_VERSION => Ok(()),
        Some(Frame::Ready { version }) => Err(io::Error::other(format!(
            "guest speaks protocol {version}, host {PROTOCOL_VERSION}"
        ))),
        Some(other) => Err(io::Error::other(format!(
            "expected Ready, got {}",
            other.kind()
        ))),
        None => Err(io::Error::other("relay closed before Ready")),
    }
}

/// Keep the last [`CONSOLE_TAIL`] bytes a VMM prints, for failure reports.
fn capture<R: Read + Send + 'static>(mut src: R, tail: &Arc<Mutex<VecDeque<u8>>>) {
    let tail = Arc::clone(tail);
    thread::spawn(move || {
        let mut buf = [0u8; 8192];
        while let Ok(n @ 1..) = src.read(&mut buf) {
            let mut t = tail.lock().expect("console lock");
            t.extend(&buf[..n]);
            let excess = t.len().saturating_sub(CONSOLE_TAIL);
            t.drain(..excess);
        }
    });
}

/// Copy a disk image, sharing blocks with the original where the filesystem
/// allows it (reflink).
fn copy_image(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let src = fs::File::open(from)?;
        let dst = fs::File::create(to)?;
        // SAFETY: FICLONE on two open files; failure falls back to a copy.
        if unsafe { libc::ioctl(dst.as_raw_fd(), libc::FICLONE, src.as_raw_fd()) } == 0 {
            return Ok(());
        }
    }
    fs::copy(from, to).map(drop)
}

/// Network records (§6, §7.3): from the proxy's decisions to the event log.
/// The thread that reads from the proxy only queues them. Each `allowlist`
/// machine has its own queue and recorder thread, so that a slow one does
/// not hold up the others.
#[cfg(target_os = "linux")]
mod record {
    use std::collections::HashMap;
    use std::io;
    use std::net::Ipv4Addr;
    use std::sync::mpsc::{self, TrySendError};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use sandpiper_proxy::control::{Kind, Spent, ToHost};
    use sandpiper_proxy::limits::Budget;
    use sandpiper_proxy::rules::Reason;
    use serde_json::{Map, Value};

    use crate::events::Log;

    /// The most messages that wait for one machine's recorder.
    pub const QUEUE: usize = 2048;
    /// The most decisions that wait for one machine's wall check, which asks
    /// for about 30.
    pub const PROBE_QUEUE: usize = 256;
    /// The wall check retains what it drains. Bound its history as well.
    const MAX_PROBE_DECISIONS: usize = 2 * PROBE_QUEUE;
    /// The most bytes of a host name in an event.
    const MAX_HOST: usize = 253;

    pub const TOO_MANY_DENIED: &str = "policy violation: too many denied connections";
    pub const TOO_MANY_RECORDS: &str = "policy violation: too many network records";
    pub const OVER_QUOTA: &str = "event log quota reached";
    pub const LOG_FAILED: &str = "event log failed";

    /// The machine that records are about.
    pub trait Owner: Send + Sync {
        fn stopping(&self) -> bool;
        /// Count `n` bytes against its log quota; false once over.
        fn charge(&self, n: usize) -> bool;
        /// Stop it as failed. Returns at once: the caller must go on.
        fn stop(&self, reason: &'static str);
        /// Tell the proxy that asked, the process `from`, whether it may
        /// connect for the decision `id`.
        fn answer(&self, from: u64, id: u64, ok: bool);
    }

    /// One decision of the proxy, outside the probe phase.
    pub struct Decision {
        from: u64,
        id: u64,
        allowed: bool,
        kind: Kind,
        host: Option<String>,
        port: Option<u16>,
        address: Option<Ipv4Addr>,
        reason: Option<Reason>,
    }

    enum Item {
        Decision(Decision),
        /// The proxy says that the machine used up a budget.
        Over(Spent),
    }

    /// Where one machine's `net.*` events are written.
    pub struct Records {
        machine: String,
        log: Arc<Log>,
        owner: Box<dyn Owner>,
        /// Held over each append. True once no more may follow.
        sealed: Mutex<bool>,
    }

    struct Route {
        queue: mpsc::SyncSender<Item>,
        records: Arc<Records>,
        /// To the machine's wall check, while there is one.
        probe: Option<(mpsc::SyncSender<ToHost>, usize)>,
        /// Ends when the recorder has written all that was queued.
        done: mpsc::Receiver<()>,
    }

    /// The recorders of all `allowlist` machines.
    #[derive(Default)]
    pub struct Recorders {
        routes: Mutex<HashMap<String, Route>>,
    }

    impl Records {
        /// Append one `net.*` event, within the log quota. True once it is in
        /// the log. A spent quota or a failed append stops the machine.
        pub fn write(&self, kind: &str, data: Value) -> bool {
            self.append(kind, data, false)
        }

        /// [`Self::write`] and [`Self::seal`] in one step: no event can come
        /// between this one and the seal.
        pub fn write_last(&self, kind: &str, data: Value) -> bool {
            self.append(kind, data, true)
        }

        fn append(&self, kind: &str, data: Value, last: bool) -> bool {
            let size = kind.len() + data.to_string().len();
            let why = {
                let mut sealed = self.sealed.lock().expect("records lock");
                if *sealed {
                    return false;
                }
                *sealed = last;
                if !self.owner.charge(size) {
                    OVER_QUOTA
                } else {
                    match self.log.append(&self.machine, kind, data) {
                        Ok(_) => return true,
                        Err(e) => {
                            eprintln!("sandpiperd: machine {}: {e}", self.machine);
                            LOG_FAILED
                        }
                    }
                }
            };
            self.owner.stop(why);
            false
        }

        /// No event follows. Waits for an append in progress.
        pub fn seal(&self) {
            *self.sealed.lock().expect("records lock") = true;
        }

        /// Record one decision, at `now` by the host's own count. True once
        /// its event is in the log.
        fn record(&self, budget: &mut Budget, d: &Decision, now: Instant) -> bool {
            // A denial is recorded even so: it happened.
            if d.allowed && self.owner.stopping() {
                return false;
            }
            // One without a reason counts as a denial all the same.
            let denied = (!d.allowed).then(|| d.reason.unwrap_or(Reason::BadQuery));
            if let Err(spent) = budget.spend(denied, now) {
                self.owner.stop(violation(spent));
                return false;
            }
            let Some((kind, data)) = event(d) else {
                eprintln!(
                    "sandpiperd: machine {}: the egress proxy sent a decision that does not fit its kind",
                    self.machine
                );
                return false;
            };
            self.write(kind, data)
        }
    }

    fn violation(spent: Spent) -> &'static str {
        match spent {
            Spent::Denials => TOO_MANY_DENIED,
            Spent::Records => TOO_MANY_RECORDS,
        }
    }

    /// The event of a decision; `None` if its fields do not fit its kind.
    /// An allowed one is a connection with a name, a port and an address. A
    /// lookup has no port and no address. A field not known is left out,
    /// never `null`.
    fn event(d: &Decision) -> Option<(&'static str, Value)> {
        let mut data = Map::new();
        if let Some(host) = &d.host {
            data.insert("host".into(), host.clone().into());
        }
        if let Some(port) = d.port {
            data.insert("port".into(), port.into());
        }
        if let Some(address) = d.address {
            data.insert("address".into(), address.to_string().into());
        }
        if d.allowed {
            let fits = d.kind == Kind::Connect && data.len() == 3 && d.reason.is_none();
            return fits.then_some(("net.allowed", Value::Object(data)));
        }
        let reason = d.reason?;
        let kind = match d.kind {
            Kind::Name if d.port.is_some() || d.address.is_some() => return None,
            Kind::Name => "name",
            Kind::Connect => "connect",
        };
        data.insert("kind".into(), kind.into());
        data.insert("reason".into(), reason.as_str().into());
        Some(("net.denied", Value::Object(data)))
    }

    impl Recorders {
        /// Start the recorder of `machine`.
        pub fn open(
            &self,
            machine: &str,
            log: Arc<Log>,
            owner: Box<dyn Owner>,
        ) -> io::Result<Arc<Records>> {
            let records = Arc::new(Records {
                machine: machine.to_owned(),
                log,
                owner,
                sealed: Mutex::new(false),
            });
            let (queue, items) = mpsc::sync_channel(QUEUE);
            let (finished, done) = mpsc::channel();
            let writer = Arc::clone(&records);
            thread::Builder::new()
                .name("records".into())
                .spawn(move || {
                    // Dropped when the queue is closed and empty.
                    let _finished: mpsc::Sender<()> = finished;
                    let mut budget = Budget::doubled();
                    for item in items {
                        match item {
                            Item::Over(spent) => writer.owner.stop(violation(spent)),
                            Item::Decision(d) => {
                                let ok = writer.record(&mut budget, &d, Instant::now());
                                if d.allowed {
                                    writer.owner.answer(d.from, d.id, ok);
                                }
                            }
                        }
                    }
                })?;
            let route = Route {
                queue,
                records: Arc::clone(&records),
                probe: None,
                done,
            };
            self.routes
                .lock()
                .expect("routes lock")
                .insert(machine.to_owned(), route);
            Ok(records)
        }

        /// The decisions of the probe phase of `machine` from now on, for its
        /// wall check. The channel ends when the machine stops, and after
        /// more than [`MAX_PROBE_DECISIONS`] decisions in all: the wall check keeps
        /// the ones it reads. `None` if the machine has no recorder.
        pub fn watch_probe(&self, machine: &str) -> Option<mpsc::Receiver<ToHost>> {
            let mut routes = self.routes.lock().expect("routes lock");
            let (probe, decisions) = mpsc::sync_channel(PROBE_QUEUE);
            routes.get_mut(machine)?.probe = Some((probe, MAX_PROBE_DECISIONS));
            Some(decisions)
        }

        fn to_wall_check(&self, machine: &str, decision: ToHost) {
            let mut routes = self.routes.lock().expect("routes lock");
            if let Some(route) = routes.get_mut(machine)
                && let Some((probe, left)) = &mut route.probe
            {
                if *left == 0 || probe.try_send(decision).is_err() {
                    route.probe = None;
                } else {
                    *left -= 1;
                }
            }
        }

        /// A message from the proxy, on the thread that reads from it: this
        /// only queues, and never waits for a machine. Gives the machine and
        /// the id of an allowed decision that cannot be queued: the caller
        /// answers it no.
        pub fn take(&self, from: u64, mut message: ToHost) -> Option<(String, u64)> {
            // Both queues keep a fresh, short string. Truncating in place
            // would keep the full allocation of a control packet.
            if let ToHost::Decision {
                host: Some(host), ..
            } = &mut message
            {
                let mut name = crate::proxy::clean(host, MAX_HOST);
                if name.len() > MAX_HOST {
                    name.truncate(name.floor_char_boundary(MAX_HOST - '…'.len_utf8()));
                    name.push('…');
                }
                *host = name.into_boxed_str().into_string();
            }
            match message {
                // For the wall check, and never an event. The proxy waits for
                // no answer to it.
                ToHost::Decision {
                    probe: true,
                    ref machine,
                    ..
                } => {
                    let machine = machine.clone();
                    self.to_wall_check(&machine, message);
                }
                ToHost::Decision {
                    machine,
                    id,
                    allowed,
                    kind,
                    host,
                    port,
                    address,
                    reason,
                    ..
                } => {
                    let decision = Decision {
                        from,
                        id,
                        allowed,
                        kind,
                        host,
                        port,
                        address,
                        reason,
                    };
                    let queued = self.queue(&machine, Item::Decision(decision));
                    return (!queued && allowed).then_some((machine, id));
                }
                // Through the same queue, so that the decisions before it are
                // recorded first.
                ToHost::OverLimit { machine, budget } => {
                    self.queue(&machine, Item::Over(budget));
                }
                _ => {}
            }
            None
        }

        /// False if `machine` has no queue, or a full one, which also stops
        /// it.
        fn queue(&self, machine: &str, item: Item) -> bool {
            let (sent, records) = {
                let routes = self.routes.lock().expect("routes lock");
                let Some(route) = routes.get(machine) else {
                    return false;
                };
                (route.queue.try_send(item), Arc::clone(&route.records))
            };
            match sent {
                Ok(()) => true,
                Err(TrySendError::Full(_)) => {
                    records.owner.stop(TOO_MANY_RECORDS);
                    false
                }
                Err(TrySendError::Disconnected(_)) => false,
            }
        }

        /// Take no more for `machine`, and wait up to `wait` for its recorder
        /// to write what is queued. Gives where to write the last events,
        /// before [`Records::seal`].
        pub fn close(&self, machine: &str, wait: Duration) -> Option<Arc<Records>> {
            let route = self.routes.lock().expect("routes lock").remove(machine)?;
            drop(route.queue);
            if route.done.recv_timeout(wait) == Err(mpsc::RecvTimeoutError::Timeout) {
                eprintln!("sandpiperd: machine {machine}: not all network records were written");
            }
            Some(route.records)
        }
    }

    #[cfg(test)]
    mod tests {
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::mpsc::{Receiver, Sender};

        use serde_json::json;

        use super::*;

        const SOON: Duration = Duration::from_secs(10);

        /// A machine as the recorder sees it.
        #[derive(Default)]
        struct Fake {
            /// Where its answers go.
            answers: Mutex<Option<Sender<Answered>>>,
            stopping: AtomicBool,
            /// Bytes left of the log quota; `None` for no limit.
            room: Mutex<Option<usize>>,
            /// Each stop: its reason, and how many events the log held then.
            stops: Mutex<Vec<(&'static str, usize)>>,
            /// `charge` waits here, under the lock of the records, so that a
            /// test can block a recorder in the middle of an append.
            gate: Mutex<Option<Receiver<()>>>,
            /// The first `stopping` waits here, outside that lock.
            hold: Mutex<Option<Receiver<()>>>,
            /// How many times `stopping` was asked.
            asked: AtomicUsize,
            /// How many appends have started.
            charges: AtomicUsize,
            seen: Mutex<Option<(Arc<Log>, String)>>,
        }

        impl Owner for Arc<Fake> {
            fn stopping(&self) -> bool {
                self.asked.fetch_add(1, Ordering::SeqCst);
                let hold = self.hold.lock().unwrap().take();
                if let Some(hold) = hold {
                    let _ = hold.recv_timeout(SOON);
                }
                self.stopping.load(Ordering::SeqCst)
            }

            fn charge(&self, n: usize) -> bool {
                self.charges.fetch_add(1, Ordering::SeqCst);
                if let Some(gate) = self.gate.lock().unwrap().as_ref() {
                    let _ = gate.recv_timeout(SOON);
                }
                match self.room.lock().unwrap().as_mut() {
                    None => true,
                    Some(room) if *room >= n => {
                        *room -= n;
                        true
                    }
                    Some(room) => {
                        *room = 0;
                        false
                    }
                }
            }

            fn answer(&self, from: u64, id: u64, ok: bool) {
                let seen = self.seen.lock().unwrap();
                let (log, machine) = seen.as_ref().unwrap();
                let events = log.read(machine, 1, 10_000).map_or(0, |e| e.len());
                if let Some(tx) = self.answers.lock().unwrap().as_ref() {
                    let _ = tx.send((from, machine.clone(), id, ok, events));
                }
            }

            fn stop(&self, reason: &'static str) {
                let seen = self.seen.lock().unwrap();
                let (log, machine) = seen.as_ref().unwrap();
                let events = log.read(machine, 1, 10_000).unwrap().len();
                self.stops.lock().unwrap().push((reason, events));
                // As a real machine: it is stopping from now on.
                self.stopping.store(true, Ordering::SeqCst);
            }
        }

        /// One answer, and the events of its machine that could be read then.
        type Answered = (u64, String, u64, bool, usize);

        struct World {
            dir: PathBuf,
            log: Arc<Log>,
            recorders: Recorders,
            sender: Sender<Answered>,
            answers: Receiver<Answered>,
        }

        impl World {
            fn new() -> World {
                let dir = std::env::temp_dir()
                    .join(format!("sandpiperd-test-{}", crate::ids::random_hex(8)));
                std::fs::create_dir_all(&dir).unwrap();
                let log = Arc::new(Log::open(&dir.join("events.db")).unwrap());
                let (sender, answers) = mpsc::channel();
                World {
                    dir,
                    log,
                    recorders: Recorders::default(),
                    sender,
                    answers,
                }
            }

            /// A message from the proxy, answered as the manager answers it.
            fn take(&self, from: u64, message: ToHost) {
                if let Some((machine, id)) = self.recorders.take(from, message) {
                    let _ = self.sender.send((from, machine, id, false, 0));
                }
            }

            fn open(&self, machine: &str) -> (Arc<Fake>, Arc<Records>) {
                let fake = Arc::new(Fake::default());
                *fake.answers.lock().unwrap() = Some(self.sender.clone());
                *fake.seen.lock().unwrap() = Some((Arc::clone(&self.log), machine.to_owned()));
                let records = self
                    .recorders
                    .open(machine, Arc::clone(&self.log), Box::new(Arc::clone(&fake)))
                    .unwrap();
                (fake, records)
            }

            fn answer(&self) -> Answered {
                self.answers.recv_timeout(SOON).expect("an answer")
            }

            /// Wait for all that is queued, then give the events.
            fn events(&self, machine: &str) -> Vec<(String, Value)> {
                self.recorders.close(machine, SOON);
                self.read(machine)
            }

            fn read(&self, machine: &str) -> Vec<(String, Value)> {
                self.log
                    .read(machine, 1, 10_000)
                    .unwrap()
                    .into_iter()
                    .map(|e| (e.kind, Value::Object(e.data)))
                    .collect()
            }
        }

        impl Drop for World {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }

        /// A connection's host, port and address, or what of them is known.
        type Target<'a> = (Option<&'a str>, Option<u16>, Option<&'a str>);

        fn decision(
            machine: &str,
            id: u64,
            allowed: bool,
            kind: Kind,
            (host, port, address): Target,
            reason: Option<Reason>,
        ) -> ToHost {
            ToHost::Decision {
                machine: machine.into(),
                id,
                probe: false,
                allowed,
                kind,
                host: host.map(str::to_owned),
                port,
                address: address.map(|a| a.parse().unwrap()),
                reason,
                verdict: None,
            }
        }

        fn allowed(machine: &str, id: u64) -> ToHost {
            decision(
                machine,
                id,
                true,
                Kind::Connect,
                (Some("a.example"), Some(443), Some("93.184.216.34")),
                None,
            )
        }

        fn denied(machine: &str, id: u64) -> ToHost {
            decision(
                machine,
                id,
                false,
                Kind::Name,
                (Some("b.example"), None, None),
                Some(Reason::NameNotAllowed),
            )
        }

        fn allowed_event() -> (String, Value) {
            let data = json!({"host": "a.example", "port": 443, "address": "93.184.216.34"});
            ("net.allowed".into(), data)
        }

        fn denied_event() -> (String, Value) {
            let data = json!({"kind": "name", "host": "b.example", "reason": "name-not-allowed"});
            ("net.denied".into(), data)
        }

        fn stops(fake: &Fake) -> Vec<&'static str> {
            fake.stops.lock().unwrap().iter().map(|s| s.0).collect()
        }

        /// Wait until `done` says so.
        fn until(done: impl Fn() -> bool) {
            let deadline = Instant::now() + SOON;
            while !done() {
                assert!(Instant::now() < deadline, "it did not happen");
                thread::sleep(Duration::from_millis(5));
            }
        }

        #[test]
        fn an_allowed_decision_is_answered_once_its_event_can_be_read() {
            let w = World::new();
            w.open("a");
            w.take(7, allowed("a", 1));
            assert_eq!(w.answer(), (7, "a".into(), 1, true, 1));
            assert_eq!(w.events("a"), [allowed_event()]);
        }

        #[test]
        fn a_denial_leaves_out_what_is_unknown_and_gets_no_answer() {
            let w = World::new();
            w.open("a");
            w.take(1, denied("a", 1));
            let literal = decision(
                "a",
                2,
                false,
                Kind::Connect,
                (None, Some(80), Some("10.0.0.1")),
                Some(Reason::LiteralAddress),
            );
            w.take(1, literal);
            let none = decision(
                "a",
                3,
                false,
                Kind::Connect,
                (None, None, None),
                Some(Reason::TooManyConnections),
            );
            w.take(1, none);
            assert_eq!(
                w.events("a"),
                [
                    denied_event(),
                    (
                        "net.denied".into(),
                        json!({"kind": "connect", "port": 80, "address": "10.0.0.1",
                               "reason": "literal-address"}),
                    ),
                    (
                        "net.denied".into(),
                        json!({"kind": "connect", "reason": "too-many-connections"}),
                    ),
                ]
            );
            assert!(w.answers.try_recv().is_err());
        }

        #[test]
        fn a_long_host_is_small_before_it_waits() {
            let w = World::new();
            w.open("a");
            let (tx, rx) = mpsc::sync_channel(1);
            w.recorders
                .routes
                .lock()
                .unwrap()
                .get_mut("a")
                .unwrap()
                .queue = tx;
            let mut message = decision(
                "a",
                1,
                false,
                Kind::Name,
                (Some(&"x".repeat(60 * 1024)), None, None),
                Some(Reason::NameNotAllowed),
            );
            let decisions = w.recorders.watch_probe("a").unwrap();
            w.take(1, message.clone());
            if let ToHost::Decision { probe, .. } = &mut message {
                *probe = true;
            }
            w.take(1, message);
            let Item::Decision(d) = rx.try_recv().unwrap() else {
                panic!("expected a decision")
            };
            let ToHost::Decision { host, .. } = decisions.try_recv().unwrap() else {
                panic!("expected a probe")
            };
            for name in [d.host.unwrap(), host.unwrap()] {
                assert!(name.capacity() <= MAX_HOST, "capacity {}", name.capacity());
                assert_eq!(name, format!("{}…", "x".repeat(MAX_HOST - 3)));
            }
        }

        #[test]
        fn a_hostile_host_name_is_escaped_and_cut() {
            let w = World::new();
            w.open("a");
            let hostile = format!("a\n\t\u{1b}[2J\r\0\u{7f}{}", "x".repeat(1000));
            let message = decision(
                "a",
                1,
                false,
                Kind::Name,
                (Some(&hostile), None, None),
                Some(Reason::NameNotAllowed),
            );
            w.take(1, message);
            let events = w.events("a");
            let host = events[0].1["host"].as_str().unwrap();
            assert!(
                host.starts_with("a\\n\\t\\u{1b}[2J\\r\\u{0}\\u{7f}xxx"),
                "{host}"
            );
            assert!(!host.chars().any(char::is_control), "{host:?}");
            assert!(host.len() <= MAX_HOST + '…'.len_utf8(), "{}", host.len());
        }

        #[test]
        fn a_decision_that_does_not_fit_its_kind_is_not_recorded() {
            let w = World::new();
            w.open("a");
            let host = Some("a.example");
            let address = Some("93.184.216.34");
            let connect = Kind::Connect;
            let denied = Some(Reason::NotTls);
            let all = (host, Some(443), address);
            let bad = [
                decision("a", 1, true, connect, (host, Some(443), None), None),
                decision("a", 2, true, connect, (host, None, address), None),
                decision("a", 3, true, connect, (None, Some(443), address), None),
                decision("a", 4, true, Kind::Name, all, None),
                decision("a", 5, true, connect, all, denied),
                decision("a", 6, false, connect, all, None),
                decision("a", 7, false, Kind::Name, (host, Some(53), None), denied),
                decision("a", 8, false, Kind::Name, (host, None, address), denied),
            ];
            for message in bad {
                w.take(1, message);
            }
            assert_eq!(w.events("a"), []);
            let answers: Vec<(u64, bool)> = w.answers.try_iter().map(|a| (a.2, a.3)).collect();
            assert_eq!(
                answers,
                [(1, false), (2, false), (3, false), (4, false), (5, false)]
            );
        }

        #[test]
        fn draining_the_probe_does_not_let_its_history_grow_forever() {
            let w = World::new();
            w.open("a");
            let decisions = w.recorders.watch_probe("a").unwrap();
            for id in 0..=MAX_PROBE_DECISIONS as u64 {
                let mut message = denied("a", id);
                if let ToHost::Decision { probe, .. } = &mut message {
                    *probe = true;
                }
                w.take(1, message);
                if id < MAX_PROBE_DECISIONS as u64 {
                    decisions.try_recv().unwrap();
                }
            }
            assert_eq!(decisions.try_recv(), Err(mpsc::TryRecvError::Disconnected));
        }

        #[test]
        fn probe_decisions_go_to_the_wall_check_and_never_to_the_log() {
            let w = World::new();
            assert!(w.recorders.watch_probe("a").is_none());
            w.open("a");
            w.open("b");
            let in_probe = |mut message: ToHost| {
                if let ToHost::Decision { probe, .. } = &mut message {
                    *probe = true;
                }
                message
            };
            // Before the check: nobody waits for it.
            w.take(1, in_probe(denied("a", 1)));
            let decisions = w.recorders.watch_probe("a").unwrap();
            w.take(1, in_probe(denied("a", 2)));
            w.take(1, in_probe(allowed("a", 3)));
            w.take(1, in_probe(denied("b", 4)));
            let got: Vec<ToHost> = decisions.try_iter().collect();
            assert_eq!(got, [in_probe(denied("a", 2)), in_probe(allowed("a", 3))]);
            assert!(w.answers.try_recv().is_err());

            // One too many ends the channel, so that the check sees it.
            for id in 0..=PROBE_QUEUE as u64 {
                w.take(1, in_probe(denied("a", id)));
            }
            assert_eq!(decisions.iter().count(), PROBE_QUEUE);
            // So does the end of the machine.
            let decisions = w.recorders.watch_probe("a").unwrap();
            assert_eq!(w.events("a"), []);
            assert_eq!(
                decisions.recv_timeout(SOON),
                Err(mpsc::RecvTimeoutError::Disconnected)
            );
        }

        #[test]
        fn probe_decisions_are_dropped_and_unknown_machines_are_refused() {
            let w = World::new();
            w.open("a");
            let mut message = allowed("a", 1);
            if let ToHost::Decision { probe, .. } = &mut message {
                *probe = true;
            }
            w.take(1, message);
            w.take(3, allowed("gone", 9));
            assert_eq!(w.answer(), (3, "gone".into(), 9, false, 0));
            w.take(3, denied("gone", 10));
            assert_eq!(w.events("a"), []);
            assert_eq!(w.events("gone"), []);
            assert!(w.answers.try_recv().is_err());
            // A closed machine is unknown.
            w.take(3, allowed("a", 2));
            assert_eq!(w.answer(), (3, "a".into(), 2, false, 0));
        }

        #[test]
        fn with_room_for_one_more_event_the_next_is_refused_and_the_machine_stops() {
            let w = World::new();
            let (fake, _records) = w.open("a");
            let (kind, data) = allowed_event();
            *fake.room.lock().unwrap() = Some(kind.len() + data.to_string().len());
            w.take(1, allowed("a", 1));
            w.take(1, allowed("a", 2));
            assert_eq!(w.answer(), (1, "a".into(), 1, true, 1));
            assert_eq!(w.answer(), (1, "a".into(), 2, false, 1));
            assert_eq!(*fake.stops.lock().unwrap(), [(OVER_QUOTA, 1)]);
            assert_eq!(w.events("a"), [allowed_event()]);
        }

        #[test]
        fn a_failed_append_is_refused_and_stops_the_machine() {
            let w = World::new();
            let (fake, _records) = w.open("a");
            // `stop` reads the log, which is about to break.
            let other = Arc::new(Log::open(&w.dir.join("other.db")).unwrap());
            *fake.seen.lock().unwrap() = Some((other, "a".into()));
            rusqlite::Connection::open(w.dir.join("events.db"))
                .unwrap()
                .execute_batch("DROP TABLE events")
                .unwrap();
            w.take(1, allowed("a", 1));
            assert_eq!(w.answer(), (1, "a".into(), 1, false, 0));
            assert_eq!(stops(&fake), [LOG_FAILED]);
        }

        #[test]
        fn a_stopping_machine_is_refused_but_its_denials_are_recorded() {
            let w = World::new();
            let (fake, _records) = w.open("a");
            fake.stopping.store(true, Ordering::SeqCst);
            w.take(1, allowed("a", 1));
            w.take(1, denied("a", 2));
            assert_eq!(w.answer(), (1, "a".into(), 1, false, 0));
            assert_eq!(w.events("a"), [denied_event()]);
        }

        /// One [`Decision`], as the queue holds it.
        fn queued(message: ToHost) -> Decision {
            let ToHost::Decision {
                id,
                allowed,
                kind,
                host,
                port,
                address,
                reason,
                ..
            } = message
            else {
                panic!("not a decision")
            };
            Decision {
                from: 1,
                id,
                allowed,
                kind,
                host,
                port,
                address,
                reason,
            }
        }

        #[test]
        fn the_hosts_own_count_is_twice_the_proxys() {
            let now = Instant::now();
            for (decision, room, reason) in [
                (denied("a", 1), 400, TOO_MANY_DENIED),
                (allowed("a", 1), 2000, TOO_MANY_RECORDS),
            ] {
                let w = World::new();
                let (fake, records) = w.open("a");
                let d = queued(decision);
                let mut budget = Budget::doubled();
                for n in 0..room {
                    assert!(records.record(&mut budget, &d, now), "{n}");
                }
                assert!(stops(&fake).is_empty());
                assert!(!records.record(&mut budget, &d, now));
                assert_eq!(*fake.stops.lock().unwrap(), [(reason, room)]);
                assert_eq!(w.read("a").len(), room);
            }
        }

        #[test]
        fn over_limit_stops_the_machine_after_the_decisions_before_it() {
            for (budget, reason) in [
                (Spent::Denials, TOO_MANY_DENIED),
                (Spent::Records, TOO_MANY_RECORDS),
            ] {
                let w = World::new();
                let (fake, _records) = w.open("a");
                for id in 0..50 {
                    w.take(1, denied("a", id));
                }
                let machine = "a".into();
                w.take(1, ToHost::OverLimit { machine, budget });
                until(|| !stops(&fake).is_empty());
                assert_eq!(*fake.stops.lock().unwrap(), [(reason, 50)]);
            }
        }

        /// Block the recorder of `fake` in the append of its first event.
        fn block(w: &World, fake: &Arc<Fake>, machine: &str) -> Sender<()> {
            let (release, gate) = mpsc::channel();
            *fake.gate.lock().unwrap() = Some(gate);
            w.take(1, allowed(machine, 0));
            until(|| fake.charges.load(Ordering::SeqCst) == 1);
            release
        }

        #[test]
        fn a_blocked_machine_does_not_hold_up_another() {
            let w = World::new();
            let (a, _) = w.open("a");
            w.open("b");
            let release = block(&w, &a, "a");
            w.take(1, allowed("a", 1));
            w.take(1, allowed("b", 2));
            assert_eq!(w.answer(), (1, "b".into(), 2, true, 1));
            drop(release);
            assert_eq!(w.answer(), (1, "a".into(), 0, true, 1));
            w.events("a");
        }

        #[test]
        fn a_full_queue_refuses_and_stops_the_machine() {
            let w = World::new();
            let (a, _) = w.open("a");
            let release = block(&w, &a, "a");
            for id in 0..QUEUE as u64 {
                w.take(1, denied("a", id + 1));
            }
            assert!(stops(&a).is_empty());
            assert!(w.answers.try_recv().is_err());
            // A denial that does not fit gets no answer, but stops it too.
            w.take(1, denied("a", 5000));
            assert_eq!(stops(&a), [TOO_MANY_RECORDS]);
            assert!(w.answers.try_recv().is_err());
            w.take(1, allowed("a", 5001));
            let (_, _, id, ok, _) = w.answer();
            assert_eq!((id, ok), (5001, false));
            drop(release);
            w.events("a");
        }

        #[test]
        fn nothing_is_written_after_the_seal() {
            let w = World::new();
            let (a, _) = w.open("a");
            let (release, hold) = mpsc::channel();
            *a.hold.lock().unwrap() = Some(hold);
            w.take(1, allowed("a", 1));
            until(|| a.asked.load(Ordering::SeqCst) == 1);
            w.take(1, denied("a", 2));
            w.take(1, allowed("a", 3));
            // The recorder does not finish in time.
            let start = Instant::now();
            let records = w.recorders.close("a", Duration::from_millis(100)).unwrap();
            assert!(start.elapsed() >= Duration::from_millis(100));
            records.seal();
            drop(release);
            assert_eq!(w.answer(), (1, "a".into(), 1, false, 0));
            assert_eq!(w.answer(), (1, "a".into(), 3, false, 0));
            assert!(!records.write("net.dropped", json!({"udp": 1})));
            assert_eq!(w.read("a"), []);
            // A late event is not a reason to stop the machine.
            assert!(stops(&a).is_empty());
        }

        #[test]
        fn no_record_follows_the_last_one() {
            let w = World::new();
            let (a, records) = w.open("a");
            assert!(records.write_last("net.down", json!({"reason": "r"})));
            assert!(!records.write("net.dropped", json!({"udp": 1})));
            assert_eq!(w.read("a"), [("net.down".into(), json!({"reason": "r"}))]);
            assert!(stops(&a).is_empty());
        }

        #[test]
        fn the_seal_waits_for_an_append_in_progress() {
            let w = World::new();
            let (a, records) = w.open("a");
            let release = block(&w, &a, "a");
            thread::scope(|s| {
                let sealing = s.spawn(|| records.seal());
                thread::sleep(Duration::from_millis(100));
                assert!(!sealing.is_finished(), "the seal did not wait");
                drop(release);
            });
            assert_eq!(w.events("a"), [allowed_event()]);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_table_counts_as_changed_at_once_or_after_two_failed_reads() {
        let failed = AtomicBool::new(false);
        let unread = || Err(io::Error::other("nft failed"));
        let look = |seen: io::Result<bool>| counts_as_changed(&seen, &failed);
        // Other rules count at once.
        assert!(!look(Ok(true)));
        assert!(look(Ok(false)));
        // One failed read does not, and a good one forgets it.
        assert!(!look(unread()));
        assert!(!look(Ok(true)));
        assert!(!look(unread()));
        // The second in a row does.
        assert!(look(unread()));
    }

    #[cfg(target_os = "linux")]
    use sandpiper_proxy::control::{Kind, Spent, ToHost};
    #[cfg(target_os = "linux")]
    use sandpiper_proxy::rules::Reason;
    use serde_json::Value;

    use super::*;

    const MIB: u64 = 1 << 20;

    /// A pool with no network and no secrets, as a host gives with no
    /// `--pool-policy`.
    fn pool() -> Policy {
        Policy::parse(
            &json!({
                "fs": { "read": ["/"], "write": ["/tmp", "/work"], "deny": [] },
                "net": { "egress": "none", "allow": [], "expose": false },
                "secrets": [],
                "resources": { "cpus": 2, "memoryMb": 1024, "diskMb": 4096, "pids": 1024 },
                "time": { "idleMs": 900000, "maxMs": 14400000, "execMaxMs": 3600000 }
            })
            .to_string(),
        )
        .unwrap()
    }

    fn layer(v: Value) -> Layer {
        Layer::parse(&v.to_string()).unwrap()
    }

    fn refused<T: std::fmt::Debug>(r: Result<T>, status: u16) -> String {
        let e = r.expect_err("should be refused");
        assert_eq!(e.status, status, "{}", e.message);
        e.message
    }

    /// No policy in the create gives the pool policy, which keeps M1
    /// behaviour.
    #[test]
    fn no_layers_give_the_pool() {
        let p = resolve_policy(&pool(), &Layer::default(), &Layer::default(), 256 * MIB).unwrap();
        assert_eq!(p.policy, pool());
        assert_eq!(p.template_fs, pool().fs);
    }

    #[test]
    fn the_template_and_machine_layers_narrow_the_pool() {
        let template = layer(json!({ "fs": { "write": ["/work"] }, "resources": { "cpus": 1 } }));
        let machine =
            layer(json!({ "resources": { "memoryMb": 256 }, "time": { "idleMs": 1500 } }));
        let p = resolve_policy(&pool(), &template, &machine, 256 * MIB).unwrap();
        let mut want = pool();
        want.fs.write = vec!["/work".into()];
        want.resources.cpus = 1;
        assert_eq!(p.template_fs, want.fs);
        want.resources.memory_mb = 256;
        want.time.idle_ms = 1500;
        assert_eq!(p.policy, want);
    }

    #[test]
    fn a_widening_layer_is_refused_with_400_naming_the_layer() {
        let machine = layer(json!({ "time": { "maxMs": 999999999 } }));
        let e = refused(
            resolve_policy(&pool(), &Layer::default(), &machine, 256 * MIB),
            400,
        );
        assert!(e.starts_with("machine layer widens time.maxMs: "), "{e}");
        let template = layer(json!({ "resources": { "cpus": 3 } }));
        let e = refused(
            resolve_policy(&pool(), &template, &Layer::default(), 256 * MIB),
            400,
        );
        assert!(
            e.starts_with("template layer widens resources.cpus: "),
            "{e}"
        );
    }

    /// A pool that lets a machine reach two destinations.
    fn open_pool() -> Policy {
        let mut pool = pool();
        pool.net = serde_json::from_value(json!({
            "egress": "allowlist",
            "allow": [{ "host": "example.com" }, { "host": "*.example.org", "port": 8443 }],
            "expose": false
        }))
        .unwrap();
        pool
    }

    fn on_open_pool(machine: Value) -> Result<MachinePolicy> {
        resolve_policy(&open_pool(), &Layer::default(), &layer(machine), 256 * MIB)
    }

    #[test]
    fn an_allowlist_resolves() {
        let m = on_open_pool(json!({})).unwrap();
        assert_eq!(m.policy.net.egress, Egress::Allowlist);
        // The port is filled in at resolve time.
        let allow: Vec<_> = m
            .policy
            .net
            .allow
            .iter()
            .map(|r| (&*r.host, r.port))
            .collect();
        assert_eq!(
            allow,
            [("example.com", Some(443)), ("*.example.org", Some(8443))]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_proxy_gets_each_rule_with_its_port() {
        let m = on_open_pool(json!({})).unwrap();
        let rule = |host: &str, port| Rule {
            host: host.into(),
            port,
        };
        assert_eq!(
            proxy_rules(&m.policy),
            [rule("example.com", 443), rule("*.example.org", 8443)]
        );
    }

    /// The proxy cannot see into TLS before part 3 (D7).
    #[test]
    fn an_allowlist_with_methods_or_a_path_prefix_is_refused_with_501() {
        for extra in [
            json!({ "methods": ["GET"] }),
            json!({ "pathPrefix": "/v1" }),
        ] {
            let mut rule = json!({ "host": "example.com" });
            rule.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let machine = json!({ "net": { "allow": [rule] } });
            let e = refused(on_open_pool(machine), 501);
            assert_eq!(e, "rules with methods or pathPrefix arrive in M2 part 3");
        }
        // The pool may hold such a rule for a machine with no network.
        let mut pool = open_pool();
        pool.net.allow[0].methods = Some(vec!["GET".into()]);
        let machine = layer(json!({ "net": { "egress": "none" } }));
        assert!(resolve_policy(&pool, &Layer::default(), &machine, 256 * MIB).is_ok());
    }

    #[test]
    fn an_allowlist_needs_the_sandbox_and_a_live_proxy() {
        let open = on_open_pool(json!({})).unwrap().policy;
        let e = refused(check_egress(&open, &HostEgress::NoSandbox), 501);
        assert_eq!(e, "egress needs the Linux sandbox");
        let down = HostEgress::Down("the egress proxy is restarting".into());
        let e = refused(check_egress(&open, &down), 503);
        assert_eq!(e, "the egress proxy is restarting");
        assert!(check_egress(&open, &HostEgress::Up).is_ok());
        let shut = on_open_pool(json!({ "net": { "egress": "none" } }))
            .unwrap()
            .policy;
        for host in [HostEgress::NoSandbox, down, HostEgress::Up] {
            assert!(check_egress(&shut, &host).is_ok());
        }
    }

    #[test]
    fn an_allowlist_is_denied_until_the_public_address_is_known() {
        let open = on_open_pool(json!({})).unwrap().policy;
        let e = refused(check_egress(&open, &proxy_is_up(Status::Unknown)), 503);
        assert_eq!(
            e,
            "the host's public address is not known yet; see --public-address"
        );
        for known in [Status::Known, Status::None] {
            assert!(
                check_egress(&open, &proxy_is_up(known)).is_ok(),
                "{known:?}"
            );
        }
    }

    #[test]
    fn health_tells_whether_the_public_address_is_known_for_a_deny_list() {
        let open = Host::new(open_pool());
        assert_eq!(
            open.mgr.health(),
            json!({ "ok": true, "egress": { "publicAddress": "unknown" } })
        );
        // Whether, never which.
        open.mgr.public_address(Some("8.8.8.8".parse().unwrap()));
        assert_eq!(
            open.mgr.health()["egress"],
            json!({ "publicAddress": "known" })
        );
        let shut = Host::new(pool());
        assert_eq!(shut.mgr.health(), json!({ "ok": true }));
    }

    #[test]
    fn a_secret_is_refused_with_501() {
        let mut pool = pool();
        pool.secrets = vec!["g1".into()];
        let machine = layer(json!({ "secrets": ["g1"] }));
        let e = refused(
            resolve_policy(&pool, &Layer::default(), &machine, 256 * MIB),
            501,
        );
        assert_eq!(e, "secret grants arrive in M3");
        let machine = layer(json!({ "secrets": [] }));
        assert!(resolve_policy(&pool, &Layer::default(), &machine, 256 * MIB).is_ok());
    }

    #[test]
    fn an_image_larger_than_disk_mb_is_refused_with_400() {
        let machine = layer(json!({ "resources": { "diskMb": 256 } }));
        assert!(resolve_policy(&pool(), &Layer::default(), &machine, 256 * MIB).is_ok());
        let e = refused(
            resolve_policy(&pool(), &Layer::default(), &machine, 300 * MIB),
            400,
        );
        assert!(e.contains("300 MiB") && e.contains("diskMb 256"), "{e}");
        let e = refused(
            resolve_policy(&pool(), &Layer::default(), &machine, 256 * MIB + 1),
            400,
        );
        assert!(e.contains("257 MiB"), "{e}");
    }

    /// A machine made on the pool from a template layer and a machine layer.
    fn machine(template: Value, machine: Value) -> MachinePolicy {
        resolve_policy(&pool(), &layer(template), &layer(machine), 256 * MIB).unwrap()
    }

    fn exec_plan(m: &MachinePolicy, exec: Value, cwd: Option<&str>) -> Result<ExecPlan> {
        resolve_exec(&m.template_fs, &m.policy, &layer(exec), cwd)
    }

    fn fs(read: &[&str], write: &[&str], deny: &[&str]) -> sandpiper_proto::Fs {
        let list = |l: &[&str]| l.iter().map(|p| p.to_string()).collect();
        sandpiper_proto::Fs {
            read: list(read),
            write: list(write),
            deny: list(deny),
        }
    }

    #[test]
    fn a_good_exec_layer_gives_the_expected_confine() {
        let m = machine(
            json!({ "fs": { "deny": ["/etc/shadow"] } }),
            json!({ "fs": { "write": ["/work"] }, "resources": { "pids": 256 } }),
        );
        let exec = json!({
            "fs": { "read": ["/usr", "/work"], "write": ["/work/out"] },
            "resources": { "pids": 64 },
            "time": { "execMaxMs": 500 }
        });
        let plan = exec_plan(&m, exec, Some("/work/out")).unwrap();
        assert_eq!(
            plan.confine,
            Confine {
                // Top first: pool and template, then machine, then exec.
                fs_chain: vec![
                    fs(&["/"], &["/tmp", "/work"], &["/etc/shadow"]),
                    fs(&["/"], &["/work"], &["/etc/shadow"]),
                    fs(&["/usr", "/work"], &["/work/out"], &["/etc/shadow"]),
                ],
                pids_machine: 256,
                pids_exec: 64,
                no_net: false,
            }
        );
        assert_eq!(plan.timeout(), Duration::from_millis(500));
    }

    /// An exec with no layer runs under the machine's policy, which with no
    /// layers at all keeps what an M1 exec could do.
    #[test]
    fn no_exec_layer_gives_the_machine_policy() {
        let plan = exec_plan(&machine(json!({}), json!({})), json!({}), None).unwrap();
        assert_eq!(
            plan.confine.fs_chain,
            vec![fs(&["/"], &["/tmp", "/work"], &[]); 3]
        );
        assert_eq!(plan.confine.pids_machine, 1024);
        assert_eq!(plan.confine.pids_exec, 1024);
        assert!(!plan.confine.no_net);
        assert_eq!(plan.timeout(), Duration::from_millis(3600000));
    }

    #[test]
    fn a_widening_exec_layer_is_refused_with_400_naming_the_layer() {
        let m = machine(json!({}), json!({ "fs": { "write": ["/work"] } }));
        for (exec, field) in [
            (json!({ "fs": { "write": ["/tmp"] } }), "fs.write[0]"),
            (json!({ "resources": { "pids": 2048 } }), "resources.pids"),
            (
                json!({ "time": { "execMaxMs": 3600001 } }),
                "time.execMaxMs",
            ),
        ] {
            let e = refused(exec_plan(&m, exec, None), 400);
            assert!(
                e.starts_with(&format!("exec layer widens {field}: ")),
                "{e}"
            );
        }
    }

    #[test]
    fn a_cwd_with_a_dot_dot_component_is_refused_with_400() {
        let m = machine(json!({}), json!({}));
        let exec = json!({ "fs": { "read": ["/usr"], "write": ["/work"] } });
        for cwd in ["/work/../etc", "/usr/..", "/work/a/.."] {
            let e = refused(exec_plan(&m, exec.clone(), Some(cwd)), 400);
            assert!(e.starts_with("cwd holds a `..` component"), "{e}");
            assert!(e.contains(&format!("{cwd:?}")), "{e}");
        }
    }

    #[test]
    fn an_odd_spelling_of_a_listed_cwd_is_accepted() {
        let m = machine(json!({}), json!({}));
        let exec = json!({ "fs": { "read": ["/work"], "write": [] } });
        for cwd in ["//work", "/./work", "/work/", "/work//a/./b"] {
            assert!(exec_plan(&m, exec.clone(), Some(cwd)).is_ok(), "{cwd}");
        }
    }

    /// The guest starts at `/`, so the check reads a relative `cwd` from
    /// there too.
    #[test]
    fn a_relative_cwd_is_checked_as_if_it_started_at_the_root() {
        let m = machine(json!({}), json!({}));
        for cwd in ["tmp", "./tmp", "tmp//a/./b"] {
            assert!(exec_plan(&m, json!({}), Some(cwd)).is_ok(), "{cwd}");
        }
        // A narrowed `fs`, or a `deny`, that leaves `/tmp` out.
        for exec in [
            json!({ "fs": { "read": ["/usr"], "write": ["/work"] } }),
            json!({ "fs": { "deny": ["/tmp"] } }),
        ] {
            let e = refused(exec_plan(&m, exec, Some("tmp")), 400);
            assert!(e.contains(r#"cwd "tmp" is "#), "{e}");
        }
    }

    #[test]
    fn an_empty_or_dot_dot_relative_cwd_is_refused_with_400() {
        let m = machine(json!({}), json!({}));
        let e = refused(exec_plan(&m, json!({}), Some("")), 400);
        assert!(e.starts_with("cwd must be an absolute path"), "{e}");
        for cwd in ["..", "tmp/..", "../etc"] {
            let e = refused(exec_plan(&m, json!({}), Some(cwd)), 400);
            assert!(e.starts_with("cwd holds a `..` component"), "{e}");
        }
    }

    #[test]
    fn a_cwd_the_exec_denies_is_refused_with_400() {
        let m = machine(json!({}), json!({}));
        let exec = json!({ "fs": { "deny": ["/work"] } });
        for cwd in ["/work", "/work/a", "//work/./a"] {
            let e = refused(exec_plan(&m, exec.clone(), Some(cwd)), 400);
            assert!(e.contains(&format!("cwd {cwd:?}")), "{e}");
            assert!(e.contains("fs.deny"), "{e}");
        }
        // By whole segments: `/workshop` is not under `/work`.
        for cwd in ["/", "/workshop", "/tmp"] {
            assert!(exec_plan(&m, exec.clone(), Some(cwd)).is_ok(), "{cwd}");
        }
        // The machine's `deny` holds for an exec with no layer.
        let m = machine(json!({}), json!({ "fs": { "deny": ["/work"] } }));
        refused(exec_plan(&m, json!({}), Some("/work")), 400);
    }

    #[test]
    fn a_cwd_outside_the_exec_view_is_refused_with_400() {
        let m = machine(json!({}), json!({}));
        let exec = json!({ "fs": { "read": ["/usr"], "write": ["/work"] } });
        assert!(exec_plan(&m, exec.clone(), None).is_ok());
        for cwd in ["/usr", "/usr/lib", "/work", "/work/a/b"] {
            assert!(exec_plan(&m, exec.clone(), Some(cwd)).is_ok(), "{cwd}");
        }
        for cwd in ["/", "/tmp", "/workshop", "/etc"] {
            let e = refused(exec_plan(&m, exec.clone(), Some(cwd)), 400);
            assert!(e.contains(&format!("cwd {cwd:?}")), "{e}");
        }
    }

    /// `no_net` is set only when the exec narrows egress below the
    /// machine's (D3), so loopback keeps working otherwise.
    #[test]
    fn no_net_is_set_only_when_the_exec_narrows_egress() {
        let m = machine(json!({}), json!({}));
        let plan = exec_plan(&m, json!({ "net": { "egress": "none" } }), None).unwrap();
        assert!(!plan.confine.no_net, "none on a none machine");
        // An allowlist machine.
        let mut allowlist = m.policy.clone();
        allowlist.net.egress = Egress::Allowlist;
        let no_net = |exec: Value| {
            resolve_exec(&m.template_fs, &allowlist, &layer(exec), None)
                .unwrap()
                .confine
                .no_net
        };
        assert!(!no_net(json!({})));
        assert!(!no_net(json!({ "net": { "egress": "allowlist" } })));
        assert!(no_net(json!({ "net": { "egress": "none" } })));
    }

    #[test]
    fn output_buffer_cuts_at_the_cap_and_fills_pieces() {
        let mut b = OutputBuffer::new("exec.stdout");
        b.push(&vec![0; OUTPUT_PIECE - 1]);
        assert!(!b.due());
        b.push(&[1]);
        assert!(b.due());
        assert_eq!(b.take().unwrap().len(), OUTPUT_PIECE);
        assert!(b.take().is_none());
        b.push(&[1]);
        assert!(!b.due());
        thread::sleep(FLUSH_EVERY);
        assert!(b.due(), "a small piece is due once it has waited");
        b.take();
        b.push(&vec![0; DEFAULT_OUTPUT_CAP]);
        assert!(b.cut);
        assert_eq!(b.total, DEFAULT_OUTPUT_CAP);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dropped_reports_only_the_new_packets() {
        let before = Counters {
            udp: 2,
            icmp: 1,
            ..Counters::default()
        };
        assert_eq!(dropped(before, before), None);
        let now = Counters {
            udp: 5,
            icmp: 1,
            ipv6: 9,
            connections: 4,
            other: 1,
        };
        assert_eq!(
            dropped(before, now),
            Some(json!({"udp": 3, "icmp": 0, "ipv6": 9, "connections": 4, "other": 1}))
        );
    }

    #[test]
    fn request_size_counts_everything() {
        let a = ExecArgs {
            cmd: vec!["ab".into(), "c".into()],
            env: vec![("K".into(), "vv".into())],
            cwd: Some("/w".into()),
            stdin: vec![0; 100],
            policy: Layer::default(),
        };
        assert_eq!(a.request_size(), r#"[["ab","c"],[["K","vv"]],"/w"]"#.len());
        let many = ExecArgs {
            cmd: vec![String::new(); 1000],
            ..a
        };
        assert!(many.request_size() > 2000);
    }

    /// A host agent with no sandbox, on a state directory of its own.
    struct Host {
        dir: PathBuf,
        log: Arc<Log>,
        mgr: Arc<Manager>,
    }

    impl Host {
        fn new(pool: Policy) -> Host {
            let dir =
                std::env::temp_dir().join(format!("sandpiperd-test-{}", crate::ids::random_hex(8)));
            fs::create_dir_all(&dir).unwrap();
            let log = Arc::new(Log::open(&dir.join("events.db")).unwrap());
            let cfg = Config {
                state: dir.clone(),
                vmm: "/nonexistent".into(),
                sandbox: false,
                max_machines: 4,
                pool,
                resolver: None,
                proxy: "/nonexistent".into(),
                egress: deny::Settings::default(),
            };
            let mgr = Manager::start(cfg, Arc::clone(&log)).unwrap();
            Host { dir, log, mgr }
        }

        #[cfg(target_os = "linux")]
        /// A running machine with `cat` in the place of its VMM, which ends
        /// with its lifeline as a VMM does.
        fn machine(&self, id: &str) -> Arc<Machine> {
            self.log.append(id, "machine.created", json!({})).unwrap();
            let (lifeline_r, lifeline) = io::pipe().unwrap();
            let child = Command::new("cat")
                .stdin(lifeline_r)
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let machine = Arc::new(Machine {
                id: id.into(),
                template: "base".into(),
                slot: self.mgr.alloc_slot().unwrap(),
                uid: None,
                dir: self.dir.join("machines").join(id),
                created: Instant::now(),
                created_ms: now_ms(),
                policy: pool(),
                template_fs: pool().fs,
                child: Mutex::new(child),
                lifeline: Mutex::new(Some(lifeline)),
                cgroup: None,
                state: Mutex::new(State::Running),
                reason: Mutex::new(None),
                last_active: Mutex::new(Instant::now()),
                busy: AtomicBool::new(false),
                active: Mutex::new(None),
                execs: AtomicU64::new(0),
                logged: AtomicU64::new(0),
                console: Arc::default(),
                link: Mutex::new(None),
            });
            self.mgr.keep_records(&machine).unwrap();
            self.mgr
                .machines
                .lock()
                .unwrap()
                .insert(id.into(), Arc::clone(&machine));
            machine
        }

        #[cfg(target_os = "linux")]
        fn events(&self, id: &str) -> Vec<(String, Value)> {
            self.log
                .read(id, 1, 10_000)
                .unwrap()
                .into_iter()
                .map(|e| (e.kind, Value::Object(e.data)))
                .collect()
        }
    }

    impl Drop for Host {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn a_create_the_host_cannot_give_egress_leaves_nothing() {
        let host = Host::new(open_pool());
        fs::write(host.dir.join("templates/base.img"), "image").unwrap();
        let request = CreateRequest {
            template: "base".into(),
            policy: Layer::default(),
            metadata: None,
        };
        let e = refused(host.mgr.create(request), 501);
        assert_eq!(e, "egress needs the Linux sandbox");
        assert!(host.log.unfinished().unwrap().is_empty());
        assert!(host.mgr.slots.lock().unwrap().is_empty());
    }

    #[cfg(target_os = "linux")]
    fn denial(machine: &str, id: u64) -> ToHost {
        ToHost::Decision {
            machine: machine.into(),
            id,
            probe: false,
            allowed: false,
            kind: Kind::Name,
            host: Some("a.example".into()),
            port: None,
            address: None,
            reason: Some(Reason::NameNotAllowed),
            verdict: None,
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn no_event_follows_machine_destroyed() {
        let host = Host::new(pool());
        host.machine("m1");
        for id in 0..100 {
            host.mgr.records.take(1, denial("m1", id));
        }
        thread::scope(|s| {
            // Decisions that still come while the machine goes.
            s.spawn(|| {
                for id in 100..300 {
                    host.mgr.records.take(1, denial("m1", id));
                }
            });
            host.mgr.destroy("m1").unwrap();
        });
        host.mgr.records.take(1, denial("m1", 300));
        thread::sleep(Duration::from_millis(100));
        let events = host.events("m1");
        let (last, records) = events.split_last().unwrap();
        assert_eq!(last.0, "machine.destroyed");
        let denials = records.iter().filter(|e| e.0 == "net.denied").count();
        assert!((100..=300).contains(&denials), "{denials}");
        assert_eq!(records.len(), 1 + denials);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_spent_budget_stops_the_machine_as_a_policy_violation() {
        for (budget, reason) in [
            (Spent::Denials, record::TOO_MANY_DENIED),
            (Spent::Records, record::TOO_MANY_RECORDS),
        ] {
            let host = Host::new(pool());
            let machine = host.machine("m1");
            host.mgr.records.take(1, denial("m1", 1));
            let over = ToHost::OverLimit {
                machine: "m1".into(),
                budget,
            };
            host.mgr.records.take(1, over);
            assert!(host.mgr.wait_empty(Duration::from_secs(10)));
            assert_eq!(machine.state(), State::Stopping);
            let data = json!({ "reason": reason });
            let kinds: Vec<_> = host.events("m1").split_off(1);
            assert_eq!(kinds[0].0, "net.denied");
            assert_eq!(
                kinds[1..],
                [
                    ("machine.failed".to_owned(), data.clone()),
                    ("machine.destroyed".to_owned(), data),
                ]
            );
        }
    }
}
