//! The egress proxy process (DESIGN.md §4.2, §7.3), Linux only. The host
//! agent starts it, hands it each machine's sockets, and starts it again when
//! it dies. They talk over the control channel of
//! [`sandpiper_proxy::control`].
//!
//! The proxy parses what guests send, so the host agent does not trust it. A
//! message the host cannot read, or too many about machines it does not
//! serve, ends that process.

use std::collections::HashMap;
use std::io::{self, Read};
use std::net::{SocketAddrV4, TcpListener, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use sandpiper_proxy::addr::Cidr;
use sandpiper_proxy::control::{Channel, Lookup, MAX_MESSAGE, Rule, ToHost, ToProxy};

use crate::cgroup::Group;
use crate::machines::pass_fd;
use crate::netns::Net;

/// How long the proxy's answers and restarts may take.
#[derive(Clone, Copy)]
struct Timing {
    /// For `ready`, from the start of the process.
    ready: Duration,
    /// For `added`.
    added: Duration,
    /// For `removed`.
    removed: Duration,
    /// The wait before a restart, which doubles each time up to `longest`.
    first: Duration,
    longest: Duration,
    /// A process that lived this long puts the wait back to `first`.
    stable: Duration,
    /// How long one send may block before the process counts as stuck.
    send: Duration,
}

const TIMING: Timing = Timing {
    ready: Duration::from_secs(5),
    added: Duration::from_secs(5),
    removed: Duration::from_secs(2),
    first: Duration::from_secs(1),
    longest: Duration::from_secs(30),
    stable: Duration::from_secs(60),
    send: Duration::from_secs(5),
};

/// How long a process gets to exit by itself once its channel is closed,
/// before it is killed.
const EXIT_GRACE: Duration = Duration::from_millis(500);
/// This many messages about machines the proxy does not serve end it.
const MAX_STRAY: u32 = 1000;
/// The most bytes of one line of the proxy's output in the log.
const MAX_LOG_LINE: usize = 4096;
/// Even "0.0.0.0/0" takes 12 bytes with quotes and a separator.
const MAX_DENY_ENTRIES: usize = MAX_MESSAGE / 12;

/// Keep proxy text on one line, including the whitespace sanitize allows.
pub(crate) fn clean(text: &str, limit: usize) -> String {
    crate::sanitize(&text.replace('\n', "\\n").replace('\t', "\\t"), limit)
}

pub struct Config {
    pub max_machines: usize,
    /// The `sandpiper-proxy` binary.
    pub binary: PathBuf,
    /// The upstream resolver (D24).
    pub resolver: SocketAddrV4,
    /// The deny list until [`Proxy::set_deny`] replaces it.
    pub deny: Vec<Cidr>,
    /// How the proxy learns the host's public address (D18); `None` if the
    /// host agent needs no lookup.
    pub public_address: Option<Lookup>,
    /// The proxy's own cgroup.
    pub cgroup: Group,
}

/// One message from the proxy, for the host agent: a decision, a spent
/// budget or the public address, about a machine the proxy serves. The rest
/// stays here; an allowed decision about any other machine is answered no.
pub struct Message {
    /// The proxy process that sent it. [`Proxy::recorded`] takes it, so that
    /// an answer never goes to a later process.
    pub from: u64,
    pub body: ToHost,
}

/// A started proxy process, or a test's stand-in.
struct Launched {
    channel: Channel,
    /// `None` for a stand-in, which has no process.
    process: Option<Process>,
}

struct Process {
    child: Child,
    cgroup: Option<Group>,
    /// The threads that copy its output into the log.
    output: [JoinHandle<()>; 2],
}

/// The egress proxy of this host. Dropping it stops the process.
pub struct Proxy {
    shared: Arc<Shared>,
    /// The thread that starts, watches and restarts the process. It spawns
    /// it too, so it lives as long as the process does: the proxy's death
    /// signal follows the thread.
    supervisor: Mutex<Option<JoinHandle<()>>>,
    cgroup: Option<Group>,
    timing: Timing,
}

struct Shared {
    state: Mutex<State>,
    /// Signalled when an answer comes, a process ends or the host stops.
    changed: Condvar,
}

struct State {
    /// The running process; `None` while there is none.
    live: Option<Live>,
    max_machines: usize,
    /// Counts the processes that went live.
    epoch: u64,
    /// Why there is no process.
    down: &'static str,
    /// The newest deny list.
    deny: Vec<Cidr>,
    machines: HashMap<String, Served>,
    /// The host agent is stopping: no new process.
    stopping: bool,
}

struct Live {
    channel: Arc<Channel>,
    /// To the thread that writes, so that no caller waits on the proxy, and
    /// the reader never does.
    out: mpsc::SyncSender<Outgoing>,
    pending: Arc<Pending>,
}

/// Count the large payloads separately, including the one being sent.
/// The send timeout starts anew for each packet.
struct Pending {
    adds: AtomicUsize,
    max_adds: usize,
    lists: AtomicUsize,
}

impl Pending {
    fn reserve(&self, message: &ToProxy) -> bool {
        match message {
            ToProxy::Add { .. } => self.adds.fetch_add(1, Ordering::Relaxed) < self.max_adds,
            // Two reports in five seconds, an interface refresh, catch-up
            // and the API listen address.
            ToProxy::Deny { deny } => {
                deny.len() <= MAX_DENY_ENTRIES && self.lists.fetch_add(1, Ordering::Relaxed) < 5
            }
            _ => true,
        }
    }

    fn sent(&self, message: &ToProxy) {
        let count = match message {
            ToProxy::Add { .. } => &self.adds,
            ToProxy::Deny { .. } => &self.lists,
            _ => return,
        };
        count.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A message, and the descriptors that go with it.
type Outgoing = (ToProxy, Vec<OwnedFd>);

/// What a new process needs to serve a machine again.
struct Served {
    rules: Vec<Rule>,
    tcp: TcpListener,
    udp: UdpSocket,
    /// In the probe phase of its wall check.
    probe: bool,
    /// The proxy answered `added`.
    added: bool,
    /// The host asked to remove it.
    removing: bool,
}

impl Served {
    fn add(&self, machine: &str, probe: bool) -> io::Result<Outgoing> {
        let sockets = vec![self.tcp.try_clone()?.into(), self.udp.try_clone()?.into()];
        let message = ToProxy::Add {
            machine: machine.to_owned(),
            rules: self.rules.clone(),
            probe,
        };
        Ok((message, sockets))
    }
}

impl State {
    /// Send to the running process, if there is one.
    fn send(&self, message: ToProxy, sockets: Vec<OwnedFd>) {
        if let Some(live) = &self.live
            && (!live.pending.reserve(&message) || live.out.try_send((message, sockets)).is_err())
        {
            close(&live.channel);
        }
    }

    fn remove_message(&self, machine: &str) {
        let machine = machine.to_owned();
        self.send(ToProxy::Remove { machine }, Vec::new());
    }
}

/// What to do with a message from the proxy.
enum Taken {
    ForHost(ToHost),
    Done,
    /// About a machine the proxy does not serve.
    Stray,
}

/// A process that is configured and serves.
struct Running {
    channel: Arc<Channel>,
    process: Option<Process>,
    epoch: u64,
}

impl Proxy {
    /// Start the proxy and configure it. `on` gets each [`Message`] on the
    /// thread that reads from the proxy, so it must not wait for any one
    /// machine, nor call [`Self::add`] or [`Self::remove`], which wait for
    /// that thread.
    pub fn start(cfg: Config, on: impl Fn(Message) + Send + 'static) -> io::Result<Proxy> {
        let Config {
            max_machines,
            binary,
            resolver,
            deny,
            public_address,
            cgroup,
        } = cfg;
        let group = cgroup.clone();
        let launcher = move || launch(&binary, Some(&group));
        match Self::supervised(
            max_machines,
            resolver,
            deny,
            public_address,
            TIMING,
            on,
            launcher,
        ) {
            Ok(mut proxy) => {
                proxy.cgroup = Some(cgroup);
                Ok(proxy)
            }
            Err(e) => {
                let _ = cgroup.remove();
                Err(io::Error::other(format!(
                    "the egress proxy did not start: {e}"
                )))
            }
        }
    }

    /// For a host with no upstream resolver: there is no process, and no
    /// machine can be added.
    pub fn without_resolver() -> Proxy {
        let down = "the egress proxy has no DNS resolver; pass --resolver IP[:PORT]";
        Self::idle(Vec::new(), down, TIMING)
    }

    fn idle(deny: Vec<Cidr>, down: &'static str, timing: Timing) -> Proxy {
        let state = State {
            live: None,
            max_machines: 0,
            epoch: 0,
            down,
            deny,
            machines: HashMap::new(),
            stopping: false,
        };
        Proxy {
            shared: Arc::new(Shared {
                state: Mutex::new(state),
                changed: Condvar::new(),
            }),
            supervisor: Mutex::new(None),
            cgroup: None,
            timing,
        }
    }

    /// Start the thread that runs `launch`, and wait for its first process.
    fn supervised(
        max_machines: usize,
        resolver: SocketAddrV4,
        deny: Vec<Cidr>,
        public_address: Option<Lookup>,
        timing: Timing,
        on: impl Fn(Message) + Send + 'static,
        launch: impl FnMut() -> io::Result<Launched> + Send + 'static,
    ) -> io::Result<Proxy> {
        let proxy = Self::idle(deny, "the egress proxy is starting", timing);
        proxy.shared.lock().max_machines = max_machines;
        let shared = Arc::clone(&proxy.shared);
        let (first, started) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("proxy".into())
            .spawn(move || shared.supervise(resolver, public_address, timing, launch, on, first))?;
        match started.recv() {
            Ok(Ok(())) => {
                *proxy.supervisor.lock().expect("supervisor lock") = Some(thread);
                Ok(proxy)
            }
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(e)
            }
            Err(_) => Err(io::Error::other("its thread stopped")),
        }
    }

    /// Whether a machine can be added now, and why not.
    pub fn ready(&self) -> io::Result<()> {
        let state = self.shared.lock();
        match state.live {
            Some(_) => Ok(()),
            None => Err(io::Error::other(state.down)),
        }
    }

    /// Serve a machine: give the proxy copies of its two sockets, and wait
    /// until it has them. With `probe`, the machine is in the probe phase of
    /// its wall check until [`Self::activate`].
    pub fn add(&self, machine: &str, rules: Vec<Rule>, net: &Net, probe: bool) -> io::Result<()> {
        self.add_sockets(
            machine,
            rules,
            net.tcp.try_clone()?,
            net.udp.try_clone()?,
            probe,
        )
    }

    fn add_sockets(
        &self,
        machine: &str,
        rules: Vec<Rule>,
        tcp: TcpListener,
        udp: UdpSocket,
        probe: bool,
    ) -> io::Result<()> {
        let served = Served {
            rules,
            tcp,
            udp,
            probe,
            added: false,
            removing: false,
        };
        let (message, sockets) = served.add(machine, probe)?;
        // Refused here: a send that fails ends the process, for all machines.
        if serde_json::to_vec(&message)?.len() > MAX_MESSAGE {
            return Err(io::Error::other(
                "the machine's network rules are too large for the egress proxy",
            ));
        }
        let mut state = self.shared.lock();
        if state.live.is_none() {
            return Err(io::Error::other(state.down));
        }
        if state.machines.contains_key(machine) {
            return Err(io::Error::other(format!(
                "the egress proxy serves {machine} already"
            )));
        }
        state.machines.insert(machine.to_owned(), served);
        state.send(message, sockets);
        let waiting = |s: &mut State| s.machines.get(machine).is_some_and(|m| !m.added);
        let (mut state, _) = self
            .shared
            .changed
            .wait_timeout_while(state, self.timing.added, waiting)
            .expect("proxy lock");
        match state.machines.get(machine).map(|m| m.added) {
            Some(true) => Ok(()),
            Some(false) => {
                state.machines.remove(machine);
                state.remove_message(machine);
                Err(io::Error::other(format!(
                    "the egress proxy did not answer in {:?}",
                    self.timing.added
                )))
            }
            // The process ended.
            None => Err(io::Error::other(state.down)),
        }
    }

    /// End a machine's probe phase. An error means that the proxy no longer
    /// serves it: it restarted during the machine's wall check.
    pub fn activate(&self, machine: &str) -> io::Result<()> {
        let mut state = self.shared.lock();
        let Some(served) = state.machines.get_mut(machine) else {
            return Err(io::Error::other(
                "the egress proxy restarted during the wall check",
            ));
        };
        served.probe = false;
        let machine = machine.to_owned();
        state.send(ToProxy::Activate { machine }, Vec::new());
        Ok(())
    }

    /// Stop serving a machine, and wait until its connections are closed.
    /// On `Ok`, every decision the proxy sent for it has reached `on`.
    pub fn remove(&self, machine: &str) -> io::Result<()> {
        let mut state = self.shared.lock();
        match state.machines.get_mut(machine) {
            Some(served) => served.removing = true,
            None => return Ok(()),
        }
        if state.live.is_none() {
            state.machines.remove(machine);
            return Ok(());
        }
        state.remove_message(machine);
        let waiting = |s: &mut State| s.machines.contains_key(machine);
        let (mut state, _) = self
            .shared
            .changed
            .wait_timeout_while(state, self.timing.removed, waiting)
            .expect("proxy lock");
        match state.machines.remove(machine) {
            None => Ok(()),
            Some(_) => Err(io::Error::other(format!(
                "the egress proxy did not answer in {:?}",
                self.timing.removed
            ))),
        }
    }

    /// Replace the deny list, now and for every later process.
    pub fn set_deny(&self, deny: Vec<Cidr>) {
        let mut state = self.shared.lock();
        state.deny.clone_from(&deny);
        // Deduplication on the host can leave spare capacity.
        let deny = deny.into_boxed_slice().into_vec();
        state.send(ToProxy::Deny { deny }, Vec::new());
    }

    /// Answer an allowed decision. `from` is [`Message::from`]: the answer is
    /// dropped if that process is gone.
    pub fn recorded(&self, from: u64, machine: &str, id: u64, ok: bool) {
        let state = self.shared.lock();
        if state.epoch == from {
            let machine = machine.to_owned();
            state.send(ToProxy::Recorded { machine, id, ok }, Vec::new());
        }
    }

    /// The host agent is stopping: a process that ends now is not replaced.
    /// The running one serves on, until [`Self::shutdown`].
    pub fn stop_restarts(&self) {
        self.shared.lock().stopping = true;
        self.shared.changed.notify_all();
    }

    /// Close the channel, then kill what is left in the proxy's cgroup. Call
    /// it once the machines are gone.
    pub fn shutdown(&self) {
        {
            let mut state = self.shared.lock();
            state.stopping = true;
            state.down = "the host agent is stopping";
            if let Some(live) = state.live.take() {
                close(&live.channel);
            }
            state.machines.clear();
        }
        self.shared.changed.notify_all();
        if let Some(thread) = self.supervisor.lock().expect("supervisor lock").take() {
            let _ = thread.join();
        }
        if let Some(group) = &self.cgroup {
            let _ = group.kill();
            let _ = group.remove();
        }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("proxy lock")
    }

    /// Run one process after the other (D20), until the host agent stops.
    /// `first` gets the result of the first start; if that fails, there is no
    /// second one.
    fn supervise(
        &self,
        resolver: SocketAddrV4,
        public_address: Option<Lookup>,
        timing: Timing,
        mut launch: impl FnMut() -> io::Result<Launched>,
        on: impl Fn(Message),
        first: mpsc::Sender<io::Result<()>>,
    ) {
        let mut first = Some(first);
        let mut backoff = Backoff { next: timing.first };
        loop {
            let born = Instant::now();
            let mut lived = Duration::ZERO;
            match self.start_process(resolver, &public_address, &timing, &mut launch) {
                Ok(running) => {
                    match first.take() {
                        Some(first) => drop(first.send(Ok(()))),
                        None => eprintln!("sandpiperd: the egress proxy runs again"),
                    }
                    let why = self.listen(&running, &on);
                    let status = end(&running.channel, running.process);
                    lived = born.elapsed();
                    if !self.lost() {
                        eprintln!("sandpiperd: the egress proxy stopped: {why}{status}");
                    }
                }
                Err(e) => {
                    let e = io::Error::new(e.kind(), clean(&e.to_string(), MAX_LOG_LINE));
                    match first.take() {
                        Some(first) => return drop(first.send(Err(e))),
                        None => eprintln!("sandpiperd: cannot start the egress proxy again: {e}"),
                    }
                }
            }
            if !self.pause(backoff.after(lived, &timing)) {
                return;
            }
        }
    }

    /// Start a process, wait until it is ready, and configure it.
    fn start_process(
        &self,
        resolver: SocketAddrV4,
        public_address: &Option<Lookup>,
        timing: &Timing,
        launch: &mut impl FnMut() -> io::Result<Launched>,
    ) -> io::Result<Running> {
        let Launched { channel, process } = launch()?;
        let channel = Arc::new(channel);
        let configured = await_ready(&channel, timing)
            .and_then(|()| self.configure(resolver, public_address.clone(), &channel));
        match configured {
            Ok(epoch) => Ok(Running {
                channel,
                process,
                epoch,
            }),
            Err(e) => {
                let status = end(&channel, process);
                Err(io::Error::other(format!("{e}{status}")))
            }
        }
    }

    /// Send the newest deny list, then every machine again, and make this
    /// the live process. One lock with [`Proxy::set_deny`], so no change to
    /// the list falls between.
    fn configure(
        &self,
        resolver: SocketAddrV4,
        public_address: Option<Lookup>,
        channel: &Arc<Channel>,
    ) -> io::Result<u64> {
        let mut state = self.lock();
        // Configure, 1000 strays and deny updates. Per machine: 2048 records,
        // a fresh 1000 + 10/s for 5 s, and add/activate/remove. At 16 machines
        // the writer with IDs, 32 adds and six lists takes <9 MiB, and the
        // record and probe queues with 253-byte names take <13 MiB (22 MiB total).
        let capacity = state
            .max_machines
            .checked_mul(4096)
            .and_then(|n| n.checked_add(1024))
            .ok_or_else(|| io::Error::other("too many machines for the proxy queue"))?;
        let (out, messages) = mpsc::sync_channel(capacity);
        if state.stopping {
            return Err(io::Error::other("the host agent is stopping"));
        }
        let configure = ToProxy::Configure {
            resolver,
            deny: state.deny.clone(),
            public_address,
        };
        let mut queue = vec![(configure, Vec::new())];
        for (machine, served) in &state.machines {
            queue.push(served.add(machine, false)?);
        }
        for message in queue {
            out.try_send(message)
                .map_err(|_| io::Error::other("proxy queue full during restart"))?;
        }
        let pending = Arc::new(Pending {
            adds: AtomicUsize::new(state.machines.len()),
            // One restart and a full round of replacements.
            max_adds: 2 * state.max_machines,
            lists: AtomicUsize::new(0),
        });
        write_on_a_thread(Arc::clone(channel), messages, Arc::clone(&pending))?;
        state.epoch += 1;
        state.live = Some(Live {
            channel: Arc::clone(channel),
            out,
            pending,
        });
        Ok(state.epoch)
    }

    /// Read what a process says until it ends, or must end. Gives why.
    fn listen(&self, running: &Running, on: &impl Fn(Message)) -> String {
        let mut stray = 0;
        let mut previous = None;
        let mut last_report = None;
        loop {
            let body = match running.channel.recv::<ToHost>() {
                Ok(Some((body, _))) => body,
                Ok(None) => return "it closed the control channel".into(),
                Err(e) => {
                    return clean(
                        &format!("it sent what the host cannot read: {e}"),
                        MAX_LOG_LINE,
                    );
                }
            };
            // Allow two reports together after a delayed read. The proxy
            // waits at least 30 seconds between lookups (D18).
            if matches!(body, ToHost::PublicAddress { .. }) {
                let now = Instant::now();
                if previous.is_some_and(|then| now.duration_since(then) < Duration::from_secs(10)) {
                    return "too many public address reports".into();
                }
                previous = last_report.replace(now);
            }
            match self.take(body) {
                Taken::ForHost(body) => on(Message {
                    from: running.epoch,
                    body,
                }),
                Taken::Done => {}
                Taken::Stray => {
                    stray += 1;
                    if stray >= MAX_STRAY {
                        return format!("{MAX_STRAY} messages about machines it does not serve");
                    }
                }
            }
        }
    }

    fn take(&self, body: ToHost) -> Taken {
        let mut state = self.lock();
        let served = match &body {
            ToHost::Ready {} => false,
            ToHost::Added { machine } => match state.machines.get_mut(machine) {
                Some(served) => {
                    served.added = true;
                    self.changed.notify_all();
                    return Taken::Done;
                }
                None => false,
            },
            ToHost::Removed { machine } => {
                if state.machines.get(machine).is_some_and(|m| m.removing) {
                    state.machines.remove(machine);
                    self.changed.notify_all();
                    return Taken::Done;
                }
                false
            }
            ToHost::Decision {
                machine,
                id,
                allowed,
                ..
            } => {
                let served = state.machines.contains_key(machine);
                // The proxy waits for an answer before it connects.
                // ids::new_id("m") makes "m_" and sixteen hex digits.
                if !served && *allowed && crate::ids::is_id(machine, "m") {
                    let answer = ToProxy::Recorded {
                        machine: machine.clone(),
                        id: *id,
                        ok: false,
                    };
                    state.send(answer, Vec::new());
                }
                served
            }
            ToHost::OverLimit { machine, .. } => state.machines.contains_key(machine),
            ToHost::PublicAddress { .. } => true,
        };
        if served {
            Taken::ForHost(body)
        } else {
            Taken::Stray
        }
    }

    /// The process is gone. A machine whose `add` or removal was not done,
    /// or that was in its probe phase, is dropped: its caller gets an error,
    /// and its wall check fails. Gives whether the host agent is stopping.
    fn lost(&self) -> bool {
        let mut state = self.lock();
        state.live = None;
        state
            .machines
            .retain(|_, m| m.added && !m.probe && !m.removing);
        state.down = if state.stopping {
            "the host agent is stopping"
        } else {
            "the egress proxy is restarting"
        };
        self.changed.notify_all();
        state.stopping
    }

    /// Wait before a restart. False if the host agent is stopping.
    fn pause(&self, wait: Duration) -> bool {
        let (state, _) = self
            .changed
            .wait_timeout_while(self.lock(), wait, |s| !s.stopping)
            .expect("proxy lock");
        !state.stopping
    }
}

/// The wait before each restart.
struct Backoff {
    next: Duration,
}

impl Backoff {
    /// How long to wait after a process that lived `lived`; zero for one
    /// that did not start.
    fn after(&mut self, lived: Duration, timing: &Timing) -> Duration {
        if lived >= timing.stable {
            self.next = timing.first;
        }
        let wait = self.next;
        self.next = (wait * 2).min(timing.longest);
        wait
    }
}

/// Run the proxy binary with one end of a new control channel. Call it from a
/// thread that lives as long as the process should.
fn launch(binary: &Path, cgroup: Option<&Group>) -> io::Result<Launched> {
    let (channel, theirs) = Channel::pair()?;
    let mut cmd = Command::new(binary);
    cmd.args(["--control-fd", &theirs.as_raw_fd().to_string()])
        .stdin(Stdio::null())
        // Pipes, never a file: the proxy may not write to one.
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // A Ctrl-C at a terminal reaches the host agent only, which stops
        // the machines first.
        .process_group(0);
    pass_fd(&mut cmd, theirs.as_raw_fd());
    if let Some(group) = cgroup {
        group.join(&mut cmd)?;
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("cannot run {}: {e}", binary.display())))?;
    drop(theirs);
    let output = [
        forward(child.stdout.take().expect("piped")),
        forward(child.stderr.take().expect("piped")),
    ];
    Ok(Launched {
        channel,
        process: Some(Process {
            child,
            cgroup: cgroup.cloned(),
            output,
        }),
    })
}

/// Wait for `ready`, and set the channel's time limits.
fn await_ready(channel: &Channel, timing: &Timing) -> io::Result<()> {
    set_timeout(channel, libc::SO_SNDTIMEO, timing.send)?;
    set_timeout(channel, libc::SO_RCVTIMEO, timing.ready)?;
    let why = match channel.recv::<ToHost>() {
        // From here on a quiet proxy is fine.
        Ok(Some((ToHost::Ready {}, _))) => {
            return set_timeout(channel, libc::SO_RCVTIMEO, Duration::ZERO);
        }
        Ok(Some(_)) => "its first message was not `ready`".into(),
        Ok(None) => "it stopped before it was ready".into(),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            format!("it did not answer in {:?}", timing.ready)
        }
        Err(e) => return Err(e),
    };
    Err(io::Error::other(why))
}

/// Send each message in order. A process that does not take them is ended.
fn write_on_a_thread(
    channel: Arc<Channel>,
    messages: mpsc::Receiver<Outgoing>,
    pending: Arc<Pending>,
) -> io::Result<()> {
    thread::Builder::new()
        .name("proxy-writer".into())
        .spawn(move || {
            for (message, sockets) in messages {
                let fds: Vec<_> = sockets.iter().map(AsFd::as_fd).collect();
                if let Err(e) = channel.send(&message, &fds) {
                    eprintln!("sandpiperd: cannot send to the egress proxy: {e}");
                    // The reader then sees the end, and replaces it.
                    close(&channel);
                    return;
                }
                pending.sent(&message);
            }
        })?;
    Ok(())
}

/// End both directions of the channel, for every holder of it.
fn close(channel: &Channel) {
    // SAFETY: shutdown takes no pointers, on a socket we own.
    unsafe { libc::shutdown(channel.as_raw_fd(), libc::SHUT_RDWR) };
}

/// Close the channel, wait a moment for the process to exit, then kill it
/// and reap it. Gives its exit status, for the log.
fn end(channel: &Channel, process: Option<Process>) -> String {
    close(channel);
    let Some(mut process) = process else {
        return String::new();
    };
    // A proxy that sees the channel close exits, after its last lines.
    let deadline = Instant::now() + EXIT_GRACE;
    while Instant::now() < deadline && matches!(process.child.try_wait(), Ok(None)) {
        thread::sleep(Duration::from_millis(10));
    }
    if let Some(group) = &process.cgroup {
        let _ = group.kill();
    }
    let _ = process.child.kill();
    let status = process.child.wait();
    // Drain both pipes together. A queued descriptor can keep either open
    // until we return and release the last copy of the control channel.
    let deadline = Instant::now() + Duration::from_secs(1);
    while process.output.iter().any(|t| !t.is_finished()) {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        thread::sleep(left.min(Duration::from_millis(10)));
    }
    for output in process.output {
        if output.is_finished() {
            let _ = output.join();
        }
    }
    match status {
        Ok(status) => format!(" ({status})"),
        Err(e) => format!(" (wait: {e})"),
    }
}

/// Copy what the proxy prints into the host agent's log.
fn forward(src: impl Read + Send + 'static) -> JoinHandle<()> {
    thread::spawn(move || copy_lines(src, |line| eprintln!("sandpiperd: proxy: {line}")))
}

/// Give `out` each line of `src`, cut at [`MAX_LOG_LINE`], with control
/// characters escaped: the text is from an untrusted process.
fn copy_lines(mut src: impl Read, mut out: impl FnMut(&str)) {
    let mut line = Vec::new();
    let mut emit = |line: &mut Vec<u8>| {
        out(&clean(&String::from_utf8_lossy(line), MAX_LOG_LINE));
        line.clear();
    };
    let mut buf = [0u8; 4096];
    while let Ok(n @ 1..) = src.read(&mut buf) {
        for &b in &buf[..n] {
            if b == b'\n' {
                emit(&mut line);
                continue;
            }
            if line.len() == MAX_LOG_LINE {
                emit(&mut line);
            }
            line.push(b);
        }
    }
    if !line.is_empty() {
        emit(&mut line);
    }
}

fn set_timeout(channel: &Channel, option: libc::c_int, after: Duration) -> io::Result<()> {
    // Zero means no limit.
    let timeout = libc::timeval {
        tv_sec: after.as_secs() as libc::time_t,
        tv_usec: after.subsec_micros() as libc::suseconds_t,
    };
    // SAFETY: the kernel reads one timeval.
    let rc = unsafe {
        libc::setsockopt(
            channel.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&raw const timeout).cast(),
            size_of_val(&timeout) as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::fd::BorrowedFd;
    use std::sync::mpsc::{Receiver, Sender, TryRecvError};

    use sandpiper_proxy::control::Kind;

    use super::*;

    const SOON: Duration = Duration::from_secs(10);

    fn timing() -> Timing {
        Timing {
            ready: SOON,
            added: SOON,
            removed: SOON,
            first: Duration::from_millis(10),
            longest: Duration::from_millis(40),
            stable: Duration::from_secs(60),
            send: SOON,
        }
    }

    fn cidr(text: &str) -> Cidr {
        Cidr::parse(text).unwrap()
    }

    fn rules() -> Vec<Rule> {
        vec![Rule {
            host: "a.example".into(),
            port: 443,
        }]
    }

    fn sockets() -> (TcpListener, UdpSocket) {
        (
            TcpListener::bind("127.0.0.1:0").unwrap(),
            UdpSocket::bind("127.0.0.1:0").unwrap(),
        )
    }

    /// The other side of the launcher: the far end of each channel the host
    /// makes. A start waits for `go`, so that a test can act while the proxy
    /// is down.
    struct Fakes {
        ends: Receiver<Channel>,
        go: Sender<()>,
        starting: Receiver<()>,
    }

    impl Fakes {
        fn new() -> (impl FnMut() -> io::Result<Launched> + Send, Fakes) {
            let (ends_tx, ends) = mpsc::channel();
            let (go, go_rx) = mpsc::channel();
            let (starting_tx, starting) = mpsc::channel();
            let launcher = move || {
                let _ = starting_tx.send(());
                go_rx
                    .recv()
                    .map_err(|_| io::Error::other("the test is over"))?;
                let (host, fake) = Channel::pair()?;
                // A message that never comes fails the test, and does not
                // hang it.
                set_timeout(&fake, libc::SO_RCVTIMEO, SOON)?;
                fake.send(&ToHost::Ready {}, &[])?;
                let _ = ends_tx.send(fake);
                Ok(Launched {
                    channel: host,
                    process: None,
                })
            };
            (launcher, Fakes { ends, go, starting })
        }

        /// Let the next start go on, and give its far end.
        fn next(&self) -> Channel {
            self.go.send(()).unwrap();
            self.ends.recv_timeout(SOON).unwrap()
        }

        /// Wait until the host begins another start: it saw the last
        /// process end.
        fn down(&self) {
            self.starting.recv_timeout(SOON).unwrap();
        }
    }

    /// Fields drop in order: `fakes` first, so that a start in progress fails
    /// and the proxy's thread can end.
    struct Test {
        fakes: Fakes,
        proxy: Proxy,
        /// The far end of the first process's channel.
        end: Channel,
        messages: Receiver<Message>,
    }

    /// A proxy whose first process has read `configure`.
    fn started(timing: Timing) -> Test {
        let (launcher, fakes) = Fakes::new();
        let (tx, messages) = mpsc::channel();
        fakes.go.send(()).unwrap();
        let proxy = Proxy::supervised(
            1,
            "192.0.2.53:53".parse().unwrap(),
            vec![cidr("9.9.9.9")],
            Some(lookup()),
            timing,
            move |m| tx.send(m).unwrap(),
            launcher,
        )
        .unwrap();
        fakes.down();
        let end = fakes.ends.recv_timeout(SOON).unwrap();
        assert_eq!(next(&end), configure(&["9.9.9.9"]));
        Test {
            fakes,
            proxy,
            end,
            messages,
        }
    }

    fn configure(deny: &[&str]) -> ToProxy {
        ToProxy::Configure {
            resolver: "192.0.2.53:53".parse().unwrap(),
            deny: deny.iter().map(|d| cidr(d)).collect(),
            public_address: Some(lookup()),
        }
    }

    fn lookup() -> Lookup {
        Lookup {
            server: "192.0.2.54:53".parse().unwrap(),
            name: "a.example".into(),
        }
    }

    fn deny(list: &[&str]) -> ToProxy {
        ToProxy::Deny {
            deny: list.iter().map(|d| cidr(d)).collect(),
        }
    }

    fn next(end: &Channel) -> ToProxy {
        end.recv::<ToProxy>().unwrap().expect("a message").0
    }

    /// The host shut the channel down.
    fn assert_ended(end: &Channel) {
        loop {
            if end.recv::<ToProxy>().unwrap().is_none() {
                return;
            }
        }
    }

    fn say(end: &Channel, message: ToHost) {
        end.send(&message, &[]).unwrap();
    }

    fn added(end: &Channel, machine: &str) {
        say(
            end,
            ToHost::Added {
                machine: machine.into(),
            },
        );
    }

    /// Add a machine, with the fake's answer.
    fn add(t: &Test, end: &Channel, machine: &str, probe: bool) {
        let proxy = &t.proxy;
        thread::scope(|s| {
            let adding = s.spawn(|| {
                let (tcp, udp) = sockets();
                proxy.add_sockets(machine, rules(), tcp, udp, probe)
            });
            assert_eq!(next(end), add_message(machine, probe));
            added(end, machine);
            adding.join().unwrap().unwrap();
        });
    }

    fn add_message(machine: &str, probe: bool) -> ToProxy {
        ToProxy::Add {
            machine: machine.into(),
            rules: rules(),
            probe,
        }
    }

    fn decision(machine: &str, id: u64, allowed: bool) -> ToHost {
        ToHost::Decision {
            machine: machine.into(),
            id,
            probe: false,
            allowed,
            kind: Kind::Name,
            host: Some("a.example".into()),
            port: None,
            address: None,
            reason: None,
            verdict: None,
        }
    }

    fn recorded(machine: &str, id: u64, ok: bool) -> ToProxy {
        ToProxy::Recorded {
            machine: machine.into(),
            id,
            ok,
        }
    }

    #[test]
    fn add_sends_the_machines_sockets_and_waits_for_added() {
        let t = started(timing());
        let (tcp, udp) = sockets();
        let ports = (tcp.local_addr().unwrap(), udp.local_addr().unwrap());
        let proxy = &t.proxy;
        thread::scope(|s| {
            let adding = s.spawn(|| proxy.add_sockets("m1", rules(), tcp, udp, true));
            let (message, fds) = t.end.recv::<ToProxy>().unwrap().unwrap();
            assert_eq!(message, add_message("m1", true));
            let [first, second]: [OwnedFd; 2] = fds.try_into().unwrap();
            let got = (
                TcpListener::from(first).local_addr().unwrap(),
                UdpSocket::from(second).local_addr().unwrap(),
            );
            assert_eq!(got, ports);
            thread::sleep(Duration::from_millis(100));
            assert!(!adding.is_finished(), "add did not wait for the answer");
            added(&t.end, "m1");
            adding.join().unwrap().unwrap();
        });
        // A second add of the same machine is refused, and sends nothing.
        let (tcp, udp) = sockets();
        assert!(t.proxy.add_sockets("m1", rules(), tcp, udp, true).is_err());
        t.proxy.set_deny(vec![]);
        assert_eq!(next(&t.end), deny(&[]));
    }

    #[test]
    fn add_without_an_answer_is_an_error_and_forgets_the_machine() {
        let t = started(Timing {
            added: Duration::from_millis(100),
            ..timing()
        });
        let (tcp, udp) = sockets();
        let error = t
            .proxy
            .add_sockets("m1", rules(), tcp, udp, false)
            .unwrap_err();
        assert!(error.to_string().contains("did not answer"), "{error}");
        assert_eq!(next(&t.end), add_message("m1", false));
        assert_eq!(
            next(&t.end),
            ToProxy::Remove {
                machine: "m1".into()
            }
        );
        // It is not added again after a restart.
        drop(t.end);
        let end = t.fakes.next();
        assert_eq!(next(&end), configure(&["9.9.9.9"]));
        t.proxy.set_deny(vec![]);
        assert_eq!(next(&end), deny(&[]));
    }

    #[test]
    fn a_machine_with_too_many_rules_is_refused_and_the_proxy_stays() {
        let t = started(timing());
        let many = vec![rules()[0].clone(); MAX_MESSAGE / 20];
        let (tcp, udp) = sockets();
        let error = t
            .proxy
            .add_sockets("m1", many, tcp, udp, false)
            .unwrap_err();
        assert!(error.to_string().contains("too large"), "{error}");
        add(&t, &t.end, "m2", false);
    }

    #[test]
    fn a_restart_gets_the_newest_deny_list_then_the_live_machines() {
        let t = started(timing());
        add(&t, &t.end, "live", false);
        add(&t, &t.end, "activated", true);
        t.proxy.activate("activated").unwrap();
        assert_eq!(
            next(&t.end),
            ToProxy::Activate {
                machine: "activated".into()
            }
        );
        add(&t, &t.end, "probing", true);
        t.proxy.set_deny(vec![cidr("1.1.1.1")]);
        assert_eq!(next(&t.end), deny(&["1.1.1.1"]));

        // The end of the stream: the list given after the first start.
        drop(t.end);
        t.fakes.down();
        let end = t.fakes.next();
        assert_eq!(next(&end), configure(&["1.1.1.1"]));
        let mut again = vec![next_add(&end), next_add(&end)];
        again.sort();
        assert_eq!(again, ["activated", "live"]);

        // And the list given while the proxy is down.
        drop(end);
        t.fakes.down();
        let error = t.proxy.ready().unwrap_err();
        assert!(error.to_string().contains("restarting"), "{error}");
        t.proxy.set_deny(vec![cidr("8.8.8.8")]);
        let (tcp, udp) = sockets();
        let error = t
            .proxy
            .add_sockets("late", rules(), tcp, udp, false)
            .unwrap_err();
        assert!(error.to_string().contains("restarting"), "{error}");
        let end = t.fakes.next();
        assert_eq!(next(&end), configure(&["8.8.8.8"]));
        let mut again = vec![next_add(&end), next_add(&end)];
        again.sort();
        assert_eq!(again, ["activated", "live"]);

        // The machine in its probe phase is gone, so its create fails.
        assert!(t.proxy.activate("probing").is_err());
        t.proxy.set_deny(vec![]);
        assert_eq!(next(&end), deny(&[]));
    }

    /// The next message, which must add a machine with `probe: false` and
    /// bring its sockets. Gives the machine.
    fn next_add(end: &Channel) -> String {
        let (message, fds) = end.recv::<ToProxy>().unwrap().unwrap();
        assert_eq!(fds.len(), 2);
        match message {
            ToProxy::Add {
                machine,
                rules: r,
                probe: false,
            } => {
                assert_eq!(r, rules());
                machine
            }
            other => panic!("not an add without a probe: {other:?}"),
        }
    }

    #[test]
    fn an_add_the_proxy_dies_under_is_an_error_and_is_not_made_again() {
        let t = started(timing());
        let proxy = &t.proxy;
        thread::scope(|s| {
            let adding = s.spawn(|| {
                let (tcp, udp) = sockets();
                proxy.add_sockets("m1", rules(), tcp, udp, false)
            });
            assert_eq!(next(&t.end), add_message("m1", false));
            drop(t.end);
            assert!(adding.join().unwrap().is_err());
        });
        let end = t.fakes.next();
        assert_eq!(next(&end), configure(&["9.9.9.9"]));
        t.proxy.set_deny(vec![]);
        assert_eq!(next(&end), deny(&[]));
    }

    #[test]
    fn an_answer_for_an_old_process_is_not_sent_to_the_new_one() {
        let t = started(timing());
        add(&t, &t.end, "m1", false);
        say(&t.end, decision("m1", 1, true));
        let old = t.messages.recv_timeout(SOON).unwrap();
        assert_eq!(old.body, decision("m1", 1, true));
        t.proxy.recorded(old.from, "m1", 1, true);
        assert_eq!(next(&t.end), recorded("m1", 1, true));

        drop(t.end);
        let end = t.fakes.next();
        assert_eq!(next(&end), configure(&["9.9.9.9"]));
        assert_eq!(next_add(&end), "m1");
        // The new process uses the same id for another decision.
        say(&end, decision("m1", 1, true));
        let new = t.messages.recv_timeout(SOON).unwrap();
        t.proxy.recorded(old.from, "m1", 1, true);
        t.proxy.set_deny(vec![]);
        assert_eq!(next(&end), deny(&[]), "the old answer was sent");
        t.proxy.recorded(new.from, "m1", 1, false);
        assert_eq!(next(&end), recorded("m1", 1, false));
    }

    #[test]
    fn what_the_host_cannot_read_ends_the_process() {
        let long = vec![b' '; MAX_MESSAGE + 1];
        for garbage in [&b"{"[..], br#"{"type":"nope"}"#, b"\xff", &long] {
            let t = started(timing());
            send_raw(&t.end, garbage);
            assert_ended(&t.end);
            let end = t.fakes.next();
            assert_eq!(next(&end), configure(&["9.9.9.9"]));
            assert!(t.messages.try_recv().is_err());
        }
    }

    fn send_raw(end: &Channel, packet: &[u8]) {
        let fd: BorrowedFd = end.as_fd();
        // SAFETY: the buffer is alive and has the stated length.
        let sent = unsafe {
            libc::send(
                fd.as_raw_fd(),
                packet.as_ptr().cast(),
                packet.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        assert_eq!(
            sent,
            packet.len() as isize,
            "{}",
            io::Error::last_os_error()
        );
    }

    #[test]
    fn a_thousand_messages_for_unknown_machines_end_the_process() {
        let t = started(timing());
        add(&t, &t.end, "m1", false);
        let gone = "m_0123456789abcdef";
        // An allowed decision for an unknown machine is answered no, which
        // also shows that the host has read this far.
        say(&t.end, decision(gone, 1, true));
        assert_eq!(next(&t.end), recorded(gone, 1, false));
        for _ in 0..(MAX_STRAY - 3) {
            say(&t.end, decision(gone, 2, false));
        }
        // Messages about a served machine do not count.
        say(&t.end, decision("m1", 3, false));
        say(&t.end, decision(gone, 4, true));
        assert_eq!(next(&t.end), recorded(gone, 4, false));
        t.proxy.set_deny(vec![]);
        assert_eq!(next(&t.end), deny(&[]), "ended too early");

        say(
            &t.end,
            ToHost::Removed {
                machine: "no".into(),
            },
        );
        assert_ended(&t.end);
        t.fakes.down();
        // Only the served machine's decision reached the host agent.
        assert_eq!(
            t.messages.try_recv().unwrap().body,
            decision("m1", 3, false)
        );
        assert!(t.messages.try_recv().is_err());
    }

    #[test]
    fn remove_waits_for_removed() {
        let t = started(timing());
        add(&t, &t.end, "m1", false);
        let proxy = &t.proxy;
        thread::scope(|s| {
            let removing = s.spawn(|| proxy.remove("m1"));
            assert_eq!(
                next(&t.end),
                ToProxy::Remove {
                    machine: "m1".into()
                }
            );
            thread::sleep(Duration::from_millis(100));
            assert!(!removing.is_finished(), "remove did not wait");
            // A decision made before the removal still reaches the host.
            say(&t.end, decision("m1", 1, false));
            say(
                &t.end,
                ToHost::Removed {
                    machine: "m1".into(),
                },
            );
            removing.join().unwrap().unwrap();
        });
        assert_eq!(
            t.messages.try_recv().unwrap().body,
            decision("m1", 1, false)
        );
        // Removing it again does nothing.
        t.proxy.remove("m1").unwrap();
        t.proxy.set_deny(vec![]);
        assert_eq!(next(&t.end), deny(&[]));
    }

    #[test]
    fn a_machine_removed_without_an_answer_is_not_added_again() {
        let t = started(Timing {
            removed: Duration::from_millis(100),
            ..timing()
        });
        add(&t, &t.end, "m1", false);
        assert!(t.proxy.remove("m1").is_err());
        assert_eq!(
            next(&t.end),
            ToProxy::Remove {
                machine: "m1".into()
            }
        );
        // Removed while the proxy is down: nothing to wait for.
        add(&t, &t.end, "m2", false);
        drop(t.end);
        t.fakes.down();
        t.proxy.remove("m2").unwrap();
        let end = t.fakes.next();
        assert_eq!(next(&end), configure(&["9.9.9.9"]));
        t.proxy.set_deny(vec![]);
        assert_eq!(next(&end), deny(&[]));
    }

    #[test]
    fn without_a_resolver_add_names_the_flag() {
        let proxy = Proxy::without_resolver();
        let (tcp, udp) = sockets();
        let error = proxy
            .add_sockets("m1", rules(), tcp, udp, false)
            .unwrap_err();
        assert!(error.to_string().contains("--resolver"), "{error}");
        let error = proxy.ready().unwrap_err();
        assert!(error.to_string().contains("--resolver"), "{error}");
        assert!(proxy.activate("m1").is_err());
        proxy.remove("m1").unwrap();
        proxy.set_deny(vec![]);
        proxy.recorded(0, "m1", 1, true);
        proxy.shutdown();
    }

    #[test]
    fn shutdown_closes_the_channel_and_starts_no_new_process() {
        let t = started(timing());
        t.proxy.shutdown();
        assert_ended(&t.end);
        // The supervisor is gone, and with it the launcher.
        assert_eq!(t.fakes.starting.try_recv(), Err(TryRecvError::Disconnected));
        let (tcp, udp) = sockets();
        assert!(t.proxy.add_sockets("m1", rules(), tcp, udp, false).is_err());
    }

    #[test]
    fn no_restart_once_the_host_agent_is_stopping() {
        let t = started(timing());
        t.proxy.stop_restarts();
        drop(t.end);
        assert_eq!(
            t.fakes.starting.recv_timeout(SOON),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
    }

    fn start_error(launcher: impl FnMut() -> io::Result<Launched> + Send + 'static) -> String {
        let timing = Timing {
            ready: Duration::from_millis(200),
            ..timing()
        };
        let resolver = "192.0.2.53:53".parse().unwrap();
        match Proxy::supervised(1, resolver, vec![], None, timing, |_| {}, launcher) {
            Ok(_) => panic!("the start did not fail"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn a_proxy_that_cannot_start_says_why() {
        let e = start_error(|| Err(io::Error::other("no such thing")));
        assert!(e.contains("no such thing"), "{e}");
        // One that never says it is ready. The far end lives in the closure.
        let mut far = Vec::new();
        let e = start_error(move || {
            let (host, fake) = Channel::pair()?;
            far.push(fake);
            Ok(Launched {
                channel: host,
                process: None,
            })
        });
        assert!(e.contains("did not answer"), "{e}");
        let e = start_error(|| launch(Path::new("/nonexistent/sandpiper-proxy"), None));
        assert!(e.contains("/nonexistent/sandpiper-proxy"), "{e}");
        let e = start_error(|| launch(Path::new("/bin/false"), None));
        assert!(e.contains("before it was ready"), "{e}");
        assert!(e.contains("exit status: 1"), "{e}");
    }

    #[test]
    fn the_wait_before_a_restart_doubles_and_resets() {
        let mut backoff = Backoff { next: TIMING.first };
        let mut wait = |lived| backoff.after(Duration::from_secs(lived), &TIMING).as_secs();
        let short: Vec<u64> = (0..7).map(|_| wait(0)).collect();
        assert_eq!(short, [1, 2, 4, 8, 16, 30, 30]);
        assert_eq!(wait(59), 30);
        assert_eq!(wait(60), 1);
        assert_eq!(wait(1), 2);
    }

    #[test]
    fn a_slow_writer_cannot_collect_rules_across_machine_replacements() {
        let t = started(timing());
        let (tx, rx) = mpsc::sync_channel(10);
        let mut state = t.proxy.shared.lock();
        state.live.as_mut().unwrap().out = tx;
        for _ in 0..3 {
            state.send(add_message("m1", false), Vec::new());
        }
        drop(state);
        assert_eq!(rx.try_iter().count(), 2);
        t.fakes.down();
    }

    #[test]
    fn a_slow_writer_cannot_hold_a_sixth_deny_update() {
        let t = started(timing());
        let (tx, rx) = mpsc::sync_channel(10);
        t.proxy.shared.lock().live.as_mut().unwrap().out = tx;
        for _ in 0..6 {
            t.proxy.set_deny(vec![cidr("1.1.1.1")]);
        }
        assert_eq!(rx.try_iter().count(), 5);
        t.fakes.down();
    }

    #[test]
    fn a_long_stray_machine_gets_no_answer() {
        let t = started(timing());
        say(&t.end, decision(&"x".repeat(60 * 1024), 1, true));
        say(&t.end, decision("bad", 3, true));
        // A plausible stray makes a FIFO barrier for the writer.
        say(&t.end, decision("m_0123456789abcdef", 2, true));
        let ToProxy::Recorded { id, .. } = next(&t.end) else {
            panic!("expected an answer");
        };
        assert_eq!(id, 2);
    }

    #[test]
    fn repeated_public_addresses_end_the_process() {
        let t = started(timing());
        for _ in 0..3 {
            say(&t.end, ToHost::PublicAddress { address: None });
        }
        t.fakes.down();
        assert_eq!(t.messages.try_iter().count(), 2);
    }

    #[test]
    fn a_stalled_writer_cannot_keep_collecting_answers() {
        let t = started(timing());
        let state = t.proxy.shared.lock();
        let live = state.live.as_ref().unwrap();
        // Stop the writer at a full socket, with no timeout during the test.
        set_timeout(&live.channel, libc::SO_SNDTIMEO, Duration::ZERO).unwrap();
        for id in 0..10000 {
            state.send(recorded("a", id, true), Vec::new());
        }
        drop(state);
        t.fakes.down();
    }

    #[test]
    fn held_output_cannot_delay_restart_forever() {
        let (channel, _peer) = Channel::pair().unwrap();
        let (reader, _held) = std::os::unix::net::UnixStream::pair().unwrap();
        let process = Process {
            child: Command::new("/bin/true").spawn().unwrap(),
            cgroup: None,
            output: [forward(reader), forward(io::empty())],
        };
        let (done, finished) = mpsc::channel();
        thread::spawn(move || done.send(end(&channel, Some(process))).unwrap());
        finished.recv_timeout(SOON).expect("held pipe blocked end");
    }

    #[test]
    fn proxy_errors_are_one_short_line() {
        let e = start_error(|| Err(io::Error::other(format!("bad\n\t\x1b{}", "x".repeat(5000)))));
        assert!(!e.chars().any(char::is_control));
        assert!(e.len() < 4200);
    }

    #[test]
    fn output_lines_are_escaped_and_cut() {
        let long = "x".repeat(MAX_LOG_LINE + 10);
        let text = format!("one\t\nred \x1b[31m\r\n{long}\nlast");
        let mut lines = Vec::new();
        copy_lines(text.as_bytes(), |l| lines.push(l.to_owned()));
        assert_eq!(lines.len(), 5, "{lines:?}");
        assert_eq!(lines[0], "one\\t");
        assert_eq!(lines[1], "red \\u{1b}[31m\\r");
        assert_eq!(lines[2].len(), MAX_LOG_LINE);
        assert_eq!(lines[3], "x".repeat(10));
        assert_eq!(lines[4], "last");
    }
}
