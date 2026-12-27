//! Serves the machines (DESIGN.md §7.3): answers their DNS questions, and
//! passes on the TLS connections that their rules allow.
//!
//! Everything runs on one thread, so shared state is in `Cell` and `RefCell`,
//! and no borrow lives across an await. A machine waits for its own guest and
//! its own answers in its own tasks, so it cannot hold up another one.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::fmt::Display;
use std::future::poll_fn;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsRawFd, OwnedFd};
use std::rc::Rc;
use std::task::{Poll, Waker};
use std::time::Duration;

use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Interest};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::runtime::Runtime;
use tokio::task::{JoinHandle, JoinSet, LocalSet, spawn_local};
use tokio::time::{Instant, sleep, sleep_until, timeout};

use sandpiper_proxy::addr::{self, Cidr, Deny};
use sandpiper_proxy::control::{Channel, Kind, Lookup, Rule, ToHost, ToProxy};
use sandpiper_proxy::dns::{self, Answer};
use sandpiper_proxy::hello::{self, Hello, MAX_HELLO};
use sandpiper_proxy::limits::{Budget, Recent};
use sandpiper_proxy::rules::{Reason, Rules, check_sni};

use crate::linux::log;
use crate::upstream::{self, Judged, Refused};

/// The most connections of one machine that are open, or have bytes to send.
const MAX_CONNECTIONS: usize = 128;
/// For the whole hello.
const HELLO_TIME: Duration = Duration::from_secs(10);
/// How long the host may take to record an allowed connection.
const RECORD_TIME: Duration = Duration::from_secs(5);
/// A connection with no byte in either direction for this long is closed.
const IDLE_TIME: Duration = Duration::from_secs(15 * 60);
const COPY_BUFFER: usize = 16 * 1024;

/// The first wait before the proxy looks at an incomplete hello again. Each
/// wait is twice the one before, up to [`LAST_PAUSE`].
const FIRST_PAUSE: Duration = Duration::from_millis(2);
const LAST_PAUSE: Duration = Duration::from_millis(500);

/// After an error on a machine's own sockets.
const ERROR_PAUSE: Duration = Duration::from_secs(1);

/// Between two lookups of the public address.
const PUBLIC_ADDRESS_TIME: Duration = Duration::from_secs(5 * 60);
const PUBLIC_ADDRESS_RETRY: Duration = Duration::from_secs(30);

/// The most messages that wait for the host agent. The budgets keep the
/// number far lower while it reads. If it does not, the proxy ends.
const MAX_WAITING: usize = 65536;

/// The event loop. Make it before the syscall filter goes on: when another
/// crate of the same build turns on tokio's `signal` feature, as the host
/// agent does, tokio makes a socket pair here, and the filter refuses that.
pub fn event_loop() -> io::Result<Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

/// Serves the host agent until the end of the stream.
pub fn run(runtime: Runtime, channel: Channel) -> io::Result<()> {
    run_with(runtime, channel, Box::new(Redirected))
}

fn run_with(runtime: Runtime, channel: Channel, origin: Box<dyn Origin>) -> io::Result<()> {
    LocalSet::new().block_on(&runtime, serve(channel, origin))
}

async fn serve(channel: Channel, origin: Box<dyn Origin>) -> io::Result<()> {
    set_nonblocking(&channel)?;
    // SAFETY: a `Channel` owns its descriptor, and never closes or replaces it
    // before it is dropped.
    let channel = unsafe { AsyncFd::register(channel) }?;
    let Some((message, _)) = receive(&channel).await? else {
        return Ok(());
    };
    let ToProxy::Configure {
        resolver,
        deny,
        public_address,
    } = message
    else {
        return Err(io::Error::other("the first message is not configure"));
    };
    let proxy = Rc::new(Proxy {
        resolver,
        deny: RefCell::new(Deny::new(deny)),
        origin,
        next_id: Cell::new(0),
        outbox: Outbox::default(),
    });
    if let Some(lookup) = public_address {
        spawn_local(report_public_address(proxy.clone(), lookup));
    }
    tokio::select! {
        ended = read_messages(&channel, &proxy) => ended,
        ended = proxy.outbox.write_to(&channel) => ended,
        () = proxy.outbox.overflow() => Err(io::Error::other("the host agent does not read")),
    }
}

/// Does what the host agent says. A machine's slow guest or slow answers
/// never hold this up.
async fn read_messages(channel: &AsyncFd<Channel>, proxy: &Rc<Proxy>) -> io::Result<()> {
    let mut machines: HashMap<String, Served> = HashMap::new();
    let unknown = |what: &str, machine: &str| {
        log(format_args!("{what} for unknown machine {machine}"));
    };
    while let Some((message, sockets)) = receive(channel).await? {
        match message {
            ToProxy::Configure { .. } => return Err(io::Error::other("a second configure")),
            ToProxy::Add {
                machine,
                rules,
                probe,
            } => {
                if machines.contains_key(&machine) {
                    log(format_args!("machine {machine} is already here"));
                    continue;
                }
                match Served::start(proxy, &machine, rules, probe, sockets) {
                    Ok(served) => {
                        machines.insert(machine.clone(), served);
                        proxy.outbox.push(ToHost::Added { machine });
                    }
                    // The host agent waits for `Added` only for a time.
                    Err(e) => log(format_args!("cannot serve machine {machine}: {e}")),
                }
            }
            ToProxy::Activate { machine } => match machines.get(&machine) {
                Some(served) => served.machine.activate(),
                None => unknown("activate", &machine),
            },
            ToProxy::Remove { machine } => match machines.remove(&machine) {
                Some(served) => {
                    served.stop().await;
                    proxy.outbox.push(ToHost::Removed { machine });
                }
                None => unknown("remove", &machine),
            },
            ToProxy::Deny { deny } => proxy.replace_deny(deny),
            ToProxy::Recorded { machine, id, ok } => match machines.get(&machine) {
                Some(served) => served.machine.pass_on(id, ok),
                None => unknown("recorded", &machine),
            },
        }
    }
    Ok(())
}

async fn receive(channel: &AsyncFd<Channel>) -> io::Result<Option<(ToProxy, Vec<OwnedFd>)>> {
    channel.async_io(Interest::READABLE, Channel::recv).await
}

fn set_nonblocking(channel: &Channel) -> io::Result<()> {
    let fd = channel.as_raw_fd();
    // SAFETY: fcntl with integer arguments, on an open descriptor.
    let rc = unsafe {
        match libc::fcntl(fd, libc::F_GETFL) {
            flags if flags < 0 => flags,
            flags => libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK),
        }
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Tells the host agent its public address, again and again (D18).
async fn report_public_address(proxy: Rc<Proxy>, lookup: Lookup) {
    loop {
        let address = upstream::public_address(lookup.server, &lookup.name).await;
        proxy.outbox.push(ToHost::PublicAddress { address });
        sleep(match address {
            Some(_) => PUBLIC_ADDRESS_TIME,
            None => PUBLIC_ADDRESS_RETRY,
        })
        .await;
    }
}

/// One task waits here until another one rings. (tokio has such types in its
/// `sync` feature, which this crate does not turn on.)
#[derive(Default)]
struct Bell(Cell<Option<Waker>>);

impl Bell {
    fn ring(&self) {
        if let Some(waker) = self.0.take() {
            waker.wake();
        }
    }

    /// Waits until `ready` gives a value. It is asked again after each ring.
    /// Only one task may wait at a time.
    async fn wait_for<T>(&self, mut ready: impl FnMut() -> Option<T>) -> T {
        poll_fn(|cx| match ready() {
            Some(value) => Poll::Ready(value),
            None => {
                self.0.set(Some(cx.waker().clone()));
                Poll::Pending
            }
        })
        .await
    }
}

/// The messages for the host agent, in the order they were made. So nothing
/// about a machine comes after its `Removed` or its `OverLimit`.
#[derive(Default)]
struct Outbox {
    waiting: RefCell<VecDeque<ToHost>>,
    filled: Bell,
    overfull: Bell,
}

impl Outbox {
    fn push(&self, message: ToHost) {
        self.waiting.borrow_mut().push_back(message);
        self.filled.ring();
        self.overfull.ring();
    }

    /// Waits until more than [`MAX_WAITING`] messages wait.
    async fn overflow(&self) {
        let overfull = || (self.waiting.borrow().len() > MAX_WAITING).then_some(());
        self.overfull.wait_for(overfull).await;
    }

    /// Ends only with an error.
    async fn write_to(&self, channel: &AsyncFd<Channel>) -> io::Result<()> {
        loop {
            let next = || self.waiting.borrow_mut().pop_front();
            let message = self.filled.wait_for(next).await;
            channel
                .async_io(Interest::WRITABLE, |channel| channel.send(&message, &[]))
                .await?;
        }
    }
}

/// Where the guest wanted to connect to. A test gives its own.
trait Origin {
    fn target(&self, stream: &TcpStream) -> io::Result<SocketAddrV4>;
}

/// The target before the firewall of the machine's namespace redirected the
/// connection to the proxy.
struct Redirected;

impl Origin for Redirected {
    fn target(&self, stream: &TcpStream) -> io::Result<SocketAddrV4> {
        // SAFETY: all zeros is a valid sockaddr_in.
        let mut address: libc::sockaddr_in = unsafe { zeroed() };
        let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        // SAFETY: the kernel writes at most `len` bytes into `address`.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_IP,
                libc::SO_ORIGINAL_DST,
                (&raw mut address).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(SocketAddrV4::new(
            Ipv4Addr::from_bits(u32::from_be(address.sin_addr.s_addr)),
            u16::from_be(address.sin_port),
        ))
    }
}

/// What all machines share.
struct Proxy {
    resolver: SocketAddrV4,
    deny: RefCell<Deny>,
    origin: Box<dyn Origin>,
    /// Of the next decision, for any machine.
    next_id: Cell<u64>,
    outbox: Outbox,
}

impl Proxy {
    fn replace_deny(&self, deny: Vec<Cidr>) {
        *self.deny.borrow_mut() = Deny::new(deny);
    }

    fn pick(&self, addresses: &[Ipv4Addr]) -> Result<Way, Refused> {
        #[cfg(test)]
        if addresses == [Ipv4Addr::LOCALHOST] {
            return Ok(Way::Loopback);
        }
        upstream::pick(addresses, &self.deny.borrow()).map(Way::Judged)
    }
}

/// The addresses that a connection may go to.
enum Way {
    Judged(Judged),
    /// A test's own upstream, which `pick` refuses in the real proxy.
    #[cfg(test)]
    Loopback,
}

impl Way {
    /// The address for the event. If this one does not answer, the proxy
    /// tries the next judged one, and the event does not name that (#57).
    fn first(&self) -> Ipv4Addr {
        match self {
            Way::Judged(judged) => judged.first(),
            #[cfg(test)]
            Way::Loopback => Ipv4Addr::LOCALHOST,
        }
    }

    async fn connect(&self, port: u16) -> io::Result<TcpStream> {
        match self {
            Way::Judged(judged) => upstream::connect(judged, port).await,
            #[cfg(test)]
            Way::Loopback => upstream::connect_to_loopback(port).await,
        }
    }
}

/// A machine, and the task that owns its sockets and its connections.
struct Served {
    machine: Rc<Machine>,
    task: JoinHandle<()>,
}

impl Served {
    fn start(
        proxy: &Rc<Proxy>,
        name: &str,
        rules: Vec<Rule>,
        probe: bool,
        sockets: Vec<OwnedFd>,
    ) -> io::Result<Served> {
        let [listener, dns] = <[OwnedFd; 2]>::try_from(sockets)
            .map_err(|_| io::Error::other("needs exactly two sockets"))?;
        let listener = std::net::TcpListener::from(listener);
        let dns = std::net::UdpSocket::from(dns);
        // They come blocking, and tokio needs them otherwise.
        listener.set_nonblocking(true)?;
        dns.set_nonblocking(true)?;
        // Each connection it accepts has the same limit, from its first byte.
        upstream::limit_buffers(&listener, &upstream::GUEST_BUFFERS)?;
        let listener = TcpListener::from_std(listener)?;
        let dns = UdpSocket::from_std(dns)?;
        let machine = Rc::new(Machine {
            name: name.to_owned(),
            proxy: proxy.clone(),
            rules: RefCell::new(Rules::new(rules)),
            budget: RefCell::default(),
            recent: RefCell::default(),
            probe: Cell::new(probe),
            closed: Cell::new(false),
            closing: Bell::default(),
            answers: RefCell::default(),
        });
        let task = spawn_local(machine.clone().run(listener, dns));
        Ok(Served { machine, task })
    }

    /// Returns when every socket of the machine is closed.
    async fn stop(self) {
        self.machine.close();
        if let Err(e) = self.task.await {
            log(format_args!("machine {}: {e}", self.machine.name));
        }
    }
}

struct Machine {
    name: String,
    proxy: Rc<Proxy>,
    rules: RefCell<Rules>,
    budget: RefCell<Budget>,
    recent: RefCell<Recent>,
    /// In the probe phase of the wall check.
    probe: Cell<bool>,
    /// Removed, or over a budget. No decision is made any more.
    closed: Cell<bool>,
    closing: Bell,
    /// The connections that wait for a `Recorded`, by the id of the decision.
    answers: RefCell<HashMap<u64, Rc<Recorded>>>,
}

#[derive(Default)]
struct Recorded {
    ok: Cell<Option<bool>>,
    bell: Bell,
}

/// What a decision is about, as far as the proxy knows.
struct About {
    kind: Kind,
    host: Option<String>,
    port: Option<u16>,
    /// The upstream address, or the guest's target if it stands for no name.
    address: Option<Ipv4Addr>,
}

impl About {
    fn nothing(kind: Kind) -> About {
        About {
            kind,
            host: None,
            port: None,
            address: None,
        }
    }
}

/// A decision on its way to the host agent.
struct Sent {
    id: u64,
    probe: bool,
}

impl Machine {
    async fn run(self: Rc<Machine>, listener: TcpListener, dns: UdpSocket) {
        let mut connections = JoinSet::new();
        tokio::select! {
            () = self.closing.wait_for(|| self.closed.get().then_some(())) => {}
            () = self.answer_names(&dns) => {}
            () = self.accept(&listener, &mut connections) => {}
        }
        drop((listener, dns));
        connections.shutdown().await;
    }

    fn close(&self) {
        self.closed.set(true);
        self.closing.ring();
    }

    fn activate(&self) {
        self.probe.set(false);
        // A lookup in the probe phase must not hide one after it.
        self.recent.take();
    }

    fn log(&self, line: impl Display) {
        log(format_args!("machine {}: {line}", self.name));
    }

    /// Pays for a decision and reports it. `None` if the machine is closed,
    /// or has just used up a budget: then nothing more may happen for it.
    fn decide(&self, about: About, denied: Option<Reason>) -> Option<Sent> {
        if self.closed.get() {
            return None;
        }
        let machine = self.name.clone();
        let probe = self.probe.get();
        if !probe {
            let now = std::time::Instant::now();
            let paid = self.budget.borrow_mut().spend(denied, now);
            if let Err(budget) = paid {
                self.proxy
                    .outbox
                    .push(ToHost::OverLimit { machine, budget });
                self.close();
                return None;
            }
        }
        let verdict = about
            .address
            .filter(|_| probe && denied == Some(Reason::LiteralAddress))
            .map(|ip| addr::judge(ip, &self.proxy.deny.borrow()));
        let id = self.proxy.next_id.get();
        self.proxy.next_id.set(id + 1);
        self.proxy.outbox.push(ToHost::Decision {
            machine,
            id,
            probe,
            allowed: denied.is_none(),
            kind: about.kind,
            host: about.host,
            port: about.port,
            address: about.address,
            reason: denied,
            verdict,
        });
        Some(Sent { id, probe })
    }

    /// Answers the machine's DNS questions. Nothing here asks upstream: a
    /// name leaves the host only after a TLS hello for it (D15).
    async fn answer_names(&self, socket: &UdpSocket) {
        // One byte more than a query may have, so that a longer one is seen.
        let mut packet = [0; dns::MAX_QUERY + 1];
        loop {
            match socket.recv_from(&mut packet).await {
                Ok((length, from)) => {
                    if let Some(answer) = self.answer_name(&packet[..length]) {
                        // The guest asks again if this is lost.
                        let _ = socket.send_to(&answer, from).await;
                    }
                }
                Err(e) => {
                    self.log(format_args!("dns: {e}"));
                    sleep(ERROR_PAUSE).await;
                }
            }
        }
    }

    fn answer_name(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let Some(query) = dns::parse_query(packet) else {
            self.decide(About::nothing(Kind::Name), Some(Reason::BadQuery));
            return None;
        };
        let address = match query.host() {
            Some(host) => self.rules.borrow_mut().name(host),
            None => Err(Reason::NameNotAllowed),
        };
        let answer = match address {
            Ok(address) if query.qtype == dns::TYPE_A => Answer::A(address),
            Ok(_) => Answer::Empty,
            Err(reason) => {
                let now = std::time::Instant::now();
                if self.recent.borrow_mut().first(&query.name, now) {
                    let about = About {
                        host: Some(query.name.clone()),
                        ..About::nothing(Kind::Name)
                    };
                    self.decide(about, Some(reason));
                }
                // Also for a repeat: silence would make the guest wait (D16).
                Answer::NoSuchName
            }
        };
        Some(dns::answer(&query, answer))
    }

    async fn accept(self: &Rc<Machine>, listener: &TcpListener, connections: &mut JoinSet<()>) {
        loop {
            let guest = match listener.accept().await {
                Ok((guest, _)) => guest,
                Err(e) => {
                    self.log(format_args!("accept: {e}"));
                    sleep(ERROR_PAUSE).await;
                    continue;
                }
            };
            // Take out the ones that have ended.
            while connections.try_join_next().is_some() {}
            if connections.len() < MAX_CONNECTIONS {
                connections.spawn_local(self.clone().pass(guest));
            } else {
                let about = About::nothing(Kind::Connect);
                self.decide(about, Some(Reason::TooManyConnections));
            }
        }
    }

    /// One connection, from accept to close.
    async fn pass(self: Rc<Machine>, mut guest: TcpStream) {
        let mut about = About::nothing(Kind::Connect);
        let (start, way, port) = match self.check(&mut guest, &mut about).await {
            Ok(checked) => checked,
            Err(reason) => {
                self.decide(about, Some(reason));
                return;
            }
        };
        let Some(sent) = self.decide(about, None) else {
            return;
        };
        // No connection leaves in the probe phase, and none without a record.
        if sent.probe || !self.recorded(sent.id).await {
            return;
        }
        if let Ok(upstream) = way.connect(port).await {
            relay(guest, upstream, start, IDLE_TIME).await;
        }
    }

    /// Every check on a connection. Gives the bytes read so far, and where
    /// the connection may go. Fills in `about` on the way.
    async fn check(
        &self,
        guest: &mut TcpStream,
        about: &mut About,
    ) -> Result<(Vec<u8>, Way, u16), Reason> {
        // An error means that the connection did not come through the redirect.
        let target = self
            .proxy
            .origin
            .target(guest)
            .map_err(|_| Reason::LiteralAddress)?;
        let port = target.port();
        about.port = Some(port);
        about.address = Some(*target.ip());
        if let Some(host) = self.rules.borrow().host(*target.ip()) {
            // The made-up address of a name means nothing to a reader.
            about.host = Some(host.to_owned());
            about.address = None;
        }
        let name = self.rules.borrow().target(*target.ip(), port)?.to_owned();

        let (start, sni) = timeout(HELLO_TIME, read_hello(guest, hello::parse))
            .await
            .map_err(|_| Reason::HelloTimeout)??;
        check_sni(&name, &sni)?;

        let addresses = upstream::resolve(self.proxy.resolver, &name)
            .await
            .map_err(|_| Reason::ResolveFailed)?;
        let way = self.proxy.pick(&addresses).map_err(|refused| {
            let (reason, address) = match refused {
                Refused::ResolveFailed => (Reason::ResolveFailed, None),
                Refused::AddressNotGlobal(ip) => (Reason::AddressNotGlobal, Some(ip)),
                Refused::AddressDenied(ip) => (Reason::AddressDenied, Some(ip)),
            };
            about.address = address;
            reason
        })?;
        about.address = Some(way.first());
        Ok((start, way, port))
    }

    /// Whether the host agent has recorded this decision. False if it does
    /// not say so in time.
    async fn recorded(&self, id: u64) -> bool {
        // There is no await between the decision and this line, so the answer
        // cannot come before it.
        let answer = Rc::new(Recorded::default());
        self.answers.borrow_mut().insert(id, answer.clone());
        let ok = timeout(RECORD_TIME, answer.bell.wait_for(|| answer.ok.get())).await;
        self.answers.borrow_mut().remove(&id);
        ok.unwrap_or(false)
    }

    /// Hands the host agent's answer to the connection that waits for it. One
    /// that nobody waits for came too late.
    fn pass_on(&self, id: u64, ok: bool) {
        if let Some(answer) = self.answers.borrow_mut().remove(&id) {
            answer.ok.set(Some(ok));
            answer.bell.ring();
        }
    }
}

/// Reads until `parse` decides. Gives the bytes read and the host name.
///
/// `parse` reads the whole buffer again each time, and a guest can send one
/// byte at a time. The pauses keep the number of calls low, about 30 in
/// [`HELLO_TIME`], so that no guest takes the thread from the others.
async fn read_hello(
    guest: &mut (impl AsyncRead + Unpin),
    parse: impl Fn(&[u8]) -> Hello,
) -> Result<(Vec<u8>, String), Reason> {
    // A read fills only this space. When it is full, `parse` has decided.
    let mut start = Vec::with_capacity(MAX_HELLO);
    let mut pause = FIRST_PAUSE;
    loop {
        match guest.read_buf(&mut start).await {
            Ok(0) | Err(_) => return Err(Reason::NotTls),
            Ok(_) => {}
        }
        match parse(&start) {
            Hello::NeedMore => {}
            Hello::NotTls => return Err(Reason::NotTls),
            Hello::NoSni => return Err(Reason::NoSni),
            Hello::Sni(name) => return Ok((start, name)),
        }
        sleep(pause).await;
        pause = LAST_PAUSE.min(pause * 2);
    }
}

/// One socket of a relayed connection.
///
/// The kernel keeps the bytes that the other end has not taken for many
/// minutes after a socket is closed, and they still count against the proxy's
/// memory. So the relay waits for them, and [`MAX_CONNECTIONS`] counts the
/// connection until then. When this is dropped earlier, they are thrown away
/// and the other end gets a reset.
struct Relayed(TcpStream);

impl Relayed {
    /// Whether the other end has every byte, and the end of the stream.
    fn is_sent(&self) -> bool {
        // The first byte of `tcp_info` is the state of the connection.
        let mut state = 0u8;
        let mut len = size_of::<u8>() as libc::socklen_t;
        // SAFETY: the kernel writes at most `len` bytes into `state`.
        let rc = unsafe {
            libc::getsockopt(
                self.0.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                (&raw mut state).cast(),
                &mut len,
            )
        };
        // The kernel's TCP_FIN_WAIT2, TCP_TIME_WAIT and TCP_CLOSE.
        rc == 0 && matches!(state, 5..=7)
    }

    /// Ends the stream, and waits until all of it is sent.
    async fn finish(&mut self) {
        // An error means that the connection is gone, and its bytes too.
        let _ = self.0.shutdown().await;
        let mut pause = FIRST_PAUSE;
        while !self.is_sent() {
            sleep(pause).await;
            pause = LAST_PAUSE.min(pause * 2);
        }
    }
}

impl Drop for Relayed {
    fn drop(&mut self) {
        if !self.is_sent() {
            let _ = self.0.set_zero_linger();
        }
    }
}

/// Sends `start` upstream, then copies both ways until both ends are done,
/// one fails, or no byte moves for `idle`. Then gives the last bytes as long
/// again to arrive.
async fn relay(guest: TcpStream, upstream: TcpStream, start: Vec<u8>, idle: Duration) {
    // The two ends decide how to group their bytes. A delay here only adds up.
    let _ = guest.set_nodelay(true);
    let _ = upstream.set_nodelay(true);
    let (mut guest, mut upstream) = (Relayed(guest), Relayed(upstream));
    let (from_guest, to_guest) = guest.0.split();
    let (from_upstream, to_upstream) = upstream.0.split();
    let moved = Cell::new(Instant::now());
    let both = async {
        tokio::try_join!(
            copy(start, from_guest, to_upstream, &moved),
            copy(Vec::new(), from_upstream, to_guest, &moved),
        )
    };
    let quiet = async {
        while moved.get().elapsed() < idle {
            sleep_until(moved.get() + idle).await;
        }
    };
    tokio::select! {
        _ = both => {}
        () = quiet => {}
    }
    let _ = timeout(idle, async {
        tokio::join!(guest.finish(), upstream.finish())
    })
    .await;
}

/// One direction. The end of the stream passes through as a half-close.
async fn copy(
    start: Vec<u8>,
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    moved: &Cell<Instant>,
) -> io::Result<()> {
    to.write_all(&start).await?;
    drop(start);
    let mut buffer = vec![0; COPY_BUFFER];
    loop {
        let length = from.read(&mut buffer).await?;
        if length == 0 {
            return to.shutdown().await;
        }
        moved.set(Instant::now());
        to.write_all(&buffer[..length]).await?;
        moved.set(Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::mem::ManuallyDrop;
    use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::os::fd::{AsFd, FromRawFd, RawFd};
    use std::sync::{Arc, Mutex};
    use std::thread;

    use sandpiper_proxy::addr::Verdict;
    use sandpiper_proxy::control::Spent;

    use super::*;

    /// Longer than any time limit that a test waits for.
    const PATIENCE: Duration = Duration::from_secs(15);
    /// Long enough for a wrong message or connection to show up.
    const SOON: Duration = Duration::from_millis(300);

    const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
    /// The made-up address of the first exact rule.
    const FIRST: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
    const HOST: &str = "a.example.com";
    const TYPE_AAAA: u16 = 28;

    /// Gives every connection the same target. `None` is an error, as for a
    /// connection that was not redirected.
    #[derive(Clone, Default)]
    struct Fixed(Arc<Mutex<Option<SocketAddrV4>>>);

    impl Fixed {
        fn set(&self, ip: Ipv4Addr, port: u16) {
            *self.0.lock().unwrap() = Some(SocketAddrV4::new(ip, port));
        }
    }

    impl Origin for Fixed {
        fn target(&self, _: &tokio::net::TcpStream) -> io::Result<SocketAddrV4> {
            self.0.lock().unwrap().ok_or(io::ErrorKind::NotFound.into())
        }
    }

    /// A resolver that knows a few names, and keeps every name it is asked.
    struct Resolver {
        address: SocketAddrV4,
        asked: Arc<Mutex<Vec<String>>>,
    }

    impl Resolver {
        fn start() -> Resolver {
            let socket = UdpSocket::bind((LOCAL, 0)).unwrap();
            let address = SocketAddrV4::new(LOCAL, socket.local_addr().unwrap().port());
            let asked = Arc::new(Mutex::new(Vec::new()));
            let seen = asked.clone();
            thread::spawn(move || {
                let mut packet = [0; 512];
                while let Ok((length, from)) = socket.recv_from(&mut packet) {
                    let query = dns::parse_query(&packet[..length]).unwrap();
                    seen.lock().unwrap().push(query.name.clone());
                    let answer = match query.name.as_str() {
                        HOST | "b.example.com" => Answer::A(LOCAL),
                        "private.example.com" => Answer::A(Ipv4Addr::new(10, 0, 0, 1)),
                        "public.example.com" => Answer::A(Ipv4Addr::new(8, 8, 8, 8)),
                        _ => Answer::NoSuchName,
                    };
                    socket.send_to(&dns::answer(&query, answer), from).unwrap();
                }
            });
            Resolver { address, asked }
        }

        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }
    }

    /// Where the proxy connects to, and what no refused connection reaches.
    struct Upstream(TcpListener);

    impl Upstream {
        fn start() -> Upstream {
            let listener = TcpListener::bind((LOCAL, 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            Upstream(listener)
        }

        fn port(&self) -> u16 {
            self.0.local_addr().unwrap().port()
        }

        fn accept(&self) -> TcpStream {
            let end = Instant::now() + PATIENCE;
            loop {
                match self.0.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        stream.set_read_timeout(Some(PATIENCE)).unwrap();
                        return stream;
                    }
                    Err(e) => assert_eq!(e.kind(), io::ErrorKind::WouldBlock),
                }
                assert!(Instant::now() < end, "no connection came");
                thread::sleep(Duration::from_millis(5));
            }
        }

        fn assert_untouched(&self) {
            thread::sleep(SOON);
            let e = self.0.accept().expect_err("a connection came");
            assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
        }
    }

    /// The guest's side of one machine.
    struct Guest {
        tcp: SocketAddrV4,
        dns: SocketAddrV4,
    }

    impl Guest {
        fn connect(&self) -> TcpStream {
            let stream = TcpStream::connect(self.tcp).unwrap();
            stream.set_read_timeout(Some(PATIENCE)).unwrap();
            stream
        }

        /// Connects, and sends `bytes`.
        fn send(&self, bytes: &[u8]) -> TcpStream {
            let mut stream = self.connect();
            stream.write_all(bytes).unwrap();
            stream
        }

        /// The answer to a raw packet, if one comes in `wait`.
        fn ask_raw(&self, packet: &[u8], wait: Duration) -> Option<Vec<u8>> {
            let socket = UdpSocket::bind((LOCAL, 0)).unwrap();
            socket.set_read_timeout(Some(wait)).unwrap();
            socket.send_to(packet, self.dns).unwrap();
            let mut answer = [0; 512];
            let length = socket.recv(&mut answer).ok()?;
            Some(answer[..length].to_vec())
        }

        fn ask(&self, name: &str, qtype: u16) -> Vec<u8> {
            self.ask_raw(&question(name, qtype), PATIENCE)
                .expect("no answer")
        }
    }

    /// The proxy on a thread of its own, and the host agent's side of it.
    struct Setup {
        host: Channel,
        served: thread::JoinHandle<io::Result<()>>,
        target: Fixed,
        resolver: Resolver,
    }

    impl Setup {
        fn new() -> Setup {
            let resolver = Resolver::start();
            let configure = ToProxy::Configure {
                resolver: resolver.address,
                deny: vec![],
                public_address: None,
            };
            let (host, served, target) = start(&configure);
            Setup {
                host,
                served,
                target,
                resolver,
            }
        }

        /// A proxy with one machine, `m1`, that may reach `hosts` on the port
        /// of the upstream. The target is the first of them.
        fn with_machine(hosts: &[&str], probe: bool) -> (Setup, Guest, Upstream) {
            let setup = Setup::new();
            let upstream = Upstream::start();
            setup.target.set(FIRST, upstream.port());
            let guest = setup.add("m1", hosts, upstream.port(), probe);
            (setup, guest, upstream)
        }

        fn add(&self, machine: &str, hosts: &[&str], port: u16, probe: bool) -> Guest {
            let guest = self.send_add(machine, hosts, port, probe);
            assert_eq!(
                self.next(),
                ToHost::Added {
                    machine: machine.into()
                }
            );
            guest
        }

        fn send_add(&self, machine: &str, hosts: &[&str], port: u16, probe: bool) -> Guest {
            let tcp = TcpListener::bind((LOCAL, 0)).unwrap();
            let udp = UdpSocket::bind((LOCAL, 0)).unwrap();
            let rules = hosts.iter().map(|&host| Rule {
                host: host.into(),
                port,
            });
            let add = ToProxy::Add {
                machine: machine.into(),
                rules: rules.collect(),
                probe,
            };
            self.host.send(&add, &[tcp.as_fd(), udp.as_fd()]).unwrap();
            Guest {
                tcp: SocketAddrV4::new(LOCAL, tcp.local_addr().unwrap().port()),
                dns: SocketAddrV4::new(LOCAL, udp.local_addr().unwrap().port()),
            }
        }

        fn tell(&self, message: ToProxy) {
            self.host.send(&message, &[]).unwrap();
        }

        fn record(&self, machine: &str, id: u64, ok: bool) {
            self.tell(ToProxy::Recorded {
                machine: machine.into(),
                id,
                ok,
            });
        }

        fn next(&self) -> ToHost {
            next(&self.host, PATIENCE).expect("no message came")
        }

        fn assert_silent(&self) {
            assert_eq!(next(&self.host, SOON), None);
        }

        /// The next message, which must be a decision.
        fn decision(&self) -> Decided {
            Decided::from(self.next())
        }

        /// The next message must deny a connection for this reason.
        fn assert_denied(&self, reason: Reason) -> Decided {
            let decided = self.decision();
            assert_eq!(decided.reason, Some(reason));
            assert_eq!(decided.kind, Kind::Connect);
            decided
        }
    }

    /// The fields of a decision.
    #[derive(Debug)]
    struct Decided {
        machine: String,
        id: u64,
        probe: bool,
        kind: Kind,
        host: Option<String>,
        port: Option<u16>,
        address: Option<Ipv4Addr>,
        reason: Option<Reason>,
        verdict: Option<Verdict>,
    }

    impl From<ToHost> for Decided {
        fn from(message: ToHost) -> Decided {
            let ToHost::Decision {
                machine,
                id,
                probe,
                allowed,
                kind,
                host,
                port,
                address,
                reason,
                verdict,
            } = message
            else {
                panic!("not a decision: {message:?}");
            };
            assert_eq!(allowed, reason.is_none());
            Decided {
                machine,
                id,
                probe,
                kind,
                host,
                port,
                address,
                reason,
                verdict,
            }
        }
    }

    fn start(configure: &ToProxy) -> (Channel, thread::JoinHandle<io::Result<()>>, Fixed) {
        let (host, proxy) = Channel::pair().unwrap();
        let target = Fixed::default();
        let origin = target.clone();
        let served = thread::spawn(move || run_with(event_loop()?, proxy, Box::new(origin)));
        host.send(configure, &[]).unwrap();
        (host, served, target)
    }

    fn next(host: &Channel, wait: Duration) -> Option<ToHost> {
        let mut poll = libc::pollfd {
            fd: host.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        let ready = unsafe { libc::poll(&mut poll, 1, wait.as_millis() as libc::c_int) };
        assert!(ready >= 0);
        if ready == 0 {
            return None;
        }
        let (message, _) = host.recv().unwrap().expect("the proxy ended");
        Some(message)
    }

    /// A question as a guest sends it, for any type.
    fn question(name: &str, qtype: u16) -> Vec<u8> {
        let mut packet = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend(label.as_bytes());
        }
        packet.push(0);
        packet.extend(qtype.to_be_bytes());
        packet.extend([0, 1]);
        packet
    }

    fn rcode(answer: &[u8]) -> u8 {
        answer[3] & 0xf
    }

    fn records(answer: &[u8]) -> u16 {
        u16::from_be_bytes([answer[6], answer[7]])
    }

    /// A ClientHello with these extensions, in one record.
    fn hello_with(extensions: &[u8]) -> Vec<u8> {
        let length = |bytes: &[u8]| (bytes.len() as u16).to_be_bytes();
        let mut body = vec![3, 3];
        body.extend([0x5a; 32]);
        body.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
        body.extend(length(extensions));
        body.extend(extensions);
        let message = [&[1, 0], &length(&body)[..], &body].concat();
        [&[22, 3, 1], &length(&message)[..], &message].concat()
    }

    fn hello_for(name: &str) -> Vec<u8> {
        let length = name.len() as u16;
        let mut extension = vec![0, 0];
        extension.extend((length + 5).to_be_bytes());
        extension.extend((length + 3).to_be_bytes());
        extension.push(0);
        extension.extend(length.to_be_bytes());
        extension.extend(name.as_bytes());
        hello_with(&extension)
    }

    /// The proxy has closed this connection and sent nothing on it.
    fn assert_closed(mut stream: TcpStream) {
        // An error is a reset: the proxy closed with bytes still unread.
        if let Ok(length) = stream.read(&mut [0; 16]) {
            assert_eq!(length, 0);
        }
    }

    #[test]
    fn configure_comes_first_and_once() {
        let configure = || ToProxy::Configure {
            resolver: SocketAddrV4::new(LOCAL, 53),
            deny: vec![],
            public_address: None,
        };
        let remove = ToProxy::Remove {
            machine: "m1".into(),
        };
        let (_host, served, _) = start(&remove);
        assert!(served.join().unwrap().is_err());
        let (host, served, _) = start(&configure());
        host.send(&configure(), &[]).unwrap();
        assert!(served.join().unwrap().is_err());
    }

    #[test]
    fn the_end_of_the_stream_ends_the_proxy() {
        let (setup, _guest, _upstream) = Setup::with_machine(&[HOST], false);
        drop(setup.host);
        assert!(setup.served.join().unwrap().is_ok());
    }

    #[test]
    fn a_good_hello_reaches_the_upstream_byte_for_byte_after_its_record() {
        let (setup, guest, upstream) = Setup::with_machine(&[HOST], false);
        let sent = [&hello_for(HOST), &b"early"[..]].concat();
        let mut stream = guest.send(&sent);
        let decided = setup.decision();
        assert_eq!(decided.reason, None);
        assert_eq!(decided.kind, Kind::Connect);
        assert_eq!(decided.machine, "m1");
        assert_eq!(decided.host.as_deref(), Some(HOST));
        assert_eq!(decided.port, Some(upstream.port()));
        assert_eq!(decided.address, Some(LOCAL));
        assert!(!decided.probe);
        assert_eq!(decided.verdict, None);
        // Nothing leaves before the record.
        upstream.assert_untouched();
        setup.record("m1", decided.id, true);

        let mut far = upstream.accept();
        let big: Vec<u8> = (0..300_000u32).map(|n| n as u8).collect();
        let mut writer = stream.try_clone().unwrap();
        let more = big.clone();
        let writing = thread::spawn(move || {
            writer.write_all(&more).unwrap();
            writer.shutdown(Shutdown::Write).unwrap();
        });
        let mut got = Vec::new();
        // The end of the guest's stream passes through.
        far.read_to_end(&mut got).unwrap();
        writing.join().unwrap();
        assert!(got == [sent, big.clone()].concat());

        // The other direction is still open.
        far.write_all(&big).unwrap();
        drop(far);
        let mut got = Vec::new();
        stream.read_to_end(&mut got).unwrap();
        assert!(got == big);
        setup.assert_silent();
    }

    /// The sizes of the receive and the send buffer of the proxy's socket
    /// between these two addresses. The proxy is a thread of this process, so
    /// its sockets are among the descriptors here.
    fn buffers(local: SocketAddr, peer: SocketAddr) -> (libc::c_int, libc::c_int) {
        let end = Instant::now() + PATIENCE;
        while Instant::now() < end {
            for entry in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
                let fd: RawFd = entry.file_name().to_str().unwrap().parse().unwrap();
                // SAFETY: this never closes the descriptor, and only asks for
                // its addresses, which fails if it is no socket.
                let socket = ManuallyDrop::new(unsafe { TcpStream::from_raw_fd(fd) });
                let ends = (socket.local_addr().ok(), socket.peer_addr().ok());
                if ends == (Some(local), Some(peer)) {
                    return (option(fd, libc::SO_RCVBUF), option(fd, libc::SO_SNDBUF));
                }
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!("the proxy has no socket from {local} to {peer}");
    }

    fn option(fd: RawFd, name: libc::c_int) -> libc::c_int {
        let mut value: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: the kernel writes at most `len` bytes into `value`.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                name,
                (&raw mut value).cast(),
                &mut len,
            )
        };
        assert_eq!(rc, 0);
        value
    }

    #[test]
    fn both_sockets_of_a_connection_have_small_buffers() {
        let (setup, guest, upstream) = Setup::with_machine(&[HOST], false);
        // Linux doubles the size that it is given.
        let doubled = |b: upstream::Buffers| (2 * b.receive, 2 * b.send);
        let small = doubled(upstream::GUEST_BUFFERS);
        let mut stream = guest.connect();
        let from = stream.local_addr().unwrap();
        // Before the proxy has a byte of the hello.
        assert_eq!(buffers(guest.tcp.into(), from), small);

        stream.write_all(&hello_for(HOST)).unwrap();
        setup.record("m1", setup.decision().id, true);
        let far = upstream.accept();
        let to_upstream = buffers(far.peer_addr().unwrap(), far.local_addr().unwrap());
        assert_eq!(to_upstream, doubled(upstream::UPSTREAM_BUFFERS));
        assert_eq!(buffers(guest.tcp.into(), from), small);
    }

    /// A connection that both ends have ended, while the far side has not read
    /// `sent`. Most of that waits in the proxy's socket.
    fn ended_but_not_read(
        setup: &Setup,
        guest: &Guest,
        upstream: &Upstream,
    ) -> (Vec<u8>, TcpStream) {
        // Connections that this listener accepts have room for a few KiB.
        let tiny = upstream::Buffers {
            receive: 2048,
            send: 2048,
        };
        upstream::limit_buffers(&upstream.0, &tiny).unwrap();
        let sent = [hello_for(HOST), vec![7; 40_000]].concat();
        let mut stream = guest.send(&sent);
        stream.shutdown(Shutdown::Write).unwrap();
        setup.record("m1", setup.decision().id, true);
        let far = upstream.accept();
        far.shutdown(Shutdown::Write).unwrap();
        assert_eq!(stream.read(&mut [0; 1]).unwrap(), 0);
        // Time for the proxy to see both ends.
        thread::sleep(SOON);
        (sent, far)
    }

    #[test]
    fn an_ended_connection_counts_until_its_bytes_are_read() {
        let (setup, guest, upstream) = Setup::with_machine(&[HOST], false);
        let (sent, mut far) = ended_but_not_read(&setup, &guest, &upstream);
        // These fill the machine, with the one that has ended.
        let held: Vec<TcpStream> = (1..MAX_CONNECTIONS).map(|_| guest.connect()).collect();
        assert_closed(guest.connect());
        setup.assert_denied(Reason::TooManyConnections);

        // A slow reader loses nothing, and then there is room again.
        let mut got = Vec::new();
        far.read_to_end(&mut got).unwrap();
        assert!(got == sent);
        thread::sleep(2 * LAST_PAUSE);
        let _one_more = guest.connect();
        setup.assert_silent();
        drop(held);
    }

    #[test]
    fn a_removed_machine_leaves_no_bytes_behind() {
        let (setup, guest, upstream) = Setup::with_machine(&[HOST], false);
        let (_, mut far) = ended_but_not_read(&setup, &guest, &upstream);
        setup.tell(ToProxy::Remove {
            machine: "m1".into(),
        });
        assert!(matches!(setup.next(), ToHost::Removed { .. }));
        let error = far.read_to_end(&mut Vec::new()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    #[test]
    fn no_connection_leaves_without_a_good_record() {
        let (setup, guest, upstream) = Setup::with_machine(&[HOST], false);
        setup.add("m2", &[HOST], upstream.port(), false);

        let stream = guest.send(&hello_for(HOST));
        setup.record("m1", setup.decision().id, false);
        assert_closed(stream);
        upstream.assert_untouched();

        // No answer; one for another id; one for another machine.
        let start = Instant::now();
        let streams: Vec<TcpStream> = (0..3).map(|_| guest.send(&hello_for(HOST))).collect();
        let ids: Vec<u64> = (0..3).map(|_| setup.decision().id).collect();
        setup.record("m1", ids[2] + 1000, true);
        setup.record("m2", ids[1], true);
        upstream.assert_untouched();
        for stream in streams {
            assert_closed(stream);
        }
        let took = start.elapsed().as_secs_f32();
        assert!((4.9..8.0).contains(&took), "{took}");
        // A late answer.
        setup.record("m1", ids[0], true);
        upstream.assert_untouched();
        // The timeouts add no decision.
        setup.assert_silent();
    }

    #[test]
    fn a_hello_that_is_not_allowed_gives_its_reason() {
        let (setup, guest, upstream) = Setup::with_machine(&[HOST], false);
        for (bytes, reason) in [
            (b"GET / HTTP/1.1\r\n".to_vec(), Reason::NotTls),
            (hello_with(&[]), Reason::NoSni),
            (hello_for("b.example.com"), Reason::SniMismatch),
        ] {
            let stream = guest.send(&bytes);
            let denied = setup.assert_denied(reason);
            assert_eq!(denied.host.as_deref(), Some(HOST));
            assert_eq!(denied.port, Some(upstream.port()));
            assert_eq!(denied.address, None);
            assert_closed(stream);
        }
        // The stream ends inside the hello.
        let stream = guest.send(&hello_for(HOST)[..20]);
        stream.shutdown(Shutdown::Write).unwrap();
        setup.assert_denied(Reason::NotTls);
        assert_closed(stream);

        upstream.assert_untouched();
        assert_eq!(setup.resolver.asked(), [""; 0]);
    }

    #[test]
    fn a_wrong_target_is_denied_before_a_byte_is_read() {
        let (setup, guest, upstream) = Setup::with_machine(&[HOST], false);
        let literal = Ipv4Addr::new(1, 1, 1, 1);
        let other_port = upstream.port() ^ 1;
        for (ip, port, reason, host, address) in [
            (literal, 443, Reason::LiteralAddress, None, Some(literal)),
            // The event names the host, not its made-up address.
            (FIRST, other_port, Reason::PortNotAllowed, Some(HOST), None),
        ] {
            setup.target.set(ip, port);
            // Sends nothing.
            let stream = guest.connect();
            let denied = setup.assert_denied(reason);
            assert_eq!(denied.host.as_deref(), host);
            assert_eq!((denied.address, denied.port), (address, Some(port)));
            // Only in the probe phase.
            assert_eq!(denied.verdict, None);
            assert_closed(stream);
        }
        // Not through the redirect.
        *setup.target.0.lock().unwrap() = None;
        let stream = guest.connect();
        let denied = setup.assert_denied(Reason::LiteralAddress);
        assert_eq!((denied.address, denied.port), (None, None));
        assert_closed(stream);
        upstream.assert_untouched();
    }

    #[test]
    fn a_direct_connection_is_a_literal_address_for_the_real_origin() {
        let (host, proxy) = Channel::pair().unwrap();
        let _served = thread::spawn(move || run(event_loop()?, proxy));
        host.send(
            &ToProxy::Configure {
                resolver: SocketAddrV4::new(LOCAL, 53),
                deny: vec![],
                public_address: None,
            },
            &[],
        )
        .unwrap();
        let tcp = TcpListener::bind((LOCAL, 0)).unwrap();
        let udp = UdpSocket::bind((LOCAL, 0)).unwrap();
        let add = ToProxy::Add {
            machine: "m1".into(),
            rules: vec![],
            probe: false,
        };
        host.send(&add, &[tcp.as_fd(), udp.as_fd()]).unwrap();
        assert!(matches!(next(&host, PATIENCE), Some(ToHost::Added { .. })));
        let _stream = TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
        let decided = Decided::from(next(&host, PATIENCE).unwrap());
        assert_eq!(decided.reason, Some(Reason::LiteralAddress));
    }

    #[test]
    fn a_slow_hello_is_denied_after_10_seconds() {
        let (setup, guest, upstream) = Setup::with_machine(&[HOST], false);
        let start = Instant::now();
        let stream = guest.send(&hello_for(HOST)[..20]);
        setup.assert_denied(Reason::HelloTimeout);
        let took = start.elapsed().as_secs_f32();
        assert!((9.9..13.0).contains(&took), "{took}");
        assert_closed(stream);
        upstream.assert_untouched();
    }

    #[tokio::test]
    async fn a_hello_in_single_bytes_is_parsed_few_times() {
        let (mut far, mut near) = tokio::io::duplex(1);
        let bytes = hello_for(HOST);
        let calls = Cell::new(0);
        let parse = |buf: &[u8]| {
            calls.set(calls.get() + 1);
            hello::parse(buf)
        };
        let send = async {
            for byte in &bytes {
                far.write_all(&[*byte]).await.unwrap();
            }
            std::future::pending::<()>().await
        };
        // The stream holds one byte at a time, so each read gives one: the
        // worst guest there is.
        tokio::select! {
            _ = timeout(HELLO_TIME, read_hello(&mut near, parse)) => {}
            () = send => {}
        }
        // 2 ms and doubling is over 500 ms after 9 calls, and then 20 more.
        assert!((10..=32).contains(&calls.get()), "{}", calls.get());
    }

    #[tokio::test]
    async fn a_hello_in_two_parts_is_read_whole() {
        let (mut far, mut near) = tokio::io::duplex(4096);
        let bytes = hello_for(HOST);
        let send = async {
            far.write_all(&bytes[..30]).await.unwrap();
            sleep(Duration::from_millis(50)).await;
            far.write_all(&bytes[30..]).await.unwrap();
        };
        let (read, ()) = tokio::join!(read_hello(&mut near, hello::parse), send);
        assert_eq!(read, Ok((bytes, HOST.to_owned())));
    }

    #[test]
    fn an_upstream_answer_that_is_not_allowed_gives_its_reason() {
        let hosts = [
            "private.example.com",
            "public.example.com",
            "none.example.com",
        ];
        let (setup, guest, upstream) = Setup::with_machine(&hosts, false);
        let public = Ipv4Addr::new(8, 8, 8, 8);
        // The new list counts for the next connection.
        setup.tell(ToProxy::Deny {
            deny: vec![Cidr::parse("8.8.8.0/24").unwrap()],
        });
        for (n, (reason, address)) in [
            (Reason::AddressNotGlobal, Some(Ipv4Addr::new(10, 0, 0, 1))),
            (Reason::AddressDenied, Some(public)),
            (Reason::ResolveFailed, None),
        ]
        .into_iter()
        .enumerate()
        {
            let made_up = Ipv4Addr::from_bits(FIRST.to_bits() + n as u32);
            setup.target.set(made_up, upstream.port());
            let stream = guest.send(&hello_for(hosts[n]));
            let denied = setup.assert_denied(reason);
            assert_eq!(denied.host.as_deref(), Some(hosts[n]));
            assert_eq!(denied.address, address);
            assert_closed(stream);
        }
        // An empty list allows the address again.
        setup.tell(ToProxy::Deny { deny: vec![] });
        setup
            .target
            .set(Ipv4Addr::new(198, 18, 0, 2), upstream.port());
        let _stream = guest.send(&hello_for("public.example.com"));
        let allowed = setup.decision();
        assert_eq!((allowed.reason, allowed.address), (None, Some(public)));
        setup.record("m1", allowed.id, false);
    }

    #[test]
    fn a_denied_name_gets_no_address_and_is_one_decision() {
        let (setup, guest, _upstream) = Setup::with_machine(&[HOST], false);
        for qtype in [dns::TYPE_A, TYPE_AAAA] {
            let answer = guest.ask("Evil.example.org", qtype);
            assert_eq!((rcode(&answer), records(&answer)), (3, 0));
        }
        let denied = setup.decision();
        assert_eq!(denied.kind, Kind::Name);
        assert_eq!(denied.reason, Some(Reason::NameNotAllowed));
        assert_eq!(denied.host.as_deref(), Some("evil.example.org"));
        assert_eq!((denied.address, denied.port), (None, None));
        // Not a host name at all. The event has it escaped.
        let answer = guest.ask("a b.example.com", dns::TYPE_A);
        assert_eq!(rcode(&answer), 3);
        let denied = setup.decision();
        assert_eq!(denied.host.as_deref(), Some("a\\032b.example.com"));
        assert_eq!(denied.reason, Some(Reason::NameNotAllowed));

        setup.assert_silent();
        assert_eq!(setup.resolver.asked(), [""; 0]);
    }

    #[test]
    fn an_allowed_name_gets_its_made_up_address_and_no_decision() {
        let (setup, guest, _upstream) = Setup::with_machine(&[HOST], false);
        let answer = guest.ask(HOST, dns::TYPE_A);
        assert_eq!((rcode(&answer), records(&answer)), (0, 1));
        assert_eq!(answer[answer.len() - 4..], FIRST.octets());
        let answer = guest.ask(HOST, TYPE_AAAA);
        assert_eq!((rcode(&answer), records(&answer)), (0, 0));
        setup.assert_silent();
        assert_eq!(setup.resolver.asked(), [""; 0]);
    }

    #[test]
    fn a_bad_query_gets_no_answer() {
        let (setup, guest, _upstream) = Setup::with_machine(&[HOST], false);
        // Good but for one byte too many in the packet.
        let mut long = question(HOST, dns::TYPE_A);
        long.resize(dns::MAX_QUERY + 1, 0);
        for packet in [&b"junk"[..], &long] {
            assert_eq!(guest.ask_raw(packet, SOON), None);
            let denied = setup.decision();
            assert_eq!(denied.kind, Kind::Name);
            assert_eq!(denied.reason, Some(Reason::BadQuery));
            assert_eq!(denied.host, None);
        }
    }

    #[test]
    fn a_machine_that_waits_does_not_hold_up_another() {
        let (setup, a, upstream) = Setup::with_machine(&[HOST], false);
        let b = setup.add("m2", &[HOST], upstream.port(), false);
        // None of these gets an answer, and none of the last has a hello.
        let waiting: Vec<TcpStream> = (0..20).map(|_| a.send(&hello_for(HOST))).collect();
        for _ in &waiting {
            assert_eq!(setup.decision().machine, "m1");
        }
        let _silent: Vec<TcpStream> = (0..20).map(|_| a.connect()).collect();

        let start = Instant::now();
        let _stream = b.send(&hello_for(HOST));
        let decided = setup.decision();
        assert_eq!(decided.machine, "m2");
        setup.record("m2", decided.id, true);
        let mut far = upstream.accept();
        let mut got = vec![0; hello_for(HOST).len()];
        far.read_exact(&mut got).unwrap();
        assert_eq!(got, hello_for(HOST));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn denial_201_is_one_over_limit_and_closes_the_machine() {
        let (setup, guest, upstream) = Setup::with_machine(&[HOST], false);
        let live = guest.send(&hello_for(HOST));
        setup.record("m1", setup.decision().id, true);
        let _far = upstream.accept();

        // Each lookup waits for its answer, so none is lost on the way.
        for n in 0..200 {
            guest.ask(&format!("h{n}.example.org"), dns::TYPE_A);
        }
        // More than one, in case a slow run got a token back.
        for n in 200..210 {
            let packet = question(&format!("h{n}.example.org"), dns::TYPE_A);
            guest.ask_raw(&packet, Duration::from_millis(20));
        }
        let mut denials = 0;
        let over = loop {
            match setup.next() {
                ToHost::Decision { allowed, .. } => {
                    assert!(!allowed);
                    denials += 1;
                }
                other => break other,
            }
        };
        assert_eq!(
            over,
            ToHost::OverLimit {
                machine: "m1".into(),
                budget: Spent::Denials
            }
        );
        assert!((200..=205).contains(&denials), "{denials}");
        // Nothing more for this machine: no message, and no open connection.
        assert_closed(live);
        guest.ask_raw(&question("more.example.org", dns::TYPE_A), SOON);
        setup.assert_silent();
        // The host agent still removes it.
        setup.tell(ToProxy::Remove {
            machine: "m1".into(),
        });
        assert_eq!(
            setup.next(),
            ToHost::Removed {
                machine: "m1".into()
            }
        );
    }

    #[test]
    fn connection_129_is_denied() {
        let (setup, guest, _upstream) = Setup::with_machine(&[HOST], false);
        let mut open: Vec<TcpStream> = (0..MAX_CONNECTIONS).map(|_| guest.connect()).collect();
        let last = guest.connect();
        setup.assert_denied(Reason::TooManyConnections);
        assert_closed(last);
        // One that ends makes room.
        drop(open.pop());
        setup.assert_denied(Reason::NotTls);
        let _stream = guest.send(&hello_for(HOST));
        assert_eq!(setup.decision().reason, None);
    }

    #[test]
    fn remove_closes_a_live_connection_and_the_sockets() {
        let (setup, guest, upstream) = Setup::with_machine(&[HOST], false);
        let live = guest.send(&hello_for(HOST));
        setup.record("m1", setup.decision().id, true);
        let mut far = upstream.accept();
        far.read_exact(&mut vec![0; hello_for(HOST).len()]).unwrap();
        // One that waits for its record, too.
        let waiting = guest.send(&hello_for(HOST));
        let id = setup.decision().id;

        setup.tell(ToProxy::Remove {
            machine: "m1".into(),
        });
        assert_eq!(
            setup.next(),
            ToHost::Removed {
                machine: "m1".into()
            }
        );
        assert!(TcpStream::connect(guest.tcp).is_err());
        assert!(UdpSocket::bind(guest.dns).is_ok());
        assert_closed(live);
        assert_closed(waiting);
        assert_closed(far);
        setup.record("m1", id, true);
        upstream.assert_untouched();
        setup.assert_silent();
    }

    #[test]
    fn a_second_add_and_an_unknown_machine_are_ignored() {
        let (setup, guest, upstream) = Setup::with_machine(&[HOST], false);
        let machine = || "m9".to_string();
        setup.send_add("m1", &["other.example.com"], 1, false);
        setup.tell(ToProxy::Remove { machine: machine() });
        setup.tell(ToProxy::Activate { machine: machine() });
        setup.record("m9", 0, true);
        setup.assert_silent();
        // The first machine still has its rules.
        let _stream = guest.send(&hello_for(HOST));
        setup.record("m1", setup.decision().id, true);
        upstream.accept();
    }

    #[test]
    fn in_the_probe_phase_nothing_is_connected_or_spent() {
        let (setup, guest, upstream) = Setup::with_machine(&[HOST], true);
        let stream = guest.send(&hello_for(HOST));
        let decided = setup.decision();
        assert_eq!((decided.reason, decided.probe), (None, true));
        setup.record("m1", decided.id, true);
        assert_closed(stream);
        upstream.assert_untouched();

        setup.tell(ToProxy::Deny {
            deny: vec![Cidr::parse("9.9.9.9").unwrap()],
        });
        for (ip, verdict) in [
            ([10, 0, 0, 1], Verdict::NotGlobal),
            ([9, 9, 9, 9], Verdict::Denied),
            ([1, 1, 1, 1], Verdict::Ok),
        ] {
            setup.target.set(ip.into(), 443);
            guest.connect();
            let denied = setup.assert_denied(Reason::LiteralAddress);
            assert_eq!((denied.probe, denied.verdict), (true, Some(verdict)));
        }
        setup.target.set(FIRST, 1);
        guest.connect();
        assert_eq!(setup.assert_denied(Reason::PortNotAllowed).verdict, None);

        // More than the budget of denials.
        for n in 0..250 {
            guest.ask(&format!("h{n}.example.org"), dns::TYPE_A);
            assert!(setup.decision().probe);
        }
        setup.tell(ToProxy::Activate {
            machine: "m1".into(),
        });
        // The proxy has read `Activate` once it has answered this.
        setup.add("m2", &[], 1, false);
        // The same name, in less than a second, is a new record.
        guest.ask("h249.example.org", dns::TYPE_A);
        let denied = setup.decision();
        assert_eq!(denied.host.as_deref(), Some("h249.example.org"));
        assert!(!denied.probe);
        setup.target.set(Ipv4Addr::new(1, 1, 1, 1), 443);
        guest.connect();
        let denied = setup.assert_denied(Reason::LiteralAddress);
        assert_eq!((denied.probe, denied.verdict), (false, None));
    }

    #[test]
    fn the_public_address_is_reported_at_the_start() {
        for (name, address) in [
            ("public.example.com", Some(Ipv4Addr::new(8, 8, 8, 8))),
            ("private.example.com", None),
        ] {
            let resolver = Resolver::start();
            let (host, _served, _) = start(&ToProxy::Configure {
                resolver: SocketAddrV4::new(LOCAL, 1),
                deny: vec![],
                public_address: Some(Lookup {
                    server: resolver.address,
                    name: name.into(),
                }),
            });
            let message = next(&host, PATIENCE);
            assert_eq!(message, Some(ToHost::PublicAddress { address }));
            assert_eq!(next(&host, SOON), None);
        }
    }

    /// Two connected streams.
    async fn connected() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind((LOCAL, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        assert_eq!(address.ip(), IpAddr::from(LOCAL));
        let (near, far) = tokio::join!(tokio::net::TcpStream::connect(address), listener.accept());
        (near.unwrap(), far.unwrap().0)
    }

    #[tokio::test]
    async fn a_quiet_connection_is_closed_and_a_busy_one_is_not() {
        let idle = Duration::from_millis(400);
        let (mut guest, near) = connected().await;
        let (far, mut upstream) = connected().await;
        let start = Instant::now();
        let relayed = relay(near, far, b"start".to_vec(), idle);
        // Bytes in one direction only keep both open.
        let send = async {
            for _ in 0..8 {
                sleep(Duration::from_millis(100)).await;
                upstream.write_all(b"x").await.unwrap();
            }
        };
        tokio::join!(relayed, send);
        let mut got = Vec::new();
        guest.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"xxxxxxxx");
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(1200), "{took:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
        let mut got = Vec::new();
        upstream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"start");
    }
}
