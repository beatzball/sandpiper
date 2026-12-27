//! The way out (DESIGN.md §7.3): the proxy asks the upstream resolver for a
//! name's addresses itself, judges each one, and connects only to an address
//! that passed. What the guest believes the address to be plays no part.

use std::io;
use std::mem::size_of;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::time::{Instant, timeout, timeout_at};

use sandpiper_proxy::addr::{self, Deny, Verdict};
use sandpiper_proxy::dns::{self, Response};

const TRIES: usize = 2;
/// For one try, with the repeat over TCP in it.
const TRY_TIME: Duration = Duration::from_secs(2);
/// The longest answer that the proxy reads from the resolver.
const MAX_RESPONSE: usize = 4096;

const MAX_JUDGED: usize = 4;
const CONNECT_TIME: Duration = Duration::from_secs(5);
/// For all addresses together.
const CONNECT_TIME_IN_ALL: Duration = Duration::from_secs(10);

/// The sizes that a socket asks for, in bytes. Linux doubles them, and counts
/// its own overhead in the result.
pub struct Buffers {
    pub receive: libc::c_int,
    pub send: libc::c_int,
}

/// Without a limit a buffer grows to several MiB, and all of them count
/// against the memory of the one proxy that every machine shares. With these,
/// a connection holds about 416 KiB in the kernel, so the 128 of a machine
/// hold about 52 MiB. The host agent's limit for the proxy counts on that.
///
/// The guest is on this host, so a small buffer does not slow it down.
pub const GUEST_BUFFERS: Buffers = Buffers {
    receive: 16 * 1024,
    send: 16 * 1024,
};
/// The far side may be 100 ms away, and then the buffer limits the speed.
/// Most machines download more than they upload.
pub const UPSTREAM_BUFFERS: Buffers = Buffers {
    receive: 128 * 1024,
    send: 48 * 1024,
};

/// The resolver gave no usable answer.
#[derive(Debug, PartialEq, Eq)]
pub struct Failed;

/// The IPv4 addresses of `host`, not judged yet. The list can be empty.
///
/// The question leaves the host, so the caller passes only a name that a rule
/// of the machine allows.
pub async fn resolve(resolver: SocketAddrV4, host: &str) -> Result<Vec<Ipv4Addr>, Failed> {
    for _ in 0..TRIES {
        match timeout(TRY_TIME, ask(resolver, host)).await {
            Ok(Ok(Response::Addresses(addresses))) => return Ok(addresses),
            // The resolver has answered. To ask again changes nothing.
            Ok(Ok(_)) => return Err(Failed),
            Ok(Err(_)) | Err(_) => {}
        }
    }
    Err(Failed)
}

/// One try, over UDP and then over TCP if the answer did not fit. Never gives
/// `Mismatch`. It has no time limit of its own.
async fn ask(resolver: SocketAddrV4, host: &str) -> io::Result<Response> {
    let (id, query) = new_query(host)?;
    // A new socket for each query: the kernel picks a random source port,
    // which a forged answer must guess together with the id.
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    // From here on, the kernel drops packets from any other address.
    socket.connect(resolver).await?;
    socket.send(&query).await?;
    let mut packet = [0; MAX_RESPONSE];
    loop {
        let length = socket.recv(&mut packet).await?;
        match dns::parse_response(&packet[..length], id, host) {
            Response::Mismatch => {}
            Response::Truncated => return ask_tcp(resolver, host).await,
            response => return Ok(response),
        }
    }
}

/// The same question over TCP, where each message comes after its length in
/// two bytes (RFC 1035 §4.2.2).
async fn ask_tcp(resolver: SocketAddrV4, host: &str) -> io::Result<Response> {
    let (id, query) = new_query(host)?;
    let mut stream = TcpStream::connect(resolver).await?;
    let length = u16::try_from(query.len()).map_err(io::Error::other)?;
    stream
        .write_all(&[&length.to_be_bytes(), query.as_slice()].concat())
        .await?;
    let length = usize::from(stream.read_u16().await?);
    if length > MAX_RESPONSE {
        return Ok(Response::Failed);
    }
    let mut packet = vec![0; length];
    stream.read_exact(&mut packet).await?;
    match dns::parse_response(&packet, id, host) {
        Response::Mismatch => Err(io::Error::other("not the answer to this query")),
        response => Ok(response),
    }
}

/// A query for `host`, and its random id.
fn new_query(host: &str) -> io::Result<(u16, Vec<u8>)> {
    let id = random_id()?;
    let query = dns::build_query(id, host).ok_or_else(|| io::Error::other("not a host name"))?;
    Ok((id, query))
}

fn random_id() -> io::Result<u16> {
    let mut id = [0u8; 2];
    // SAFETY: the pointer and the length are those of `id`.
    let got = unsafe { libc::getrandom(id.as_mut_ptr().cast(), id.len(), 0) };
    if got == id.len() as isize {
        Ok(u16::from_ne_bytes(id))
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Addresses that the proxy may connect to: at least one, at most
/// [`MAX_JUDGED`]. Only [`pick`] makes this, and [`connect`] takes nothing
/// else, so the proxy cannot connect to an address that was not judged.
#[derive(Debug, PartialEq, Eq)]
pub struct Judged(Vec<Ipv4Addr>);

impl Judged {
    /// The address that [`connect`] tries first, for the event.
    pub fn first(&self) -> Ipv4Addr {
        self.0[0]
    }
}

/// Why no address is left. The names are those of the denial reasons. The
/// address is the first one refused for that reason.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    ResolveFailed,
    AddressNotGlobal(Ipv4Addr),
    AddressDenied(Ipv4Addr),
}

/// Keeps the addresses that the proxy may connect to.
pub fn pick(addresses: &[Ipv4Addr], deny: &Deny) -> Result<Judged, Refused> {
    let with = |verdict: Verdict| {
        addresses
            .iter()
            .copied()
            .filter(move |&ip| addr::judge(ip, deny) == verdict)
    };
    let judged: Vec<Ipv4Addr> = with(Verdict::Ok).take(MAX_JUDGED).collect();
    if !judged.is_empty() {
        return Ok(Judged(judged));
    }
    if let Some(ip) = with(Verdict::Denied).next() {
        return Err(Refused::AddressDenied(ip));
    }
    match with(Verdict::NotGlobal).next() {
        Some(ip) => Err(Refused::AddressNotGlobal(ip)),
        None => Err(Refused::ResolveFailed),
    }
}

/// Connects to the first address that answers, in the order of `judged`.
pub async fn connect(judged: &Judged, port: u16) -> io::Result<TcpStream> {
    let end = Instant::now() + CONNECT_TIME_IN_ALL;
    let mut error = io::Error::from(io::ErrorKind::TimedOut);
    for &ip in &judged.0 {
        let now = Instant::now();
        if now >= end {
            break;
        }
        match timeout_at(end.min(now + CONNECT_TIME), connect_to(ip, port)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => error = e,
            Err(_) => error = io::ErrorKind::TimedOut.into(),
        }
    }
    Err(error)
}

async fn connect_to(ip: Ipv4Addr, port: u16) -> io::Result<TcpStream> {
    let target = SocketAddr::from((ip, port));
    let socket = TcpSocket::new_v4()?;
    limit_buffers(&socket, &UPSTREAM_BUFFERS)?;
    let stream = socket.connect(target).await?;
    if stream.peer_addr()? != target {
        return Err(io::Error::other("connected to another address"));
    }
    Ok(stream)
}

/// For a test's own upstream, which [`pick`] refuses.
#[cfg(test)]
pub async fn connect_to_loopback(port: u16) -> io::Result<TcpStream> {
    connect_to(Ipv4Addr::LOCALHOST, port).await
}

/// Sets the size of both buffers, and so stops the kernel from growing them.
/// The connections that a listener accepts inherit this.
pub fn limit_buffers(socket: &impl AsRawFd, buffers: &Buffers) -> io::Result<()> {
    for (name, size) in [
        (libc::SO_RCVBUF, buffers.receive),
        (libc::SO_SNDBUF, buffers.send),
    ] {
        // SAFETY: the pointer and the length are those of `size`.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                name,
                (&raw const size).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// The host's own public address, as `server` gives it for `name` (D18).
/// `None` if there is no answer, or it is not a public address.
pub async fn public_address(server: SocketAddrV4, name: &str) -> Option<Ipv4Addr> {
    let addresses = resolve(server, name).await.ok()?;
    addresses.first().copied().filter(|&ip| addr::is_global(ip))
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    const HOST: &str = "a.example.com";
    const GLOBAL: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);

    const TRUNCATED: u16 = 0x0200;
    const NO_SUCH_NAME: u16 = 3;

    fn ip(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    fn ips(texts: &[&str]) -> Vec<Ipv4Addr> {
        texts.iter().map(|text| ip(text)).collect()
    }

    fn v4(address: SocketAddr) -> SocketAddrV4 {
        match address {
            SocketAddr::V4(address) => address,
            SocketAddr::V6(_) => panic!("{address} is not IPv4"),
        }
    }

    async fn stub() -> (UdpSocket, SocketAddrV4) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = v4(socket.local_addr().unwrap());
        (socket, address)
    }

    /// The next query that the stub gets, and who sent it.
    async fn query(stub: &UdpSocket) -> (Vec<u8>, SocketAddr) {
        let mut packet = [0; 512];
        let (length, from) = timeout(Duration::from_secs(5), stub.recv_from(&mut packet))
            .await
            .expect("no query came")
            .unwrap();
        (packet[..length].to_vec(), from)
    }

    fn id(query: &[u8]) -> u16 {
        u16::from_be_bytes([query[0], query[1]])
    }

    /// The answer to a query from the proxy, with more flags set.
    fn answer(query: &[u8], flags: u16, addresses: &[Ipv4Addr]) -> Vec<u8> {
        let mut packet = query.to_vec();
        packet[2..4].copy_from_slice(&(0x8180 | flags).to_be_bytes());
        packet[6..8].copy_from_slice(&(addresses.len() as u16).to_be_bytes());
        for address in addresses {
            // A pointer to the name asked, type A, class IN, TTL 60, length 4.
            packet.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            packet.extend(address.octets());
        }
        packet
    }

    /// Resolves [`HOST`] with a stub that gives `addresses`, and picks.
    async fn resolve_and_pick(addresses: &[&str], deny: &Deny) -> Result<Judged, Refused> {
        let (stub, resolver) = stub().await;
        let serve = async {
            let (query, from) = query(&stub).await;
            let packet = answer(&query, 0, &ips(addresses));
            stub.send_to(&packet, from).await.unwrap();
        };
        let (found, ()) = tokio::join!(resolve(resolver, HOST), serve);
        pick(&found.unwrap(), deny)
    }

    #[tokio::test]
    async fn a_normal_answer_gives_its_addresses() {
        let (stub, resolver) = stub().await;
        let serve = async {
            let (query, from) = query(&stub).await;
            assert_eq!(dns::build_query(id(&query), HOST).unwrap(), query);
            let packet = answer(&query, 0, &ips(&["8.8.8.8", "1.1.1.1"]));
            stub.send_to(&packet, from).await.unwrap();
        };
        let (found, ()) = tokio::join!(resolve(resolver, HOST), serve);
        assert_eq!(found, Ok(ips(&["8.8.8.8", "1.1.1.1"])));
    }

    #[tokio::test]
    async fn a_wrong_id_is_passed_over() {
        let (stub, resolver) = stub().await;
        let serve = async {
            let (query, from) = query(&stub).await;
            let mut forged = answer(&query, 0, &[ip("9.9.9.9")]);
            forged[0] ^= 1;
            stub.send_to(&forged, from).await.unwrap();
            let packet = answer(&query, 0, &[GLOBAL]);
            stub.send_to(&packet, from).await.unwrap();
        };
        let (found, ()) = tokio::join!(resolve(resolver, HOST), serve);
        assert_eq!(found, Ok(vec![GLOBAL]));
    }

    #[tokio::test]
    async fn a_packet_from_another_address_is_not_seen() {
        let (stub, resolver) = stub().await;
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let serve = async {
            let (query, from) = query(&stub).await;
            // Right in every way but its sender.
            let forged = answer(&query, 0, &[ip("9.9.9.9")]);
            // The kernel may report that nobody listens, for this sender.
            let _ = other.send_to(&forged, from).await;
            let packet = answer(&query, 0, &[GLOBAL]);
            stub.send_to(&packet, from).await.unwrap();
        };
        let (found, ()) = tokio::join!(resolve(resolver, HOST), serve);
        assert_eq!(found, Ok(vec![GLOBAL]));
    }

    #[tokio::test]
    async fn no_answer_is_asked_twice_and_then_fails() {
        let (stub, resolver) = stub().await;
        let start = Instant::now();
        // A wrong id must not make the wait longer.
        let serve = async {
            let mut seen = Vec::new();
            for _ in 0..TRIES {
                let (query, from) = query(&stub).await;
                tokio::time::sleep(Duration::from_secs(1)).await;
                let mut forged = answer(&query, 0, &[GLOBAL]);
                forged[0] ^= 1;
                stub.send_to(&forged, from).await.unwrap();
                seen.push((id(&query), from.port()));
            }
            seen
        };
        let (found, seen) = tokio::join!(resolve(resolver, HOST), serve);
        assert_eq!(found, Err(Failed));
        assert!(start.elapsed() < Duration::from_secs(5));
        // A new id and a new source port. Each can repeat by chance, but not
        // both.
        assert_ne!(seen[0], seen[1]);
        let mut packet = [0; 512];
        assert!(stub.try_recv(&mut packet).is_err(), "a third try");
    }

    #[tokio::test]
    async fn an_error_from_the_resolver_fails_at_once() {
        let (stub, resolver) = stub().await;
        let serve = async {
            let (query, from) = query(&stub).await;
            let packet = answer(&query, NO_SUCH_NAME, &[]);
            stub.send_to(&packet, from).await.unwrap();
        };
        let start = Instant::now();
        let (found, ()) = tokio::join!(resolve(resolver, HOST), serve);
        assert_eq!(found, Err(Failed));
        assert!(start.elapsed() < TRY_TIME);
    }

    #[tokio::test]
    async fn a_name_that_is_not_a_host_is_never_sent() {
        let (stub, resolver) = stub().await;
        assert_eq!(resolve(resolver, "a_b.example.com").await, Err(Failed));
        let mut packet = [0; 512];
        assert!(stub.try_recv(&mut packet).is_err());
    }

    /// Resolves [`HOST`] with a stub that has no room over UDP, and over TCP
    /// sends what `reply` makes of the query, with its length before it.
    async fn resolve_over_tcp(reply: impl Fn(&[u8]) -> Vec<u8>) -> Result<Vec<Ipv4Addr>, Failed> {
        // The resolver has the same port for both.
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let resolver = v4(tcp.local_addr().unwrap());
        let udp = UdpSocket::bind(resolver).await.unwrap();
        let serve = async {
            let (query, from) = query(&udp).await;
            let packet = answer(&query, TRUNCATED, &[ip("9.9.9.9")]);
            udp.send_to(&packet, from).await.unwrap();
            let (mut stream, _) = timeout(Duration::from_secs(5), tcp.accept())
                .await
                .expect("no connection came")
                .unwrap();
            let mut query = vec![0; stream.read_u16().await.unwrap().into()];
            stream.read_exact(&mut query).await.unwrap();
            let packet = reply(&query);
            stream.write_u16(packet.len() as u16).await.unwrap();
            // The proxy may close before it has read an answer that is too
            // long.
            let _ = stream.write_all(&packet).await;
        };
        tokio::join!(resolve(resolver, HOST), serve).0
    }

    #[tokio::test]
    async fn a_truncated_answer_is_asked_again_over_tcp() {
        let found = resolve_over_tcp(|query| answer(query, 0, &[GLOBAL])).await;
        assert_eq!(found, Ok(vec![GLOBAL]));
    }

    #[tokio::test]
    async fn an_answer_over_tcp_has_at_most_4096_bytes() {
        // Bytes after the answer records are not read, so only the length
        // decides.
        let padded = |length: usize| {
            move |query: &[u8]| {
                let mut packet = answer(query, 0, &[GLOBAL]);
                packet.resize(length, 0);
                packet
            }
        };
        assert_eq!(resolve_over_tcp(padded(4096)).await, Ok(vec![GLOBAL]));
        assert_eq!(resolve_over_tcp(padded(4097)).await, Err(Failed));
    }

    #[tokio::test]
    async fn addresses_that_are_not_global_are_refused() {
        for address in ["127.0.0.1", "10.0.0.1", "169.254.169.254"] {
            assert_eq!(
                resolve_and_pick(&[address], &Deny::new([])).await,
                Err(Refused::AddressNotGlobal(ip(address)))
            );
        }
    }

    #[tokio::test]
    async fn a_mixed_answer_keeps_only_the_global_address() {
        let mixed = ["10.0.0.1", "8.8.8.8", "168.63.129.16", "127.0.0.1"];
        let judged = resolve_and_pick(&mixed, &Deny::new([])).await.unwrap();
        assert_eq!(judged, Judged(vec![GLOBAL]));
        assert_eq!(judged.first(), GLOBAL);
    }

    #[tokio::test]
    async fn an_address_on_the_deny_list_is_refused() {
        let deny = Deny::new([addr::Cidr::parse("9.9.9.0/24").unwrap()]);
        // The event names the address that the reason is about.
        for addresses in [&["9.9.9.9"][..], &["10.0.0.1", "9.9.9.9", "9.9.9.10"]] {
            assert_eq!(
                resolve_and_pick(addresses, &deny).await,
                Err(Refused::AddressDenied(ip("9.9.9.9")))
            );
        }
    }

    #[test]
    fn an_empty_answer_is_a_failed_lookup() {
        assert_eq!(pick(&[], &Deny::new([])), Err(Refused::ResolveFailed));
    }

    #[test]
    fn at_most_four_addresses_are_kept_in_order() {
        let six = ips(&[
            "8.8.8.6", "8.8.8.5", "8.8.8.4", "8.8.8.3", "8.8.8.2", "8.8.8.1",
        ]);
        let judged = pick(&six, &Deny::new([])).unwrap();
        assert_eq!(judged.0, six[..4]);
    }

    /// A listener that answers no connect after the first ones: its queue is
    /// full. Keep what it returns.
    async fn silent(address: &str) -> (TcpListener, Vec<tokio::task::JoinHandle<()>>) {
        let listener = TcpListener::bind(address).await.unwrap();
        // SAFETY: the descriptor is a socket that listens; this only makes its
        // queue shorter.
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
        let address = listener.local_addr().unwrap();
        let fill = (0..4).map(|_| {
            tokio::spawn(async move {
                let _stream = TcpStream::connect(address).await;
                std::future::pending().await
            })
        });
        let fill = fill.collect();
        tokio::time::sleep(Duration::from_millis(200)).await;
        (listener, fill)
    }

    // Only this module can write `Judged(...)`. The tests below do, because
    // `pick` refuses loopback.

    #[tokio::test]
    async fn connect_goes_on_after_an_address_that_refuses() {
        let listener = TcpListener::bind("127.0.0.2:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let judged = Judged(ips(&["127.0.0.1", "127.0.0.2"]));
        let stream = connect(&judged, port).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), listener.local_addr().unwrap());

        drop((stream, listener));
        let error = connect(&judged, port).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[tokio::test]
    async fn connect_waits_5_seconds_for_a_silent_address() {
        let (first, _fill) = silent("127.0.0.1:0").await;
        let port = first.local_addr().unwrap().port();
        let _second = TcpListener::bind(("127.0.0.2", port)).await.unwrap();
        let start = Instant::now();
        let judged = Judged(ips(&["127.0.0.1", "127.0.0.2"]));
        let stream = connect(&judged, port).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap().ip(), ip("127.0.0.2"));
        let took = start.elapsed().as_secs_f32();
        assert!((4.9..7.0).contains(&took), "{took}");
    }

    #[tokio::test]
    async fn connect_gives_up_after_10_seconds_in_all() {
        let (listener, _fill) = silent("0.0.0.0:0").await;
        let port = listener.local_addr().unwrap().port();
        let start = Instant::now();
        let judged = Judged(ips(&["127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4"]));
        let error = connect(&judged, port).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let took = start.elapsed().as_secs_f32();
        assert!((9.9..12.0).contains(&took), "{took}");
    }

    #[tokio::test]
    async fn the_public_address_is_the_first_one_if_it_is_global() {
        for (addresses, public) in [
            (&["8.8.8.8", "1.1.1.1"][..], Some(GLOBAL)),
            (&["10.0.0.1", "8.8.8.8"], None),
            (&[], None),
        ] {
            let (stub, server) = stub().await;
            let serve = async {
                let (query, from) = query(&stub).await;
                let packet = answer(&query, 0, &ips(addresses));
                stub.send_to(&packet, from).await.unwrap();
            };
            let (found, ()) = tokio::join!(public_address(server, HOST), serve);
            assert_eq!(found, public);
        }
    }
}
