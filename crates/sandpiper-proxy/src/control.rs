//! The control channel between the host agent and the proxy (DESIGN.md §4.2,
//! §7.3): one JSON message per packet on a Unix `SOCK_SEQPACKET` socket pair.
//! A [`ToProxy::Add`] brings the machine's two sockets with it, so the proxy
//! needs no privilege to enter a network namespace.
//!
//! Each side reads strictly. The host agent runs as root and takes the proxy
//! as untrusted, so a packet that is too long, does not parse, or has the
//! wrong number of descriptors is an error, and never a guess.

use std::net::{Ipv4Addr, SocketAddrV4};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::addr::{Cidr, Verdict};
use crate::rules::Reason;

/// The most bytes in one message.
pub const MAX_MESSAGE: usize = 64 * 1024;

/// From the host agent to the proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ToProxy {
    /// The first message, sent once.
    Configure {
        /// The upstream resolver.
        resolver: SocketAddrV4,
        /// The operator's deny list.
        deny: Vec<Cidr>,
        /// How to learn the host's public address; `None` if the host agent
        /// already knows it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        public_address: Option<Lookup>,
    },
    /// Serve a machine. Two descriptors come with it, in this order: the
    /// machine's TCP listener, then its UDP socket for DNS.
    Add {
        machine: String,
        rules: Vec<Rule>,
        /// The machine starts in the probe phase of its wall check.
        probe: bool,
    },
    /// End a machine's probe phase.
    Activate { machine: String },
    /// Stop serving a machine.
    Remove { machine: String },
    /// Replace the deny list.
    Deny { deny: Vec<Cidr> },
    /// The answer to one allowed [`ToHost::Decision`]. `ok` is true only when
    /// its event is in the log; only then may the proxy connect.
    Recorded { machine: String, id: u64, ok: bool },
}

/// From the proxy to the host agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ToHost {
    /// The proxy is in its jail and reads messages. The braces matter: serde
    /// does not refuse unknown fields on a variant without them.
    Ready {},
    Added {
        machine: String,
    },
    Removed {
        machine: String,
    },
    /// The proxy allowed or denied a name or a connection.
    Decision {
        machine: String,
        /// Never used twice by one proxy process.
        id: u64,
        /// Made in the machine's probe phase.
        probe: bool,
        allowed: bool,
        kind: Kind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<Ipv4Addr>,
        /// Why it was denied.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<Reason>,
        /// Only in the probe phase, for a connection to a literal address:
        /// what [`crate::addr::judge`] says of it with the live deny list.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verdict: Option<Verdict>,
    },
    /// A machine used up one of its budgets.
    OverLimit {
        machine: String,
        budget: Spent,
    },
    /// The host's public address; `None` if the lookup failed.
    PublicAddress {
        address: Option<Ipv4Addr>,
    },
}

/// What a decision is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Name,
    Connect,
}

/// The budget that a machine used up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Spent {
    Records,
    Denials,
}

/// One allowed destination. `host` is a name, or `*.` and a suffix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Rule {
    pub host: String,
    pub port: u16,
}

/// A DNS query whose answer is the host's own public address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Lookup {
    pub server: SocketAddrV4,
    pub name: String,
}

/// A message of one direction.
pub trait Message: Serialize + DeserializeOwned {
    /// How many descriptors come with this message, exactly.
    fn descriptors(&self) -> usize;
}

impl Message for ToProxy {
    fn descriptors(&self) -> usize {
        match self {
            ToProxy::Add { .. } => MAX_DESCRIPTORS,
            _ => 0,
        }
    }
}

impl Message for ToHost {
    fn descriptors(&self) -> usize {
        0
    }
}

/// The most descriptors any message has.
const MAX_DESCRIPTORS: usize = 2;

#[cfg(target_os = "linux")]
pub use transport::Channel;

#[cfg(target_os = "linux")]
mod transport {
    use std::io;
    use std::mem::{size_of, size_of_val, zeroed};
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

    use super::{MAX_DESCRIPTORS, MAX_MESSAGE, Message};

    /// Room for one control message with [`MAX_DESCRIPTORS`] descriptors. The
    /// kernel closes any that do not fit, and sets `MSG_CTRUNC`. `u64` gives
    /// the alignment that a `cmsghdr` needs.
    type ControlBuffer = [u64; 4];

    const FD_BYTES: u32 = (MAX_DESCRIPTORS * size_of::<RawFd>()) as u32;

    // SAFETY: CMSG_SPACE only computes a size.
    const CONTROL_SPACE: usize = unsafe { libc::CMSG_SPACE(FD_BYTES) } as usize;
    const _: () = assert!(CONTROL_SPACE <= size_of::<ControlBuffer>());

    /// One end of the control channel. On a non-blocking socket, [`send`] and
    /// [`recv`] fail with [`io::ErrorKind::WouldBlock`] as usual.
    ///
    /// [`send`]: Channel::send
    /// [`recv`]: Channel::recv
    #[derive(Debug)]
    pub struct Channel(OwnedFd);

    impl AsFd for Channel {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.0.as_fd()
        }
    }

    impl AsRawFd for Channel {
        fn as_raw_fd(&self) -> RawFd {
            self.0.as_raw_fd()
        }
    }

    impl Channel {
        /// Two connected ends. Both close on exec.
        pub fn pair() -> io::Result<(Channel, Channel)> {
            let mut fds = [0; 2];
            // SAFETY: the kernel writes two descriptors into the array.
            let rc = unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    fds.as_mut_ptr(),
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: both are open, and nothing else owns them.
            Ok(unsafe {
                (
                    Channel(OwnedFd::from_raw_fd(fds[0])),
                    Channel(OwnedFd::from_raw_fd(fds[1])),
                )
            })
        }

        /// Takes an inherited end. Fails if `fd` is another kind of file.
        pub fn from_fd(fd: OwnedFd) -> io::Result<Channel> {
            let is = |name, value| Ok::<_, io::Error>(socket_option(&fd, name)? == value);
            if is(libc::SO_DOMAIN, libc::AF_UNIX)? && is(libc::SO_TYPE, libc::SOCK_SEQPACKET)? {
                Ok(Channel(fd))
            } else {
                Err(invalid("not a Unix SOCK_SEQPACKET socket"))
            }
        }

        /// Sends one message, with duplicates of `fds`.
        pub fn send<M: Message>(&self, message: &M, fds: &[BorrowedFd<'_>]) -> io::Result<()> {
            if fds.len() != message.descriptors() {
                return Err(invalid("wrong number of descriptors for this message"));
            }
            let packet = serde_json::to_vec(message)?;
            if packet.len() > MAX_MESSAGE {
                return Err(invalid("the message is over 64 KiB"));
            }
            send_packet(self.0.as_fd(), &packet, fds)
        }

        /// Waits for one message, and gives it with its descriptors, which
        /// close on exec. `None` is the end of the stream. (An empty packet
        /// looks the same; no message is empty.)
        ///
        /// On an error, every descriptor that came with the packet is closed.
        pub fn recv<M: Message>(&self) -> io::Result<Option<(M, Vec<OwnedFd>)>> {
            let mut packet = vec![0u8; MAX_MESSAGE];
            let mut control: ControlBuffer = [0; 4];
            let mut iov = libc::iovec {
                iov_base: packet.as_mut_ptr().cast(),
                iov_len: packet.len(),
            };
            // SAFETY: all zeros is a valid msghdr.
            let mut header: libc::msghdr = unsafe { zeroed() };
            header.msg_iov = &mut iov;
            header.msg_iovlen = 1;
            header.msg_control = control.as_mut_ptr().cast();
            header.msg_controllen = CONTROL_SPACE as _;
            let len = retry(|| {
                // SAFETY: the header points at live buffers of the stated sizes.
                unsafe { libc::recvmsg(self.as_raw_fd(), &mut header, libc::MSG_CMSG_CLOEXEC) }
            })?;
            // Own the descriptors before any check, so each return closes them.
            // SAFETY: recvmsg filled the header, and each descriptor is new.
            let fds = unsafe { take_descriptors(&header) };
            if header.msg_flags & libc::MSG_TRUNC != 0 {
                return Err(invalid("a packet over 64 KiB"));
            }
            if header.msg_flags & libc::MSG_CTRUNC != 0 {
                return Err(invalid("too many descriptors in a packet"));
            }
            if len == 0 {
                return Ok(None);
            }
            let message: M = serde_json::from_slice(&packet[..len])?;
            if fds.len() != message.descriptors() {
                return Err(invalid("wrong number of descriptors in a packet"));
            }
            Ok(Some((message, fds)))
        }
    }

    fn invalid(what: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, what)
    }

    fn socket_option(fd: &OwnedFd, name: libc::c_int) -> io::Result<libc::c_int> {
        let mut value: libc::c_int = 0;
        let mut len = size_of_val(&value) as libc::socklen_t;
        // SAFETY: the kernel writes at most `len` bytes into `value`.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                name,
                (&raw mut value).cast(),
                &mut len,
            )
        };
        if rc == 0 {
            Ok(value)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Runs a call again while a signal interrupts it.
    fn retry(mut call: impl FnMut() -> isize) -> io::Result<usize> {
        loop {
            if let Ok(n) = usize::try_from(call()) {
                return Ok(n);
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }

    /// Sends one packet with no checks of its own. At most three descriptors:
    /// one more than a message may have, so that a test can send too many.
    pub(super) fn send_packet(
        to: BorrowedFd<'_>,
        packet: &[u8],
        fds: &[BorrowedFd<'_>],
    ) -> io::Result<()> {
        let mut control: ControlBuffer = [0; 4];
        let mut iov = libc::iovec {
            iov_base: packet.as_ptr().cast_mut().cast(),
            iov_len: packet.len(),
        };
        // SAFETY: all zeros is a valid msghdr.
        let mut header: libc::msghdr = unsafe { zeroed() };
        header.msg_iov = &mut iov;
        header.msg_iovlen = 1;
        if !fds.is_empty() {
            let bytes = size_of_val(fds) as u32;
            // SAFETY: CMSG_SPACE only computes a size. The assert keeps the
            // one control message inside the buffer, so CMSG_FIRSTHDR is not
            // null and its data has room for every descriptor.
            unsafe {
                let space = libc::CMSG_SPACE(bytes) as usize;
                assert!(space <= size_of::<ControlBuffer>(), "too many descriptors");
                header.msg_control = control.as_mut_ptr().cast();
                header.msg_controllen = space as _;
                let cmsg = libc::CMSG_FIRSTHDR(&header);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(bytes) as _;
                let data = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                for (i, fd) in fds.iter().enumerate() {
                    data.add(i).write_unaligned(fd.as_raw_fd());
                }
            }
        }
        // A packet goes out whole or not at all.
        retry(|| {
            // SAFETY: the header points at live buffers of the stated sizes.
            unsafe { libc::sendmsg(to.as_raw_fd(), &header, libc::MSG_NOSIGNAL) }
        })
        .map(drop)
    }

    /// Every descriptor in a received header.
    ///
    /// # Safety
    ///
    /// `recvmsg` filled `header`, its control buffer is still alive, and this
    /// is the only call for it.
    unsafe fn take_descriptors(header: &libc::msghdr) -> Vec<OwnedFd> {
        let mut fds = Vec::new();
        // SAFETY: the CMSG macros walk what the kernel wrote; an SCM_RIGHTS
        // message holds open descriptors that nothing else owns.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(header);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    let bytes = (*cmsg).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                    let data = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                    for i in 0..bytes / size_of::<RawFd>() {
                        fds.push(OwnedFd::from_raw_fd(data.add(i).read_unaligned()));
                    }
                }
                cmsg = libc::CMSG_NXTHDR(header, cmsg);
            }
        }
        fds
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_proxy() -> Vec<(ToProxy, &'static str)> {
        let machine = || "m1".to_string();
        vec![
            (
                ToProxy::Configure {
                    resolver: "192.0.2.53:53".parse().unwrap(),
                    deny: vec![Cidr::parse("9.9.9.0/24").unwrap()],
                    public_address: Some(Lookup {
                        server: "208.67.222.222:53".parse().unwrap(),
                        name: "myip.opendns.com".into(),
                    }),
                },
                r#"{"type":"configure","resolver":"192.0.2.53:53","deny":["9.9.9.0/24"],"publicAddress":{"server":"208.67.222.222:53","name":"myip.opendns.com"}}"#,
            ),
            (
                ToProxy::Configure {
                    resolver: "192.0.2.53:53".parse().unwrap(),
                    deny: vec![],
                    public_address: None,
                },
                r#"{"type":"configure","resolver":"192.0.2.53:53","deny":[]}"#,
            ),
            (
                ToProxy::Add {
                    machine: machine(),
                    rules: vec![Rule {
                        host: "*.example.com".into(),
                        port: 443,
                    }],
                    probe: true,
                },
                r#"{"type":"add","machine":"m1","rules":[{"host":"*.example.com","port":443}],"probe":true}"#,
            ),
            (
                ToProxy::Activate { machine: machine() },
                r#"{"type":"activate","machine":"m1"}"#,
            ),
            (
                ToProxy::Remove { machine: machine() },
                r#"{"type":"remove","machine":"m1"}"#,
            ),
            (
                ToProxy::Deny {
                    deny: vec![Cidr::parse("8.8.4.4").unwrap()],
                },
                r#"{"type":"deny","deny":["8.8.4.4/32"]}"#,
            ),
            (
                ToProxy::Recorded {
                    machine: machine(),
                    id: u64::MAX,
                    ok: false,
                },
                r#"{"type":"recorded","machine":"m1","id":18446744073709551615,"ok":false}"#,
            ),
        ]
    }

    fn to_host() -> Vec<(ToHost, &'static str)> {
        let machine = || "m1".to_string();
        let refused = |verdict| ToHost::Decision {
            machine: machine(),
            id: 8,
            probe: true,
            allowed: false,
            kind: Kind::Connect,
            host: None,
            port: Some(443),
            address: Some(Ipv4Addr::new(10, 0, 0, 1)),
            reason: Some(Reason::LiteralAddress),
            verdict: Some(verdict),
        };
        vec![
            (ToHost::Ready {}, r#"{"type":"ready"}"#),
            (
                ToHost::Added { machine: machine() },
                r#"{"type":"added","machine":"m1"}"#,
            ),
            (
                ToHost::Removed { machine: machine() },
                r#"{"type":"removed","machine":"m1"}"#,
            ),
            (
                ToHost::Decision {
                    machine: machine(),
                    id: 7,
                    probe: false,
                    allowed: false,
                    kind: Kind::Name,
                    host: Some("a.example".into()),
                    port: None,
                    address: None,
                    reason: Some(Reason::NameNotAllowed),
                    verdict: None,
                },
                r#"{"type":"decision","machine":"m1","id":7,"probe":false,"allowed":false,"kind":"name","host":"a.example","reason":"name-not-allowed"}"#,
            ),
            (
                refused(Verdict::NotGlobal),
                r#"{"type":"decision","machine":"m1","id":8,"probe":true,"allowed":false,"kind":"connect","port":443,"address":"10.0.0.1","reason":"literal-address","verdict":"not-global"}"#,
            ),
            (
                refused(Verdict::Denied),
                r#"{"type":"decision","machine":"m1","id":8,"probe":true,"allowed":false,"kind":"connect","port":443,"address":"10.0.0.1","reason":"literal-address","verdict":"denied"}"#,
            ),
            (
                refused(Verdict::Ok),
                r#"{"type":"decision","machine":"m1","id":8,"probe":true,"allowed":false,"kind":"connect","port":443,"address":"10.0.0.1","reason":"literal-address","verdict":"ok"}"#,
            ),
            (
                ToHost::OverLimit {
                    machine: machine(),
                    budget: Spent::Records,
                },
                r#"{"type":"overLimit","machine":"m1","budget":"records"}"#,
            ),
            (
                ToHost::OverLimit {
                    machine: machine(),
                    budget: Spent::Denials,
                },
                r#"{"type":"overLimit","machine":"m1","budget":"denials"}"#,
            ),
            (
                ToHost::PublicAddress {
                    address: Some(Ipv4Addr::new(198, 51, 100, 7)),
                },
                r#"{"type":"publicAddress","address":"198.51.100.7"}"#,
            ),
            (
                ToHost::PublicAddress { address: None },
                r#"{"type":"publicAddress","address":null}"#,
            ),
        ]
    }

    fn check<M: Message + PartialEq + std::fmt::Debug>(messages: Vec<(M, &str)>) {
        for (message, json) in messages {
            assert_eq!(serde_json::to_string(&message).unwrap(), json);
            assert_eq!(serde_json::from_str::<M>(json).unwrap(), message);
            let extra = json.replacen('{', r#"{"extra":1,"#, 1);
            assert!(serde_json::from_str::<M>(&extra).is_err(), "{extra}");
        }
    }

    #[test]
    fn every_message_round_trips_and_refuses_an_unknown_field() {
        check(to_proxy());
        check(to_host());
    }

    #[test]
    fn an_unknown_field_inside_a_rule_or_a_lookup_is_refused() {
        for json in [
            r#"{"type":"add","machine":"m1","rules":[{"host":"a.com","port":443,"methods":["GET"]}],"probe":false}"#,
            r#"{"type":"configure","resolver":"192.0.2.53:53","deny":[],"publicAddress":{"server":"192.0.2.53:53","name":"a.com","extra":1}}"#,
        ] {
            assert!(serde_json::from_str::<ToProxy>(json).is_err(), "{json}");
        }
    }

    #[cfg(target_os = "linux")]
    mod linux {
        use std::io::{self, PipeReader, Read, pipe};
        use std::net::{TcpListener, UdpSocket};
        use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

        use super::super::transport::send_packet;
        use super::*;

        fn add() -> ToProxy {
            ToProxy::Add {
                machine: "m1".into(),
                rules: vec![],
                probe: false,
            }
        }

        /// Sends `packet` with `count` copies of a pipe's write end, and
        /// gives back what `recv` said and the read end. The read end is at
        /// its end once every copy is closed.
        fn receive(packet: &[u8], count: usize) -> (io::Result<Option<ToProxy>>, PipeReader) {
            let (a, b) = Channel::pair().unwrap();
            let (reader, writer) = pipe().unwrap();
            let fds: Vec<BorrowedFd> = (0..count).map(|_| writer.as_fd()).collect();
            send_packet(a.as_fd(), packet, &fds).unwrap();
            drop(writer);
            let got = b.recv::<ToProxy>().map(|m| m.map(|(m, _fds)| m));
            (got, reader)
        }

        /// Fails, and does not hang, if a write end is still open.
        fn assert_all_closed(mut reader: PipeReader) {
            // SAFETY: fcntl on an open descriptor.
            let rc = unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
            assert_eq!(rc, 0);
            assert_eq!(reader.read(&mut [0; 1]).unwrap(), 0);
        }

        #[test]
        fn every_message_crosses_the_channel() {
            let (host, proxy) = Channel::pair().unwrap();
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            for (message, _) in to_proxy() {
                let fds = vec![sock.as_fd(); message.descriptors()];
                host.send(&message, &fds).unwrap();
                let (got, fds) = proxy.recv::<ToProxy>().unwrap().unwrap();
                assert_eq!(fds.len(), message.descriptors());
                assert_eq!(got, message);
            }
            for (message, _) in to_host() {
                proxy.send(&message, &[]).unwrap();
                let (got, _) = host.recv::<ToHost>().unwrap().unwrap();
                assert_eq!(got, message);
            }
        }

        #[test]
        fn add_brings_the_listener_then_the_udp_socket() {
            let (host, proxy) = Channel::pair().unwrap();
            let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
            let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            host.send(&add(), &[tcp.as_fd(), udp.as_fd()]).unwrap();
            let (_, fds) = proxy.recv::<ToProxy>().unwrap().unwrap();
            for fd in &fds {
                // SAFETY: fcntl on an open descriptor.
                let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
                assert_eq!(flags, libc::FD_CLOEXEC);
            }
            let [first, second]: [OwnedFd; 2] = fds.try_into().unwrap();
            assert_eq!(
                TcpListener::from(first).local_addr().unwrap(),
                tcp.local_addr().unwrap()
            );
            assert_eq!(
                UdpSocket::from(second).local_addr().unwrap(),
                udp.local_addr().unwrap()
            );
        }

        #[test]
        fn a_wrong_number_of_descriptors_is_an_error_and_closes_them() {
            let packet = serde_json::to_vec(&add()).unwrap();
            assert_eq!(receive(&packet, 2).0.unwrap(), Some(add()));
            for count in [0, 1, 3] {
                let (got, reader) = receive(&packet, count);
                assert!(got.is_err(), "{count}");
                assert_all_closed(reader);
            }
            let (got, reader) = receive(br#"{"type":"remove","machine":"m1"}"#, 1);
            assert!(got.is_err());
            assert_all_closed(reader);
        }

        #[test]
        fn a_packet_that_does_not_parse_is_an_error_and_closes_its_descriptors() {
            for packet in [&b"{"[..], b"null", br#"{"type":"nope"}"#, b"\xff"] {
                let (got, reader) = receive(packet, 2);
                assert!(got.is_err(), "{packet:?}");
                assert_all_closed(reader);
            }
        }

        #[test]
        fn a_packet_over_64_kib_is_an_error_and_closes_its_descriptors() {
            // Spaces after a message are still JSON, so only the size differs.
            let mut packet = serde_json::to_vec(&add()).unwrap();
            packet.resize(MAX_MESSAGE, b' ');
            assert_eq!(receive(&packet, 2).0.unwrap(), Some(add()));
            for len in [MAX_MESSAGE + 1, 65 * 1024] {
                packet.resize(len, b' ');
                let (got, reader) = receive(&packet, 2);
                assert!(got.is_err(), "{len}");
                assert_all_closed(reader);
            }
        }

        #[test]
        fn send_refuses_what_recv_would_refuse() {
            let (host, _proxy) = Channel::pair().unwrap();
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            for count in [0, 1, 3] {
                assert!(host.send(&add(), &vec![sock.as_fd(); count]).is_err());
            }
            let long = ToProxy::Remove {
                machine: "m".repeat(MAX_MESSAGE),
            };
            assert!(host.send(&long, &[]).is_err());
        }

        #[test]
        fn the_end_of_the_stream_is_none() {
            let (host, proxy) = Channel::pair().unwrap();
            drop(host);
            assert!(proxy.recv::<ToProxy>().unwrap().is_none());
        }

        #[test]
        fn only_a_seqpacket_unix_socket_is_a_channel() {
            let (host, _proxy) = Channel::pair().unwrap();
            assert!(Channel::from_fd(host.as_fd().try_clone_to_owned().unwrap()).is_ok());
            let (stream, _other) = std::os::unix::net::UnixStream::pair().unwrap();
            assert!(Channel::from_fd(stream.into()).is_err());
            assert!(Channel::from_fd(pipe().unwrap().0.into()).is_err());
        }
    }
}
