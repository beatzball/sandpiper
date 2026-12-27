//! `sandpiper-proxy` — the egress proxy process, one per host (DESIGN.md
//! §7.3). The host agent starts it as root with one end of the control
//! channel. It enters its jail before it reads the first message. It does not
//! serve yet: it answers the host agent and drops the sockets.
//!
//! `--probe` enters the same jail and tests its walls. Its output must be a
//! terminal or a pipe, because the jail does not let it write to a file.

#[cfg(target_os = "linux")]
mod jail;
// Nothing serves yet, so only the tests use it.
#[cfg(all(target_os = "linux", test))]
mod upstream;

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("sandpiper-proxy: needs Linux");
    ExitCode::from(2)
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fmt::Display;
    use std::io::{self, Write};
    use std::os::fd::{FromRawFd, OwnedFd, RawFd};
    use std::process::ExitCode;

    use sandpiper_proxy::control::{Channel, ToHost, ToProxy};

    use crate::jail;

    pub fn main() -> ExitCode {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let result = match args[..] {
            ["--probe"] => return probe(),
            ["--control-fd", fd] => match fd.parse() {
                Ok(fd) if fd > 2 => run(fd),
                _ => return usage(),
            },
            _ => return usage(),
        };
        // `run` ends only when the host agent is gone or the channel is
        // broken. Without the host agent there is no proxy.
        match result {
            Ok(()) => log("the control channel closed"),
            Err(e) => log(e),
        }
        ExitCode::FAILURE
    }

    fn usage() -> ExitCode {
        log("usage: sandpiper-proxy --control-fd N | --probe");
        ExitCode::from(2)
    }

    /// Unlike `eprintln!`, no panic when nobody reads the log.
    fn log(line: impl Display) {
        let _ = writeln!(io::stderr(), "sandpiper-proxy: {line}");
    }

    fn need_root() -> io::Result<()> {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            Ok(())
        } else {
            Err(io::Error::other("must start as root, to enter its jail"))
        }
    }

    fn probe() -> ExitCode {
        match need_root().and_then(|()| jail::probe()) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::FAILURE,
            Err(e) => {
                log(format_args!("probe failed: {e}"));
                ExitCode::from(2)
            }
        }
    }

    /// Serve the host agent until the end of the stream.
    fn run(fd: RawFd) -> io::Result<()> {
        need_root()?;
        // SAFETY: fcntl with F_GETFD only reads; it fails if `fd` is not open.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is open, and the host agent gave it to this process.
        let channel = Channel::from_fd(unsafe { OwnedFd::from_raw_fd(fd) })?;
        jail::enter(Some(fd))?;
        channel.send(&ToHost::Ready {}, &[])?;
        serve(&channel)
    }

    fn serve(channel: &Channel) -> io::Result<()> {
        match channel.recv()? {
            None => return Ok(()),
            Some((ToProxy::Configure { .. }, _)) => {}
            Some(_) => return Err(io::Error::other("the first message is not configure")),
        }
        while let Some((message, _sockets)) = channel.recv()? {
            match message {
                ToProxy::Configure { .. } => {
                    return Err(io::Error::other("a second configure"));
                }
                ToProxy::Add { machine, .. } => channel.send(&ToHost::Added { machine }, &[])?,
                ToProxy::Remove { machine } => channel.send(&ToHost::Removed { machine }, &[])?,
                // Nothing is served yet, so there is nothing to change.
                ToProxy::Activate { .. } | ToProxy::Deny { .. } | ToProxy::Recorded { .. } => {}
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use std::net::{TcpListener, UdpSocket};
        use std::os::fd::AsFd;

        use super::*;

        fn configure() -> ToProxy {
            ToProxy::Configure {
                resolver: "192.0.2.53:53".parse().unwrap(),
                deny: vec![],
                public_address: None,
            }
        }

        fn remove() -> ToProxy {
            ToProxy::Remove {
                machine: "m1".into(),
            }
        }

        #[test]
        fn add_and_remove_are_answered_until_the_stream_ends() {
            let (host, proxy) = Channel::pair().unwrap();
            let served = std::thread::spawn(move || serve(&proxy));
            let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
            let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            let add = ToProxy::Add {
                machine: "m1".into(),
                rules: vec![],
                probe: false,
            };
            host.send(&configure(), &[]).unwrap();
            host.send(&add, &[tcp.as_fd(), udp.as_fd()]).unwrap();
            let machine = || "m1".to_string();
            let answer = || host.recv::<ToHost>().unwrap().unwrap().0;
            assert_eq!(answer(), ToHost::Added { machine: machine() });
            host.send(&remove(), &[]).unwrap();
            assert_eq!(answer(), ToHost::Removed { machine: machine() });
            drop(host);
            assert!(served.join().unwrap().is_ok());
        }

        #[test]
        fn configure_comes_first_and_once() {
            for messages in [vec![remove()], vec![configure(), configure()]] {
                let (host, proxy) = Channel::pair().unwrap();
                for message in &messages {
                    host.send(message, &[]).unwrap();
                }
                assert!(serve(&proxy).is_err());
            }
        }
    }
}
