//! `sandpiper-proxy` — the egress proxy process, one per host (DESIGN.md
//! §7.3). The host agent starts it as root with one end of the control
//! channel. It enters its jail before it reads the first message, and then
//! serves the machines that the host agent adds.
//!
//! `--probe` enters the same jail and tests its walls. Its output must be a
//! terminal or a pipe, because the jail does not let it write to a file.

#[cfg(target_os = "linux")]
mod jail;
#[cfg(target_os = "linux")]
mod serve;
#[cfg(target_os = "linux")]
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

    use sandpiper_proxy::control::{Channel, ToHost};

    use crate::{jail, serve};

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
    pub fn log(line: impl Display) {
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
        let event_loop = jail::enter(Some(fd), serve::event_loop)?;
        channel.send(&ToHost::Ready {}, &[])?;
        serve::run(event_loop, channel)
    }
}
