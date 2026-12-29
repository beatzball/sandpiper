//! The real binary under its whole jail, as the host agent starts it. Build
//! it together with `sandpiperd` (`cargo test -p sandpiper-proxy -p
//! sandpiperd`): Cargo then gives the proxy the features of tokio that the
//! host agent asks for too.
#![cfg(target_os = "linux")]

use std::net::{TcpListener, UdpSocket};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use sandpiper_proxy::control::{Channel, Lookup, ToHost, ToProxy};

struct Proxy(Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start() -> (Channel, Proxy) {
    let (host, theirs) = Channel::pair().unwrap();
    let fd = theirs.as_raw_fd();
    let mut command = Command::new(env!("CARGO_BIN_EXE_sandpiper-proxy"));
    command.args(["--control-fd", &fd.to_string()]);
    // SAFETY: one fcntl call, which is safe between fork and exec.
    unsafe {
        command.pre_exec(move || match libc::fcntl(fd, libc::F_SETFD, 0) {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        });
    }
    (host, Proxy(command.spawn().unwrap()))
}

/// It gets past `ready`, and its event loop runs under the syscall filter:
/// the answer to a lookup needs a timer and a socket there. It also takes a
/// machine, which needs the right to set the size of a socket's buffers.
#[test]
#[ignore = "needs root"]
fn root_the_jailed_binary_serves() {
    let (host, _proxy) = start();
    let (tx, messages) = mpsc::channel();
    let host = Arc::new(host);
    let from_proxy = host.clone();
    thread::spawn(move || {
        while let Ok(Some((message, _))) = from_proxy.recv::<ToHost>() {
            if tx.send(message).is_err() {
                return;
            }
        }
    });
    let next = || messages.recv_timeout(Duration::from_secs(20));
    assert_eq!(next(), Ok(ToHost::Ready {}));
    // Nothing listens there, so the lookup gives no address.
    let nowhere = "127.0.0.1:9".parse().unwrap();
    let configure = ToProxy::Configure {
        resolver: nowhere,
        deny: Vec::new(),
        public_address: Some(Lookup {
            server: nowhere,
            name: "a.example".into(),
        }),
    };
    host.send(&configure, &[]).unwrap();
    assert_eq!(next(), Ok(ToHost::PublicAddress { address: None }));

    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
    let add = ToProxy::Add {
        machine: "m1".into(),
        rules: Vec::new(),
        probe: false,
    };
    host.send(&add, &[tcp.as_fd(), dns.as_fd()]).unwrap();
    let machine = "m1".into();
    assert_eq!(next(), Ok(ToHost::Added { machine }));
}

const PATTERN: &str = "/proc/sys/kernel/core_pattern";

struct CorePattern {
    original: String,
    dir: String,
}

impl Drop for CorePattern {
    fn drop(&mut self) {
        std::fs::write(PATTERN, &self.original).expect("restore core_pattern");
        std::fs::remove_dir_all(&self.dir).unwrap();
    }
}

/// Run under the VM lock. A positive core_pipe_limit makes the kernel wait
/// for the helper to close stdin before the parent reaps the child.
#[test]
#[ignore = "needs root and changes the VM's core_pattern"]
fn root_the_jailed_binary_cannot_dump_core() {
    let read = |path| std::fs::read_to_string(path).unwrap();
    assert_ne!(read("/proc/sys/kernel/core_pipe_limit").trim(), "0");
    // A uid change would otherwise disable dumps even without the fix.
    assert_ne!(read("/proc/sys/fs/suid_dumpable").trim(), "0");
    let original = read(PATTERN);
    let dir = format!("/run/proxy-core-{}", std::process::id());
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let guard = CorePattern { original, dir };
    let script = format!("{}/record", guard.dir);
    std::fs::write(&script, "#!/bin/sh\n: > \"$0.$1\"\n").unwrap();
    std::fs::write(PATTERN, format!("|/bin/sh {script} %P\n")).unwrap();

    let dumped = |child: &mut Child| {
        let pid = child.id();
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGABRT));
        std::path::Path::new(&format!("{script}.{pid}"))
            .try_exists()
            .unwrap()
    };

    let mut control = Command::new("/bin/sh")
        .args(["-c", "ulimit -c 0 && kill -ABRT $$"])
        .spawn()
        .unwrap();
    assert!(dumped(&mut control), "control did not dump");

    let (host, mut proxy) = start();
    assert_eq!(host.recv::<ToHost>().unwrap().unwrap().0, ToHost::Ready {});
    // SAFETY: the proxy is our child and has not been reaped.
    assert_eq!(unsafe { libc::kill(proxy.0.id() as i32, libc::SIGABRT) }, 0);
    assert!(
        !dumped(&mut proxy.0),
        "the kernel ran the proxy's core helper"
    );
}
