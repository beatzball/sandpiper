//! The real binary under its whole jail, as the host agent starts it. Build
//! it together with `sandpiperd` (`cargo test -p sandpiper-proxy -p
//! sandpiperd`): Cargo then gives the proxy the features of tokio that the
//! host agent asks for too.
#![cfg(target_os = "linux")]

use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
use std::sync::mpsc;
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

/// It gets past `ready`, and its event loop runs under the syscall filter:
/// the answer to a lookup needs a timer and a socket there.
#[test]
#[ignore = "needs root"]
fn root_the_jailed_binary_serves() {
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
    let _proxy = Proxy(command.spawn().unwrap());
    drop(theirs);
    let (tx, messages) = mpsc::channel();
    let (to_proxy, from_proxy) = mpsc::channel::<ToProxy>();
    thread::spawn(move || {
        while let Ok(Some((message, _))) = host.recv::<ToHost>() {
            let ready = message == ToHost::Ready {};
            if tx.send(message).is_err() {
                return;
            }
            if ready && let Ok(configure) = from_proxy.recv() {
                host.send(&configure, &[]).unwrap();
            }
        }
    });
    let next = || messages.recv_timeout(Duration::from_secs(20));
    assert_eq!(next(), Ok(ToHost::Ready {}));
    // Nothing listens there, so the lookup gives no address.
    let nowhere = "127.0.0.1:9".parse().unwrap();
    to_proxy
        .send(ToProxy::Configure {
            resolver: nowhere,
            deny: Vec::new(),
            public_address: Some(Lookup {
                server: nowhere,
                name: "a.example".into(),
            }),
        })
        .unwrap();
    assert_eq!(next(), Ok(ToHost::PublicAddress { address: None }));
}
