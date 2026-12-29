use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::cgroup::{ExecCgroup, Pids};
use crate::confine;
use crate::net;
use crate::view::{self, View};
use sandpiper_proto::{
    DEFAULT_OUTPUT_CAP, ExecRequest, ExitStatus, Frame, GUEST_PORT, PROTOCOL_VERSION, read_frame,
    write_frame,
};

const CHUNK: usize = 32 * 1024;
/// After the command exits, an output stream that has been idle this long
/// is held open only by something the command left running in the
/// background. Its output after that point is not the command's.
const PUMP_GRACE: Duration = Duration::from_millis(200);
const POLL: Duration = Duration::from_millis(5);
/// Stdin frames queued between the connection and the child, at most.
const STDIN_QUEUE: usize = 8;
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

type Writer = Arc<Mutex<File>>;

pub fn serve() -> io::Result<()> {
    confine::mix_host_entropy()?;
    // The link of an `allowlist` machine. Before the port is served, so the
    // host never talks to a machine that is half set up.
    net::setup();
    // Without the pids cgroup the agent still answers, so the host learns
    // why, but refuses every exec (`handle`).
    let mut pids = match Pids::setup() {
        Ok(pids) => Some(pids),
        Err(e) => {
            eprintln!("sandpiper-guest: no pids cgroup: {e}");
            None
        }
    };
    // The same for the staging area of filesystem views.
    let views = match view::setup() {
        Ok(()) => true,
        Err(e) => {
            eprintln!("sandpiper-guest: no filesystem views: {e}");
            false
        }
    };
    let listener = vsock_listen(GUEST_PORT)?;
    let mut boot = Boot::of_template(Path::new(BOOT_PROGRAM));
    loop {
        let conn = vsock_accept(&listener)?;
        // One exchange at a time is enough for M0; the host serialises.
        if let Err(e) = handle(conn, pids.as_mut(), views, &mut boot) {
            eprintln!("sandpiper-guest: connection failed: {e}");
        }
        reap_orphans();
        if let Some(pids) = &pids {
            pids.sweep();
        }
    }
}

fn vsock_listen(port: u32) -> io::Result<OwnedFd> {
    // SAFETY: plain socket syscalls; every return value is checked and the
    // fd is owned by OwnedFd from the moment it exists.
    unsafe {
        let fd = libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let mut addr: libc::sockaddr_vm = std::mem::zeroed();
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_port = port;
        addr.svm_cid = libc::VMADDR_CID_ANY;
        let rc = libc::bind(
            std::os::fd::AsRawFd::as_raw_fd(&fd),
            (&addr as *const libc::sockaddr_vm).cast(),
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        );
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::listen(std::os::fd::AsRawFd::as_raw_fd(&fd), 4) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }
}

fn vsock_accept(listener: &OwnedFd) -> io::Result<File> {
    loop {
        // SAFETY: accept4 on a listening socket we own; the result is checked.
        let fd = unsafe {
            libc::accept4(
                std::os::fd::AsRawFd::as_raw_fd(listener),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if fd >= 0 {
            // SAFETY: fd is a fresh descriptor returned by accept4.
            return Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }));
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// One exchange. Threads:
/// - a **reader** owns the connection's read side: it forwards stdin frames,
///   then keeps reading so a host hang-up is noticed at any point;
/// - a **stdin writer** feeds the child, so a child that never reads stdin
///   cannot block anything else;
/// - two **pumps** forward stdout and stderr.
///
/// This thread only watches: the child's exit, a host hang-up, the pumps.
///
/// No exec runs without its `pids` limits or its filesystem view: with no
/// pids cgroup, limits that cannot be set, no staging area for views
/// (`views` false), or a view that cannot be planned, it is refused (fails
/// closed).
fn handle(conn: File, pids: Option<&mut Pids>, views: bool, boot: &mut Boot) -> io::Result<()> {
    let mut reader = conn.try_clone()?;
    let conn_fd = conn.as_raw_fd();
    let writer: Writer = Arc::new(Mutex::new(conn));
    send(
        &writer,
        &Frame::Ready {
            version: PROTOCOL_VERSION,
        },
    )?;

    let req = match read_frame(&mut reader)? {
        Some(Frame::Exec(req)) => req,
        Some(other) => {
            return Err(io::Error::other(format!(
                "expected Exec, got {}",
                other.kind()
            )));
        }
        None => return Ok(()),
    };

    let Some(pids) = pids else {
        return refuse(&writer, "the guest kernel has no pids cgroup".into(), 126);
    };
    if !views {
        return refuse(&writer, "the guest has no filesystem views".into(), 126);
    }
    if !is_wall_probe(&req.argv)
        && let Err(e) = boot.start()
    {
        return refuse(
            &writer,
            format!("cannot start the template's boot program: {e}"),
            126,
        );
    }
    let view = match View::plan(&req.confine, req.cwd.as_deref().unwrap_or("/")) {
        Ok(view) => view,
        Err(e) => {
            return refuse(
                &writer,
                format!("cannot set up the filesystem view: {e}"),
                126,
            );
        }
    };
    // If the agent is PID 1, something an earlier exec left running may have
    // exited since the last reap. It counts against the machine's pids limit
    // until it is reaped.
    reap_orphans();
    let cgroup = match pids.prepare(req.confine.pids_machine, req.confine.pids_exec) {
        Ok(cgroup) => cgroup,
        Err(e) => return refuse(&writer, format!("cannot set the pids limits: {e}"), 126),
    };
    let mut child = match command(&req, view, cgroup).spawn() {
        Ok(child) => child,
        Err(e) => {
            let code = if e.kind() == io::ErrorKind::NotFound {
                127
            } else {
                126
            };
            // How `cgroup::join`, like fork, says there is no room.
            let why = match e.raw_os_error() {
                Some(libc::EAGAIN) => ": the machine may be at its pids limit",
                _ => "",
            };
            return refuse(
                &writer,
                format!("cannot start {:?}: {e}{why}", req.argv.first()),
                code,
            );
        }
    };

    let hangup = Arc::new(AtomicBool::new(false));
    // Bounded, so a child that reads slowly pushes back on the host instead
    // of the guest buffering all of its input in memory.
    let (stdin_tx, stdin_rx) = mpsc::sync_channel::<Vec<u8>>(STDIN_QUEUE);
    spawn_reader(reader, stdin_tx, Arc::clone(&hangup));
    spawn_stdin_writer(child.stdin.take().expect("piped"), stdin_rx);
    let out = Pump::spawn(child.stdout.take().expect("piped"), &writer, Frame::Stdout);
    let err = Pump::spawn(child.stderr.take().expect("piped"), &writer, Frame::Stderr);

    let deadline = req
        .timeout_ms
        .map(|ms| Instant::now() + Duration::from_millis(ms));
    let (status, timed_out) = match wait_or_hangup(&mut child, &hangup, conn_fd, deadline)? {
        Waited::Exited(status) => (status, false),
        Waited::TimedOut(status) => (status, true),
        Waited::HungUp => {
            out.abandon();
            err.abandon();
            return Err(io::Error::other("host hung up; command killed"));
        }
    };
    let code = status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0));

    // Exit must not overtake output. Wait until each stream has ended, or
    // has sat blocked in `read` for the grace period (then it is abandoned).
    let since_exit = Instant::now();
    loop {
        if hangup.load(Ordering::Relaxed) {
            out.abandon();
            err.abandon();
            return Err(io::Error::other("host hung up before Exit"));
        }
        if out.finished() && err.finished() {
            break;
        }
        if since_exit.elapsed() >= PUMP_GRACE {
            // Evaluate both every round: settling one may abandon it.
            let (o, e) = (out.settle(), err.settle());
            if o && e {
                break;
            }
        }
        thread::sleep(POLL);
    }
    let (stdout, stderr) = (out.finish(), err.finish());
    let (stdout_truncated, stderr_truncated) = (stdout?, stderr?);
    send(
        &writer,
        &Frame::Exit(ExitStatus {
            code,
            stdout_truncated,
            stderr_truncated,
            timed_out,
        }),
    )
}

/// End an exchange whose command never started: `Error`, then `Exit`.
fn refuse(writer: &Writer, error: String, code: i32) -> io::Result<()> {
    send(writer, &Frame::Error(error))?;
    send(
        writer,
        &Frame::Exit(ExitStatus {
            code,
            ..Default::default()
        }),
    )
}

enum Waited {
    Exited(std::process::ExitStatus),
    /// Killed at the exec's deadline.
    TimedOut(std::process::ExitStatus),
    HungUp,
}

/// Wait for the child, killing it if the host hangs up or the deadline
/// passes first. Polls so that this thread alone owns the child: no other
/// thread can reap it, so `kill` never hits a recycled pid.
///
/// A hang-up is seen two ways: the reader thread reaches the end of the
/// stream, or the connection itself reports it. The second covers a reader
/// blocked on a full stdin queue, behind a child that does not read stdin.
/// The deadline does not depend on the host at all: a hang-up can be held
/// up on its way here behind queued input.
fn wait_or_hangup(
    child: &mut Child,
    hangup: &AtomicBool,
    conn: RawFd,
    deadline: Option<Instant>,
) -> io::Result<Waited> {
    // The whole group: the command and anything it left running. The group
    // cannot be reused while the child is unreaped.
    let kill_group = |child: &mut Child| {
        // SAFETY: kill with a negative pid signals the process group.
        unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
        child.wait()
    };
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Waited::Exited(status));
        }
        if hangup.load(Ordering::Relaxed) || peer_gone(conn) {
            let _ = kill_group(child);
            return Ok(Waited::HungUp);
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Ok(Waited::TimedOut(kill_group(child)?));
        }
        thread::sleep(POLL);
    }
}

fn spawn_reader(mut reader: File, stdin_tx: mpsc::SyncSender<Vec<u8>>, hangup: Arc<AtomicBool>) {
    thread::spawn(move || {
        let mut stdin_tx = Some(stdin_tx);
        loop {
            match read_frame(&mut reader) {
                Ok(Some(Frame::Stdin(data))) if stdin_tx.is_some() => {
                    if data.is_empty() {
                        stdin_tx = None; // end of input: the writer closes the pipe
                    } else if let Some(tx) = &stdin_tx
                        && tx.send(data).is_err()
                    {
                        // The child stopped taking input; drop the rest but
                        // keep reading so a hang-up is still noticed.
                        stdin_tx = None;
                    }
                }
                Ok(Some(Frame::Stdin(_))) => {} // input after the child stopped reading
                // While this thread is blocked on a full queue, the waiter
                // sees a hang-up on the connection itself (`peer_gone`).
                // End of stream, an error, or anything unexpected: the host
                // is gone or broken. Either way the exchange is over.
                _ => {
                    hangup.store(true, Ordering::Relaxed);
                    return;
                }
            }
        }
    });
}

/// Whether the host has shut its side of the connection, without reading.
fn peer_gone(fd: RawFd) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLRDHUP,
        revents: 0,
    };
    // SAFETY: poll on a descriptor this exchange owns, with a zero timeout.
    unsafe {
        libc::poll(&mut pfd, 1, 0) > 0
            && pfd.revents & (libc::POLLRDHUP | libc::POLLHUP | libc::POLLERR) != 0
    }
}

/// Feed the child's stdin until the reader signals end of input. A child that
/// exits early makes writes fail; the rest of its input is dropped.
fn spawn_stdin_writer(mut stdin: ChildStdin, rx: mpsc::Receiver<Vec<u8>>) {
    thread::spawn(move || {
        for data in rx {
            if stdin.write_all(&data).is_err() {
                return;
            }
        }
    });
}

/// Forwards one output stream as frames, stopping at the cap but reading on
/// so the child never blocks on a full pipe.
struct Pump {
    state: Arc<Mutex<PumpState>>,
}

struct PumpState {
    /// Taken away on abandon, so a pump left blocked in `read` by a
    /// background process holds no reference to the connection.
    writer: Option<Writer>,
    /// True while the pump is blocked in `read` with nothing in hand.
    in_read: bool,
    /// When the pump last finished a read or a send.
    last_activity: Instant,
    truncated: bool,
    /// Set when the stream ends; `Err` if reading or sending failed.
    result: Option<io::Result<()>>,
}

impl Pump {
    fn spawn<R: Read + Send + 'static>(
        src: R,
        writer: &Writer,
        wrap: fn(Vec<u8>) -> Frame,
    ) -> Self {
        let state = Arc::new(Mutex::new(PumpState {
            writer: Some(Arc::clone(writer)),
            in_read: false,
            last_activity: Instant::now(),
            truncated: false,
            result: None,
        }));
        let s = Arc::clone(&state);
        thread::spawn(move || {
            let r = forward(src, &s, wrap);
            let mut st = s.lock().expect("pump lock");
            st.result = Some(r);
            st.writer = None;
        });
        Self { state }
    }

    fn finished(&self) -> bool {
        self.state.lock().expect("pump lock").result.is_some()
    }

    /// True once the stream has ended, or — checked and acted on under one
    /// lock — has been blocked in `read` for the grace period, in which case
    /// it is abandoned. A pump holding data or mid-send is never abandoned.
    ///
    /// Residual window: a pump whose `read` returned data but which has not
    /// yet retaken the lock still reads as blocked. That data arrived at least
    /// the grace period after the command exited, so it came from something
    /// the command left running, and dropping it is the documented behaviour.
    fn settle(&self) -> bool {
        let mut st = self.state.lock().expect("pump lock");
        if st.result.is_some() {
            return true;
        }
        if st.in_read && st.last_activity.elapsed() >= PUMP_GRACE {
            st.writer = None;
            return true;
        }
        false
    }

    fn abandon(&self) {
        self.state.lock().expect("pump lock").writer = None;
    }

    /// Whether the stream hit the cap. An abandoned stream keeps the flag it
    /// had earned before it was abandoned.
    fn finish(self) -> io::Result<bool> {
        let mut st = self.state.lock().expect("pump lock");
        st.writer = None;
        match st.result.take() {
            Some(Err(e)) => Err(e),
            _ => Ok(st.truncated),
        }
    }
}

fn forward<R: Read>(
    mut src: R,
    state: &Mutex<PumpState>,
    wrap: fn(Vec<u8>) -> Frame,
) -> io::Result<()> {
    let mut sent = 0usize;
    let mut buf = vec![0u8; CHUNK];
    loop {
        state.lock().expect("pump lock").in_read = true;
        let read = src.read(&mut buf);
        let writer = {
            let mut st = state.lock().expect("pump lock");
            st.in_read = false;
            st.last_activity = Instant::now();
            let n = match read {
                Ok(0) => return Ok(()),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            let take = n.min(DEFAULT_OUTPUT_CAP.saturating_sub(sent));
            if take < n {
                st.truncated = true;
            }
            match (&st.writer, take) {
                (Some(w), 1..) => {
                    sent += take;
                    Some((Arc::clone(w), take))
                }
                _ => None, // over the cap, or abandoned: drain and discard
            }
        };
        if let Some((w, take)) = writer {
            let res = send(&w, &wrap(buf[..take].to_vec()));
            drop(w);
            state.lock().expect("pump lock").last_activity = Instant::now();
            res?;
        }
    }
}

/// `cgroup` is the exec's cgroup. The child enters its filesystem view, joins
/// that cgroup, drops to the workload uid and enters its working directory
/// itself, in `pre_exec` (`confine::apply`). std's own `uid`, `gid` and
/// `current_dir` are not used: std applies them before `pre_exec`, entering
/// the view and joining the cgroup need root, and the working directory is
/// the view's. The command drops the view, closing the agent's tree
/// descriptors, when it is dropped after the fork.
fn command(req: &ExecRequest, view: View, cgroup: ExecCgroup) -> Command {
    let (program, args) = req
        .argv
        .split_first()
        .map_or(("", &[][..]), |(p, a)| (p.as_str(), a));
    let filter = confine::workload_filter(req.confine.no_net);
    let mut cmd = Command::new(program);
    // Its own process group, so a hang-up kills everything it started.
    cmd.process_group(0);
    // SAFETY: `apply` makes only async-signal-safe calls (unshare, mount,
    // openat2, mkdirat, mknodat, move_mount, chdir, pivot_root, umount2,
    // close, write, pread, setgroups, setgid, setuid, prctl, syscall) and
    // does not allocate. Every descriptor it uses is close-on-exec, so the
    // workload never holds one.
    unsafe {
        cmd.pre_exec(move || confine::apply(&view, &cgroup, &filter));
    }
    cmd.args(args)
        .env_clear()
        .env("PATH", DEFAULT_PATH)
        .envs(req.env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

/// A program that a template may hold: see DESIGN.md §4.4.
const BOOT_PROGRAM: &str = "/sandpiper/boot";

/// The template's boot program. It runs once, as guest root, just before the
/// first exec that is not the host's wall probe: nothing from the template
/// may run until the walls are checked (§4.2), and the probe is always the
/// first exec of a machine that the host agent starts.
enum Boot {
    Waiting(PathBuf),
    /// Started, or the template has none.
    Done,
}

impl Boot {
    fn of_template(program: &Path) -> Self {
        // A dangling link counts, so that it fails at the start and is seen.
        if program.symlink_metadata().is_ok() {
            Boot::Waiting(program.into())
        } else {
            Boot::Done
        }
    }

    /// Start it, if that is still to do. After an error the next exec tries
    /// again, so no command runs beside a program that never started.
    fn start(&mut self) -> io::Result<()> {
        if let Boot::Waiting(program) = self {
            // Not waited for: `reap_orphans` takes it when it ends. Its own
            // group, so that the end of an exec does not end it.
            Command::new(program)
                .process_group(0)
                .current_dir("/")
                .env_clear()
                .env("PATH", DEFAULT_PATH)
                .stdin(Stdio::null())
                .spawn()?;
            *self = Boot::Done;
        }
        Ok(())
    }
}

/// Whether this is the host's wall check (`walls.rs` in the host agent). Only
/// the host chooses an exec's argv, so a workload cannot use this.
fn is_wall_probe(argv: &[String]) -> bool {
    argv.iter()
        .take(3)
        .map(String::as_str)
        .eq(["/sandpiper/guest", "probe", "walls"])
}

/// Reap orphaned processes. The agent may be PID 1, so anything a command
/// left behind is reparented here and must be waited for.
fn reap_orphans() {
    // SAFETY: waitpid with WNOHANG on any child; called only when no `Child`
    // handle of ours is outstanding.
    while unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) } > 0 {}
}

fn send(writer: &Mutex<File>, frame: &Frame) -> io::Result<()> {
    let mut w = writer.lock().expect("writer lock");
    write_frame(&mut *w, frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn words(argv: &[&str]) -> Vec<String> {
        argv.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn only_the_wall_probe_keeps_the_boot_program_waiting() {
        let probe = ["/sandpiper/guest", "probe", "walls", "--pids", "64"];
        assert!(is_wall_probe(&words(&probe)));
        assert!(!is_wall_probe(&words(&probe[..2])));
        assert!(!is_wall_probe(&words(&["sh", "-c", "probe walls"])));
        assert!(!is_wall_probe(&[]));
    }

    #[test]
    fn a_boot_program_starts_once_and_a_failed_start_is_tried_again() {
        let dir = std::env::temp_dir().join(format!("boot-program-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (program, log) = (dir.join("boot"), dir.join("log"));
        assert!(matches!(Boot::of_template(&program), Boot::Done));

        std::fs::write(
            &program,
            format!("#!/bin/sh\necho started >>{}\n", log.display()),
        )
        .unwrap();
        let mut boot = Boot::of_template(&program);
        // Not executable.
        assert!(boot.start().is_err());
        assert!(boot.start().is_err());

        std::fs::set_permissions(&program, PermissionsExt::from_mode(0o755)).unwrap();
        boot.start().unwrap();
        boot.start().unwrap();
        for _ in 0..500 {
            if std::fs::read_to_string(&log).is_ok_and(|l| l.ends_with('\n')) {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        thread::sleep(Duration::from_millis(200));
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "started\n");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
