//! The `pids` limit, enforced inside the guest (DESIGN.md §4.2, §4.4).
//! Host cgroups see only VMM threads, so the guest agent keeps its own:
//!
//! ```text
//! /sys/fs/cgroup/sandpiper/workloads           pids.max = the machine's limit
//! /sys/fs/cgroup/sandpiper/workloads/exec-<n>  pids.max = the exec's limit
//! ```
//!
//! Every directory is root's, mode 0755, so a workload (uid 1000) can read
//! the limits but cannot change them or move itself out of its exec's
//! cgroup.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

const MOUNT: &str = "/sys/fs/cgroup";
const SANDPIPER: &str = "/sys/fs/cgroup/sandpiper";
const WORKLOADS: &str = "/sys/fs/cgroup/sandpiper/workloads";

/// The guest's `pids` cgroups, made once at boot.
pub struct Pids {
    /// Names the next exec's cgroup, `exec-<n>`.
    next: u64,
}

impl Pids {
    /// Mount cgroup2 if it is not mounted, and turn on the `pids` controller
    /// down to `workloads`. A cgroup gets a `pids.max` only when its parent
    /// turns the controller on, so each level needs its own write. Fails if
    /// the guest kernel has no cgroup2 or no `pids` controller.
    pub fn setup() -> io::Result<Self> {
        mount_cgroup2()?;
        enable_pids(MOUNT)?;
        for dir in [SANDPIPER, WORKLOADS] {
            make_dir(dir)?;
            enable_pids(dir)?;
        }
        Ok(Pids { next: 0 })
    }

    /// Before fork: set the machine's limit on `workloads`, make this exec's
    /// cgroup with its own limit, and return its `cgroup.procs`, open for
    /// writing, for [`join`].
    pub fn prepare(&mut self, pids_machine: u32, pids_exec: u32) -> io::Result<File> {
        write(&format!("{WORKLOADS}/pids.max"), pids_machine)?;
        let dir = format!("{WORKLOADS}/exec-{}", self.next);
        self.next += 1;
        make_dir(&dir)?;
        let procs = write(&format!("{dir}/pids.max"), pids_exec).and_then(|()| {
            OpenOptions::new()
                .write(true)
                .open(format!("{dir}/cgroup.procs"))
        });
        if procs.is_err() {
            let _ = fs::remove_dir(&dir);
        }
        procs
    }

    /// Remove every exec cgroup that no process is in any more. One that
    /// still holds a process (something an exec left running) fails with
    /// `EBUSY` and stays; a later sweep tries it again.
    pub fn sweep(&self) {
        let Ok(dir) = fs::read_dir(WORKLOADS) else {
            return;
        };
        for entry in dir.flatten() {
            if entry.file_name().to_string_lossy().starts_with("exec-") {
                let _ = fs::remove_dir(entry.path());
            }
        }
    }
}

/// In the forked child, as root, before it can fork: move the child into
/// the cgroup whose `cgroup.procs` is `procs`. Only async-signal-safe calls.
pub fn join(procs: &File) -> io::Result<()> {
    // SAFETY: write of a static buffer to a descriptor the caller holds open.
    match unsafe { libc::write(procs.as_raw_fd(), b"0".as_ptr().cast(), 1) } {
        1 => Ok(()),
        n if n < 0 => Err(io::Error::last_os_error()),
        _ => Err(io::ErrorKind::WriteZero.into()),
    }
}

/// The `pids-cgroup` wall, from inside: this process is in an exec's own
/// cgroup, and both limits above it are `want`.
pub fn wall_holds(want: u32) -> bool {
    let read = |path: &str| fs::read_to_string(path).ok();
    let Some(own) = read("/proc/self/cgroup") else {
        return false;
    };
    exec_cgroup(&own).is_some_and(|path| {
        limits_hold(
            read(&format!("{MOUNT}{path}/pids.max")).as_deref(),
            read(&format!("{WORKLOADS}/pids.max")).as_deref(),
            want,
        )
    })
}

/// The cgroup path of this process if it is an exec's own cgroup,
/// `/sandpiper/workloads/exec-<n>`, from the content of `/proc/self/cgroup`.
fn exec_cgroup(proc_self_cgroup: &str) -> Option<&str> {
    let path = proc_self_cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))?;
    let n = path.strip_prefix("/sandpiper/workloads/exec-")?;
    (!n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())).then_some(path)
}

/// The `pids-cgroup` wall: whether the exec's `pids.max` and the machine's
/// (`workloads/pids.max`) are both finite and both `want`. Takes the content
/// of each file, or `None` for one that could not be read.
fn limits_hold(exec_max: Option<&str>, machine_max: Option<&str>, want: u32) -> bool {
    let is_want = |max: Option<&str>| max.is_some_and(|m| m.trim_end().parse() == Ok(want));
    is_want(exec_max) && is_want(machine_max)
}

fn mount_cgroup2() -> io::Result<()> {
    // SAFETY: statfs into a zeroed struct, and mount, with constant
    // NUL-terminated strings; each result is checked.
    unsafe {
        let mut st: libc::statfs = std::mem::zeroed();
        if libc::statfs(c"/sys/fs/cgroup".as_ptr(), &mut st) == 0
            && st.f_type as u64 == libc::CGROUP2_SUPER_MAGIC as u64
        {
            return Ok(());
        }
        if libc::mount(
            c"cgroup2".as_ptr(),
            c"/sys/fs/cgroup".as_ptr(),
            c"cgroup2".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            std::ptr::null(),
        ) != 0
        {
            let e = io::Error::last_os_error();
            return Err(io::Error::new(e.kind(), format!("mount cgroup2: {e}")));
        }
    }
    Ok(())
}

fn enable_pids(dir: &str) -> io::Result<()> {
    write(&format!("{dir}/cgroup.subtree_control"), "+pids")
}

/// Make a cgroup, root's, mode 0755. The mode is set again after `mkdir`,
/// which the umask can narrow: the wall probe, as the workload uid, reads
/// the limits through these directories.
fn make_dir(path: &str) -> io::Result<()> {
    fs::DirBuilder::new()
        .mode(0o755)
        .create(path)
        .and_then(|()| fs::set_permissions(path, fs::Permissions::from_mode(0o755)))
        .map_err(|e| io::Error::new(e.kind(), format!("make {path}: {e}")))
}

fn write(path: &str, value: impl std::fmt::Display) -> io::Result<()> {
    let value = value.to_string();
    OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|mut f| f.write_all(value.as_bytes()))
        .map_err(|e| io::Error::new(e.kind(), format!("write {value:?} to {path}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_cgroup_reads_the_unified_line() {
        let path = "/sandpiper/workloads/exec-12";
        assert_eq!(exec_cgroup("0::/sandpiper/workloads/exec-12\n"), Some(path));
        // A hybrid host lists v1 hierarchies too; only `0::` counts.
        assert_eq!(
            exec_cgroup("3:pids:/elsewhere\n0::/sandpiper/workloads/exec-12\n"),
            Some(path)
        );
    }

    #[test]
    fn exec_cgroup_refuses_anything_but_an_exec_cgroup() {
        for content in [
            "",
            "0::/\n",
            "0::/sandpiper/workloads\n",
            "0::/sandpiper/workloads/exec-\n",
            "0::/sandpiper/workloads/exec-x\n",
            "0::/sandpiper/workloads/exec-3/inner\n",
            "0::/sandpiper/workloads/exec-3 (deleted)\n",
            "0::/elsewhere/sandpiper/workloads/exec-3\n",
            // A v1 pids hierarchy is not the guest agent's cgroup.
            "3:pids:/sandpiper/workloads/exec-3\n",
        ] {
            assert_eq!(exec_cgroup(content), None, "{content:?}");
        }
    }

    #[test]
    fn limits_hold_only_when_both_are_the_wanted_value() {
        assert!(limits_hold(Some("1024\n"), Some("1024\n"), 1024));
        for (exec, machine) in [
            (Some("max\n"), Some("1024\n")),
            // A broken parent: the exec's limit alone does not hold the machine's.
            (Some("1024\n"), Some("max\n")),
            (Some("1024\n"), None),
            (None, Some("1024\n")),
            (Some("512\n"), Some("1024\n")),
            (Some("1024\n"), Some("2048\n")),
            (Some(""), Some("1024\n")),
        ] {
            assert!(!limits_hold(exec, machine, 1024), "{exec:?} {machine:?}");
        }
    }
}
