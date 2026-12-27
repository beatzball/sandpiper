//! One cgroup (v2) per machine (DESIGN.md §4.2): CPU, memory, process and
//! disk I/O limits from outside the guest, and `cgroup.kill` as the final
//! stop. Linux only.
//!
//! Layout. Under systemd with `Delegate=yes`, the host agent's own service
//! cgroup is the base: the agent moves itself into `<base>/agent`, because a
//! cgroup that hands controllers to children may hold no processes itself.
//! Run any other way (by hand, for development), the base is
//! `/sys/fs/cgroup/sandpiper`. Machines are `<base>/<machine id>`, and the
//! egress proxy is `<base>/proxy`.

use std::fs;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

const MOUNT: &str = "/sys/fs/cgroup";
const CONTROLLERS: &str = "+cpu +memory +pids +io";

/// Memory the VMM process needs beyond the guest's RAM.
const VMM_OVERHEAD_MIB: u64 = 256;
/// Threads and processes of one machine: its supervisor, VMM and relay.
/// Not the policy's `pids`: host cgroups see only VMM threads, so the guest
/// enforces that one (§4.2).
const MAX_PIDS: u32 = 1024;
/// The egress proxy: it holds one host's connections, and never forks. Its
/// memory limit follows the number of machines that the host takes, so that
/// all of them can fill their connections at once: see [`proxy_memory`].
const PROXY_MEM_BASE: u64 = 128 << 20;
const PROXY_MEM_PER_MACHINE: u64 = 64 << 20;
const PROXY_PIDS: u32 = 8;
/// Disk I/O ceiling per machine.
const IO_BPS: u64 = 200 << 20;
const IO_IOPS: u64 = 4000;

/// A machine's resolved `resources` (§7.1).
#[derive(Clone, Copy)]
pub struct Limits {
    pub cpus: u32,
    pub mem_mib: u32,
}

/// The most memory that the egress proxy may use, in bytes. A ceiling: it
/// takes none of it at the start.
fn proxy_memory(max_machines: usize) -> u64 {
    let machines = u64::try_from(max_machines).unwrap_or(u64::MAX);
    PROXY_MEM_PER_MACHINE
        .saturating_mul(machines)
        .saturating_add(PROXY_MEM_BASE)
}

pub struct Root {
    base: PathBuf,
    /// The whole disk that holds machine images, as `major:minor`, if it
    /// has one.
    disk: Option<String>,
}

fn write(path: &Path, value: &str) -> io::Result<()> {
    fs::OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|mut f| f.write_all(value.as_bytes()))
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("write {value:?} to {}: {e}", path.display()),
            )
        })
}

impl Root {
    /// Find or make the base cgroup and turn on its controllers. `state` is
    /// the directory machine images live in; its disk gets the I/O limit.
    pub fn setup(state: &Path) -> io::Result<Self> {
        let own = fs::read_to_string("/proc/self/cgroup")?;
        let own = own
            .lines()
            .find_map(|l| l.strip_prefix("0::"))
            .ok_or_else(|| io::Error::other("cgroup v2 is required"))?
            .to_owned();
        let delegated = std::env::var_os("INVOCATION_ID").is_some() && own.ends_with(".service");
        let base = if delegated {
            let base = Path::new(MOUNT).join(own.trim_start_matches('/'));
            let agent = base.join("agent");
            fs::create_dir_all(&agent)?;
            write(&agent.join("cgroup.procs"), "0")?;
            base
        } else {
            let base = Path::new(MOUNT).join("sandpiper");
            fs::create_dir_all(&base)?;
            write(
                &Path::new(MOUNT).join("cgroup.subtree_control"),
                CONTROLLERS,
            )?;
            base
        };
        write(&base.join("cgroup.subtree_control"), CONTROLLERS)?;
        let disk = match whole_disk(state) {
            Ok(d) => Some(d),
            Err(e) => {
                eprintln!("sandpiperd: machines get no disk I/O limit: {e}");
                None
            }
        };
        Ok(Self { disk, base })
    }

    /// Kill and remove machine cgroups a previous run left behind. Returns
    /// those that keep processes anyway, with the uids of those processes,
    /// which must not go to a new machine until they are gone.
    pub fn remove_leftovers(&self) -> Vec<(Vec<u32>, Group)> {
        let mut stuck = Vec::new();
        let Ok(dir) = fs::read_dir(&self.base) else {
            return stuck;
        };
        for entry in dir.flatten() {
            let name = entry.file_name();
            if crate::ids::is_id(&name.to_string_lossy(), "m") {
                let g = Group { path: entry.path() };
                let _ = g.kill();
                if g.remove().is_err() {
                    stuck.push((g.uids(), g));
                }
            }
        }
        stuck
    }

    pub fn create(&self, id: &str, limits: Limits) -> io::Result<Group> {
        let path = self.base.join(id);
        fs::create_dir(&path)?;
        let g = Group { path };
        let set = |file: &str, value: String| write(&g.path.join(file), &value);
        let applied = g
            .limit_memory((u64::from(limits.mem_mib) + VMM_OVERHEAD_MIB) << 20)
            .and_then(|()| set("pids.max", MAX_PIDS.to_string()))
            .and_then(|()| {
                set(
                    "cpu.max",
                    format!("{} 100000", u64::from(limits.cpus) * 100_000),
                )
            })
            .and_then(|()| match &self.disk {
                Some(disk) => set(
                    "io.max",
                    format!("{disk} rbps={IO_BPS} wbps={IO_BPS} riops={IO_IOPS} wiops={IO_IOPS}"),
                ),
                None => Ok(()),
            });
        if let Err(e) = applied {
            let _ = g.remove();
            return Err(e);
        }
        Ok(g)
    }

    /// The egress proxy's group (DESIGN.md §4.2), with its own memory and
    /// process limits. One a previous run left behind is emptied first.
    pub fn create_proxy(&self, max_machines: usize) -> io::Result<Group> {
        let g = Group {
            path: self.base.join("proxy"),
        };
        if g.path.exists() {
            let _ = g.kill();
            g.remove()?;
        }
        fs::create_dir(&g.path)?;
        let applied = g
            .limit_memory(proxy_memory(max_machines))
            .and_then(|()| write(&g.path.join("pids.max"), &PROXY_PIDS.to_string()));
        if let Err(e) = applied {
            let _ = g.remove();
            return Err(e);
        }
        Ok(g)
    }
}

#[derive(Clone)]
pub struct Group {
    path: PathBuf,
}

impl Group {
    /// Make the child of `cmd` start inside the group: it writes `0` into
    /// `cgroup.procs` before it execs.
    pub fn join(&self, cmd: &mut Command) -> io::Result<()> {
        let procs = fs::OpenOptions::new()
            .write(true)
            .open(self.path.join("cgroup.procs"))?;
        // SAFETY: the closure makes one write(2) call, which is safe between
        // fork and exec. `cmd` owns `procs`, which is close-on-exec.
        unsafe {
            cmd.pre_exec(move || {
                if libc::write(procs.as_raw_fd(), b"0".as_ptr().cast(), 1) == 1 {
                    Ok(())
                } else {
                    Err(io::Error::last_os_error())
                }
            });
        }
        Ok(())
    }

    /// At most `bytes` of memory, and no swap.
    fn limit_memory(&self, bytes: u64) -> io::Result<()> {
        write(&self.path.join("memory.max"), &bytes.to_string())?;
        match write(&self.path.join("memory.swap.max"), "0") {
            // No swap accounting: there is no swap to limit.
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            r => r,
        }
    }

    /// SIGKILL every process in the group at once.
    pub fn kill(&self) -> io::Result<()> {
        write(&self.path.join("cgroup.kill"), "1")
    }

    /// The uids of the processes in the group.
    fn uids(&self) -> Vec<u32> {
        let procs = fs::read_to_string(self.path.join("cgroup.procs")).unwrap_or_default();
        let mut uids: Vec<u32> = procs
            .split_whitespace()
            .filter_map(|pid| fs::read_to_string(format!("/proc/{pid}/status")).ok())
            .filter_map(|status| {
                status
                    .lines()
                    .find_map(|l| l.strip_prefix("Uid:"))
                    .and_then(|v| v.split_whitespace().next()?.parse().ok())
            })
            .collect();
        uids.sort_unstable();
        uids.dedup();
        uids
    }

    /// Whether any process is left in the group.
    pub fn populated(&self) -> bool {
        fs::read_to_string(self.path.join("cgroup.events"))
            .map(|s| s.lines().any(|l| l == "populated 1"))
            .unwrap_or(false)
    }

    /// Remove the group once its processes are gone.
    pub fn remove(&self) -> io::Result<()> {
        for _ in 0..250 {
            match fs::remove_dir(&self.path) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                // Busy until the last killed process has been reaped.
                Err(_) => thread::sleep(Duration::from_millis(20)),
            }
        }
        fs::remove_dir(&self.path)
    }
}

/// `major:minor` of the whole disk under `path`. `io.max` takes only whole
/// disks, not partitions.
fn whole_disk(path: &Path) -> io::Result<String> {
    let dev = fs::metadata(path)?.dev();
    let (major, minor) = (libc::major(dev), libc::minor(dev));
    if major == 0 {
        return Err(io::Error::other(format!(
            "{} is not on a block device, so its disk I/O cannot be limited",
            path.display()
        )));
    }
    let sys = fs::canonicalize(format!("/sys/dev/block/{major}:{minor}"))?;
    let disk = if sys.join("partition").exists() {
        sys.parent()
            .ok_or_else(|| io::Error::other("partition without a disk"))?
            .to_path_buf()
    } else {
        sys
    };
    Ok(fs::read_to_string(disk.join("dev"))?.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_proxys_memory_limit_follows_the_number_of_machines() {
        const MIB: u64 = 1 << 20;
        assert_eq!(proxy_memory(0), 128 * MIB);
        assert_eq!(proxy_memory(1), 192 * MIB);
        assert_eq!(proxy_memory(16), 1152 * MIB);
        // A number that no host has does not wrap round to a small limit.
        assert_eq!(proxy_memory(usize::MAX), u64::MAX);
    }
}
