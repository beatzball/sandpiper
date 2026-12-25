//! The filesystem view of one exec (DESIGN.md §7, D2).
//!
//! Each exec runs in a mount namespace of its own. Its root holds only the
//! `read` and `write` prefixes of the last level of its `fs_chain`, each a
//! clone of the guest's tree there with every mount under it: read-only for
//! `read`, writable for `write`. Write wins over read. Only `deny` takes
//! access away: each denied prefix is covered by an empty mount that no
//! workload can open (§7), and each directory between a `write` prefix
//! and a cover is mounted onto itself, so a rename cannot move the cover.
//! `/proc`, a fresh minimal `/dev` and a fresh `/dev/shm` of the exec's own
//! are always in the view.
//!
//! [`View::plan`] runs in the agent, as root, before fork. It resolves every
//! prefix through symlinks, checks each level against the level above
//! (§7.1), and makes every mount of the view, detached. What fails there
//! refuses the exec with a message. [`View::enter`] runs in the child before
//! exec: it attaches those mounts in a new mount namespace and makes the
//! result the child's root. It makes plain syscalls and does not allocate.
//!
//! Each place the child attaches a mount is opened with
//! `RESOLVE_NO_SYMLINKS`. A workload that swaps a directory for a symlink,
//! in a tree that another exec can write, then makes the exec fail instead
//! of moving a mount. A workload cannot undo its view: it has no
//! capabilities, and the workload filter refuses every way into a user
//! namespace, where it could get some (`confine::workload_filter`).

use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use sandpiper_policy::{Fs, check_fs, under};
use sandpiper_proto::Confine;

use crate::confine::{WORKLOAD_GID, WORKLOAD_UID};

/// The agent's own area: a tmpfs, root's, mode 0700. Mounted at boot by
/// [`setup`].
const RUN: &str = "/run/sandpiper";
const RUN_C: &CStr = c"/run/sandpiper";
/// Where each view is put together, in the child's own mount namespace,
/// before it becomes the child's root. Made at boot by [`setup`].
const STAGING: &str = "/run/sandpiper/view";
const STAGING_C: &CStr = c"/run/sandpiper/view";
/// What covers a denied file: empty, root's, mode 0. Made at boot.
const EMPTY_FILE: &str = "/run/sandpiper/empty";
const EMPTY_FILE_C: &CStr = c"/run/sandpiper/empty";
/// The parts every view holds whatever its prefixes, made fresh for it.
/// A `deny` under one is covered too (§7: deny always wins).
const FRESH: [&str; 2] = ["/proc", "/dev"];
/// The device nodes every view gets from the guest's `/dev`.
const DEVICES: [&str; 6] = ["null", "zero", "full", "random", "urandom", "tty"];
/// The links in every view's `/dev`.
const DEV_LINKS: [(&CStr, &CStr); 4] = [
    (c"fd", c"/proc/self/fd"),
    (c"stdin", c"/proc/self/fd/0"),
    (c"stdout", c"/proc/self/fd/1"),
    (c"stderr", c"/proc/self/fd/2"),
];

/// A `read` prefix: read-only, no setuid, no device nodes.
const READ: u64 = libc::MOUNT_ATTR_RDONLY | libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NODEV;
/// A `write` prefix, the view's root and its `/dev/shm`: no setuid, no
/// device nodes.
const WRITE: u64 = libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NODEV;
/// A cover over a denied prefix.
const SEALED: u64 = READ | libc::MOUNT_ATTR_NOEXEC;

/// At boot: the agent's area on a tmpfs, the staging directory in it, and
/// the empty file that covers a denied file. Only root can reach them (mode
/// 0700).
pub fn setup() -> io::Result<()> {
    mount_run().map_err(context(format!("mount a tmpfs on {RUN}")))?;
    root_dir(STAGING).map_err(context(format!("make {STAGING}")))?;
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o000)
        .custom_flags(libc::O_NOFOLLOW)
        .open(EMPTY_FILE)
        .and_then(|f| {
            std::os::unix::fs::fchown(&f, Some(0), Some(0))?;
            f.set_permissions(fs::Permissions::from_mode(0o000))
        })
        .map_err(context(format!("make {EMPTY_FILE}")))
}

/// A tmpfs on [`RUN`], root's, mode 0700, made there if missing. On a
/// tmpfs the area is root's whatever the root filesystem is: on a directory
/// root (`sandpiper-vmm run --root`, over virtio-fs) each file belongs to
/// the host user, and root cannot `chown` it. It also keeps the area off
/// the machine's disk. The mount point must be a directory, not a symlink.
fn mount_run() -> io::Result<()> {
    match fs::create_dir(RUN) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        r => r?,
    }
    let at = open_nofollow(libc::AT_FDCWD, RUN_C, libc::O_PATH | libc::O_DIRECTORY)?;
    let tree = tmpfs(
        &[(c"mode", c"0700")],
        libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NODEV | libc::MOUNT_ATTR_NOEXEC,
    )?;
    move_mount(&tree, &at)
}

/// Make a directory, root's, mode 0700. One that exists is taken over if it
/// is a directory and not a symlink.
fn root_dir(path: &str) -> io::Result<()> {
    match fs::create_dir(path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        r => r?,
    }
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(io::Error::other("it is not a directory"));
    }
    std::os::unix::fs::chown(path, Some(0), Some(0))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

/// The view of one exec, planned: every mount made, none attached yet.
pub struct View {
    /// In the order they are attached: the view's root, the prefixes
    /// shallowest first, `/proc`, `/dev`, the pins shallowest first, then
    /// the covers.
    mounts: Vec<Mount>,
    cwd: CString,
}

impl View {
    /// In the agent, before fork, as root. See the module comment. The tree
    /// descriptors are close-on-exec, and the agent closes its own when it
    /// drops the view after fork.
    pub fn plan(confine: &Confine, cwd: &str) -> io::Result<View> {
        let layout = Layout::of(confine)?;
        let cwd = CString::new(cwd).map_err(|_| io::Error::other("the cwd holds a NUL byte"))?;
        let root = tmpfs(&[(c"mode", c"0755")], WRITE).map_err(context("the view's root"))?;
        let mut mounts = vec![Mount::made(root, "/", true)?];
        for (path, access) in &layout.prefixes {
            let (field, attr) = match access {
                Access::Read => ("fs.read", READ),
                Access::Write => ("fs.write", WRITE),
            };
            let (tree, dir) =
                clone_prefix(path, attr).map_err(context(format!("{field} {path:?}")))?;
            mounts.push(Mount::made(tree, path, dir)?);
        }
        let proc = clone_tree(libc::AT_FDCWD, c"/proc", libc::AT_RECURSIVE, 0)
            .map_err(context("/proc"))?;
        mounts.push(Mount::made(proc, "/proc", true)?);
        mounts.extend(dev()?);
        for (path, cover) in &layout.denies {
            if *cover == Cover::Make {
                make_denied(path).map_err(context(format!("fs.deny {path:?}")))?;
            }
        }
        // Each pin is its own directory mounted onto itself, writable, so
        // the workload cannot rename or remove it and move a cover away.
        // The cost: `rename` and `link` across a pinned directory fail with
        // `EXDEV`, as across any mount.
        for dir in &layout.pins {
            let (tree, _) = clone_prefix(dir, WRITE)
                .map_err(context(format!("{dir:?}, above a denied prefix")))?;
            mounts.push(Mount::existing(tree, dir)?);
        }
        for (path, cover) in &layout.denies {
            let tree = match cover {
                Cover::File => clone_tree(
                    libc::AT_FDCWD,
                    EMPTY_FILE_C,
                    libc::AT_SYMLINK_NOFOLLOW,
                    SEALED,
                ),
                Cover::Dir | Cover::Make => tmpfs(&[(c"mode", c"000")], SEALED),
            };
            let tree = tree.map_err(context(format!("fs.deny {path:?}")))?;
            mounts.push(Mount::found(tree, path)?);
        }
        Ok(View { mounts, cwd })
    }

    /// In the child, as root, before the uid drop: a new mount namespace,
    /// every mount attached, then `pivot_root` into the view and the old
    /// root taken away. Async-signal-safe: plain syscalls, no allocation.
    pub fn enter(&self) -> io::Result<()> {
        // SAFETY: plain syscalls with NUL-terminated constants; each result
        // is checked.
        unsafe {
            if libc::unshare(libc::CLONE_NEWNS) != 0
                || libc::mount(
                    std::ptr::null(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    libc::MS_REC | libc::MS_PRIVATE,
                    std::ptr::null(),
                ) != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        for m in &self.mounts {
            m.attach()?;
        }
        // `pivot_root(".", ".")` stacks the old root on the new one, and
        // the detach then takes it away: no directory for the old root is
        // needed.
        // SAFETY: as above.
        unsafe {
            if libc::chdir(STAGING_C.as_ptr()) != 0
                || libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) != 0
                || libc::umount2(c".".as_ptr(), libc::MNT_DETACH) != 0
                || libc::chdir(c"/".as_ptr()) != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// In the child, after the uid drop: enter the exec's working
    /// directory, in the view, as the workload. Async-signal-safe.
    pub fn enter_cwd(&self) -> io::Result<()> {
        // SAFETY: chdir with a NUL-terminated string the view owns.
        if unsafe { libc::chdir(self.cwd.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// A fresh `/dev`: a tmpfs holding binds of a few device nodes from the
/// guest's `/dev`, the usual links into `/proc/self/fd`, and a `/dev/shm`
/// of its own, so `/dev/shm` is not a channel between execs.
fn dev() -> io::Result<Vec<Mount>> {
    let dev = tmpfs(
        &[(c"mode", c"0755")],
        libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NOEXEC,
    )
    .map_err(context("/dev"))?;
    for (name, target) in DEV_LINKS {
        // SAFETY: NUL-terminated constants, and a descriptor we own.
        if unsafe { libc::symlinkat(target.as_ptr(), dev.as_raw_fd(), name.as_ptr()) } != 0 {
            return Err(context("/dev")(io::Error::last_os_error()));
        }
    }
    let mut mounts = vec![Mount::made(dev, "/dev", true)?];
    for name in DEVICES {
        let path = format!("/dev/{name}");
        let node = clone_tree(
            libc::AT_FDCWD,
            &cstring(&path)?,
            libc::AT_SYMLINK_NOFOLLOW,
            libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NOEXEC,
        )
        .map_err(context(&path))?;
        mounts.push(Mount::made(node, &path, false)?);
    }
    let shm =
        tmpfs(&[(c"mode", c"1777"), (c"size", c"64m")], WRITE).map_err(context("/dev/shm"))?;
    mounts.push(Mount::made(shm, "/dev/shm", true)?);
    Ok(mounts)
}

/// One mount of a view: made in the agent, attached in the child.
struct Mount {
    /// A detached mount tree.
    tree: OwnedFd,
    at: At,
}

/// Where a [`Mount`] goes, inside the staging directory.
enum At {
    /// Made if it is missing. Each step is a directory, by its full path,
    /// and the name made in it: a directory on the way, then the mount
    /// point, a directory if `dir` and an empty file if not. With no steps,
    /// the staging directory itself: the view's root.
    Made {
        steps: Vec<(CString, CString)>,
        dir: bool,
    },
    /// A pinned directory, by its full path. It must be there: if it is
    /// gone, it was moved since the plan, and the exec fails.
    Existing(CString),
    /// A denied prefix, by its full path. Never made: one that is gone has
    /// nothing to hide.
    Found(CString),
}

impl Mount {
    /// `tree`, attached at `path` in the view, made there if missing.
    fn made(tree: OwnedFd, path: &str, dir: bool) -> io::Result<Mount> {
        let mut parent = STAGING.to_owned();
        let mut steps = Vec::new();
        for name in path.split('/').filter(|s| !s.is_empty()) {
            steps.push((cstring(&parent)?, cstring(name)?));
            parent.push('/');
            parent.push_str(name);
        }
        Ok(Mount {
            tree,
            at: At::Made { steps, dir },
        })
    }

    /// `tree`, attached at the directory `path`, which must be there.
    fn existing(tree: OwnedFd, path: &str) -> io::Result<Mount> {
        Ok(Mount {
            tree,
            at: At::Existing(cstring(&format!("{STAGING}{path}"))?),
        })
    }

    /// `tree`, attached over the denied prefix `path` if it is there.
    fn found(tree: OwnedFd, path: &str) -> io::Result<Mount> {
        Ok(Mount {
            tree,
            at: At::Found(cstring(&format!("{STAGING}{path}"))?),
        })
    }

    /// In the child. Async-signal-safe.
    fn attach(&self) -> io::Result<()> {
        let Some(target) = self.at.open()? else {
            return Ok(());
        };
        move_mount(&self.tree, &target)
    }
}

/// Attach the detached `tree` on `target`, both descriptors.
/// Async-signal-safe.
fn move_mount(tree: &OwnedFd, target: &OwnedFd) -> io::Result<()> {
    // SAFETY: move_mount between two descriptors we own, with empty paths.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            tree.as_raw_fd(),
            c"".as_ptr(),
            target.as_raw_fd(),
            c"".as_ptr(),
            libc::MOVE_MOUNT_F_EMPTY_PATH | libc::MOVE_MOUNT_T_EMPTY_PATH,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl At {
    /// In the child: the mount point, opened `O_PATH`, made first if it is
    /// missing; `None` for a denied prefix that is gone. Async-signal-safe.
    fn open(&self) -> io::Result<Option<OwnedFd>> {
        match self {
            At::Existing(path) => {
                open_nofollow(libc::AT_FDCWD, path, libc::O_PATH | libc::O_DIRECTORY).map(Some)
            }
            At::Found(path) => match open_nofollow(libc::AT_FDCWD, path, libc::O_PATH) {
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
                r => r.map(Some),
            },
            At::Made { steps, dir } => {
                let Some(((parent, name), on_the_way)) = steps.split_last() else {
                    return open_nofollow(
                        libc::AT_FDCWD,
                        STAGING_C,
                        libc::O_PATH | libc::O_DIRECTORY,
                    )
                    .map(Some);
                };
                for (parent, name) in on_the_way {
                    make_in(parent, name, true)?;
                }
                let parent = make_in(parent, name, *dir)?;
                open_nofollow(parent.as_raw_fd(), name, libc::O_PATH).map(Some)
            }
        }
    }
}

/// In the child: make `name` in the directory `parent` unless it exists, as
/// a directory, mode 0755, or an empty file. Returns `parent`, opened.
/// Async-signal-safe.
fn make_in(parent: &CStr, name: &CStr, dir: bool) -> io::Result<OwnedFd> {
    let at = open_nofollow(libc::AT_FDCWD, parent, libc::O_PATH | libc::O_DIRECTORY)?;
    // SAFETY: NUL-terminated strings, and a descriptor we own.
    let rc = unsafe {
        if dir {
            libc::mkdirat(at.as_raw_fd(), name.as_ptr(), 0o755)
        } else {
            libc::mknodat(at.as_raw_fd(), name.as_ptr(), libc::S_IFREG | 0o644, 0)
        }
    };
    if rc != 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EEXIST) {
            return Err(e);
        }
    }
    Ok(at)
}

/// Pin `path`, as resolved and checked, and clone the tree there with
/// every mount under it, `attr` set on each. A path swapped for a symlink
/// since it was resolved fails here instead of being bound. Returns whether
/// it is a directory.
fn clone_prefix(path: &str, attr: u64) -> io::Result<(OwnedFd, bool)> {
    let pin = File::from(open_nofollow(
        libc::AT_FDCWD,
        &cstring(path)?,
        libc::O_PATH,
    )?);
    let now = fs::read_link(format!("/proc/self/fd/{}", pin.as_raw_fd()))?;
    if now != Path::new(path) {
        return Err(io::Error::other(format!(
            "it changed after it was checked: it is now {now:?}"
        )));
    }
    let dir = pin.metadata()?.is_dir();
    let tree = clone_tree(
        pin.as_raw_fd(),
        c"",
        libc::AT_EMPTY_PATH | libc::AT_RECURSIVE,
        attr,
    )?;
    Ok((tree, dir))
}

/// A detached clone of the mount tree at `path` in `dir` (`open_tree`),
/// private, with `attr` set on every mount in it. With `AT_RECURSIVE` in
/// `flags` it holds every mount under `path`, so a mount under a read
/// prefix is read-only too.
fn clone_tree(dir: RawFd, path: &CStr, flags: libc::c_int, attr: u64) -> io::Result<OwnedFd> {
    // SAFETY: open_tree with a NUL-terminated path; the result is checked.
    let tree = owned(unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            dir,
            path.as_ptr(),
            libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC | flags as libc::c_uint,
        )
    })?;
    set_attr(&tree, attr)?;
    Ok(tree)
}

/// Set `attr` on every mount of a detached tree, and make each private, so
/// nothing mounted on it in the child reaches the agent's mounts (the guest
/// root is shared).
fn set_attr(tree: &OwnedFd, attr: u64) -> io::Result<()> {
    let attr = libc::mount_attr {
        attr_set: attr,
        attr_clr: 0,
        propagation: libc::MS_PRIVATE,
        userns_fd: 0,
    };
    // SAFETY: mount_setattr on a descriptor we own, with a struct of the
    // size given.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            tree.as_raw_fd(),
            c"".as_ptr(),
            (libc::AT_EMPTY_PATH | libc::AT_RECURSIVE) as libc::c_uint,
            &attr as *const libc::mount_attr,
            std::mem::size_of::<libc::mount_attr>(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A new tmpfs, detached, with `attr` set on its mount.
fn tmpfs(options: &[(&CStr, &CStr)], attr: u64) -> io::Result<OwnedFd> {
    // SAFETY: the mount API with NUL-terminated constants and descriptors we
    // own; each result is checked.
    unsafe {
        let ctx = owned(libc::syscall(
            libc::SYS_fsopen,
            c"tmpfs".as_ptr(),
            libc::FSOPEN_CLOEXEC,
        ))?;
        for (key, value) in options {
            check(libc::syscall(
                libc::SYS_fsconfig,
                ctx.as_raw_fd(),
                libc::FSCONFIG_SET_STRING as libc::c_uint,
                key.as_ptr(),
                value.as_ptr(),
                0,
            ))?;
        }
        check(libc::syscall(
            libc::SYS_fsconfig,
            ctx.as_raw_fd(),
            libc::FSCONFIG_CMD_CREATE as libc::c_uint,
            std::ptr::null::<libc::c_char>(),
            std::ptr::null::<libc::c_void>(),
            0,
        ))?;
        owned(libc::syscall(
            libc::SYS_fsmount,
            ctx.as_raw_fd(),
            libc::FSMOUNT_CLOEXEC,
            attr as libc::c_uint,
        ))
    }
}

/// Make a denied prefix that does not exist, under a write prefix, as an
/// empty directory, root's, mode 0, so the workload cannot make it (§7). A
/// directory missing on the way is made as the workload would make it: its
/// own, mode 0755. Each step is opened with `RESOLVE_NO_SYMLINKS`, so a
/// symlink swapped in by a workload fails the exec.
fn make_denied(path: &str) -> io::Result<()> {
    let names: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let mut dir = open_nofollow(libc::AT_FDCWD, c"/", libc::O_PATH | libc::O_DIRECTORY)?;
    for (i, name) in names.iter().enumerate() {
        let last = i + 1 == names.len();
        let name = cstring(name)?;
        if !last {
            match open_nofollow(dir.as_raw_fd(), &name, libc::O_PATH | libc::O_DIRECTORY) {
                Ok(next) => {
                    dir = next;
                    continue;
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
                Err(e) => return Err(e),
            }
        }
        // SAFETY: mkdirat and fchownat with NUL-terminated strings and a
        // descriptor we own; each result is checked.
        unsafe {
            if libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), if last { 0 } else { 0o755 }) != 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() != Some(libc::EEXIST) {
                    return Err(e);
                }
            } else if !last
                && libc::fchownat(
                    dir.as_raw_fd(),
                    name.as_ptr(),
                    WORKLOAD_UID,
                    WORKLOAD_GID,
                    libc::AT_SYMLINK_NOFOLLOW,
                ) != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        if !last {
            dir = open_nofollow(dir.as_raw_fd(), &name, libc::O_PATH | libc::O_DIRECTORY)?;
        }
    }
    Ok(())
}

/// `openat2` with `RESOLVE_NO_SYMLINKS`, close-on-exec: fails on a symlink
/// anywhere in `path`. Async-signal-safe.
fn open_nofollow(dir: RawFd, path: &CStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: all zeroes is a valid `open_how`: no mode, no resolve flags.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_NO_SYMLINKS;
    // SAFETY: openat2 with a NUL-terminated path and a struct of the size
    // given; the result is checked.
    owned(unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir,
            path.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of::<libc::open_how>(),
        )
    })
}

/// The descriptor a syscall returned, owned, or its error.
/// Async-signal-safe.
fn owned(rc: libc::c_long) -> io::Result<OwnedFd> {
    check(rc)?;
    // SAFETY: a descriptor the kernel just returned, owned by nothing else.
    Ok(unsafe { OwnedFd::from_raw_fd(rc as RawFd) })
}

fn check(rc: libc::c_long) -> io::Result<()> {
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn cstring(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| io::Error::other(format!("{s:?} holds a NUL byte")))
}

fn context(what: impl std::fmt::Display) -> impl FnOnce(io::Error) -> io::Error {
    move |e| io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// How a prefix is mounted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Write,
}

/// What covers a denied prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cover {
    /// An empty read-only tmpfs, root's, mode 0: `ls` fails with `EACCES`.
    Dir,
    /// The empty file, root's, mode 0.
    File,
    /// It does not exist and lies under a write prefix: it is made as an
    /// empty directory, root's, mode 0, then covered as a directory.
    Make,
}

/// What a view holds, from the resolved last level of the chain, before any
/// mount is made.
#[derive(Debug, PartialEq, Eq)]
struct Layout {
    /// Shallowest first.
    prefixes: Vec<(String, Access)>,
    /// Each directory between a write prefix and a denied prefix under it,
    /// shallowest first, mounted onto itself so it cannot be renamed.
    pins: Vec<String>,
    denies: Vec<(String, Cover)>,
}

impl Layout {
    /// Resolve every level of the chain, check each against the level above
    /// (§7.1), and lay out the last.
    fn of(confine: &Confine) -> io::Result<Layout> {
        let levels = confine
            .fs_chain
            .iter()
            .map(Level::resolve)
            .collect::<io::Result<Vec<_>>>()?;
        for (i, pair) in levels.windows(2).enumerate() {
            pair[1].check_within(&pair[0]).map_err(context(format!(
                "fs level {} of {}",
                i + 2,
                levels.len()
            )))?;
        }
        let last = levels
            .last()
            .ok_or_else(|| io::Error::other("the fs_chain is empty"))?;
        Ok(Layout::from_level(last))
    }

    /// Write wins: a read prefix under a write prefix is dropped, and only a
    /// write prefix under a read prefix is mounted on top of it. A prefix
    /// under another that already grants as much, or under a deny, adds
    /// nothing and is dropped. A denied prefix is covered if it is in the
    /// view (under a prefix kept, under `/proc` or `/dev`, or above one of
    /// them) and not under another deny; one that does not exist is made
    /// only under a write prefix, and is dropped otherwise, as nothing is
    /// there to hide and this exec cannot make it. Each directory between a
    /// write prefix and a cover under it is pinned.
    fn from_level(level: &Level) -> Layout {
        let fs = &level.fs;
        let within = |p: &str, list: &[&str]| list.iter().any(|q| under(p, q));
        let mut writes: Vec<&str> = Vec::new();
        for p in granting(&fs.write, &fs.deny) {
            if !within(p, &writes) {
                writes.push(p);
            }
        }
        let mut reads: Vec<&str> = Vec::new();
        for p in granting(&fs.read, &fs.deny) {
            if !within(p, &writes) && !within(p, &reads) {
                reads.push(p);
            }
        }
        let mut prefixes: Vec<(String, Access)> = reads
            .iter()
            .map(|p| (p.to_string(), Access::Read))
            .chain(writes.iter().map(|p| (p.to_string(), Access::Write)))
            .collect();
        prefixes.sort_by(|(a, _), (b, _)| depth(a).cmp(&depth(b)).then_with(|| a.cmp(b)));

        let in_view: Vec<&str> = reads.iter().chain(&writes).chain(&FRESH).copied().collect();
        let mut order: Vec<(&str, Option<bool>)> = fs
            .deny
            .iter()
            .map(String::as_str)
            .zip(level.deny_found.iter().copied())
            .collect();
        order.sort_by_key(|(p, _)| depth(p));
        let mut covered: Vec<&str> = Vec::new();
        let mut denies = Vec::new();
        for (p, found) in order {
            let shown = within(p, &in_view) || in_view.iter().any(|q| under(q, p));
            if within(p, &covered) || !shown {
                continue;
            }
            let cover = match found {
                Some(true) => Cover::Dir,
                Some(false) => Cover::File,
                None if within(p, &writes) => Cover::Make,
                None => continue,
            };
            covered.push(p);
            denies.push((p.to_owned(), cover));
        }
        // A cover is a mount on the denied path alone: renaming a directory
        // above it would move the cover away with it. A mount point cannot
        // be renamed or removed in its namespace.
        let mut pins: Vec<String> = Vec::new();
        for (d, _) in &denies {
            let Some(w) = writes.iter().find(|w| under(d, w)) else {
                continue;
            };
            let mut dir = d.as_str();
            while let Some((parent, _)) = dir.rsplit_once('/') {
                if parent.is_empty() || parent == *w || !under(parent, w) {
                    break;
                }
                pins.push(parent.to_owned());
                dir = parent;
            }
        }
        pins.sort_by(|a, b| depth(a).cmp(&depth(b)).then_with(|| a.cmp(b)));
        pins.dedup();
        Layout {
            prefixes,
            pins,
            denies,
        }
    }
}

/// The prefixes of `list` that no prefix of `deny` covers, shallowest
/// first.
fn granting<'a>(list: &'a [String], deny: &[String]) -> Vec<&'a str> {
    let mut v: Vec<&str> = list
        .iter()
        .map(String::as_str)
        .filter(|p| !deny.iter().any(|d| under(p, d)))
        .collect();
    v.sort_by_key(|p| depth(p));
    v
}

fn depth(p: &str) -> usize {
    p.split('/').filter(|s| !s.is_empty()).count()
}

/// One level of the chain, every prefix resolved through symlinks, as root
/// (§7.1).
struct Level {
    fs: Fs,
    /// The prefix each of `fs.read` was given as.
    read_given: Vec<String>,
    /// The prefix each of `fs.write` was given as.
    write_given: Vec<String>,
    /// For each of `fs.deny`: whether it is a directory, or `None` if it
    /// does not exist.
    deny_found: Vec<Option<bool>>,
}

impl Level {
    /// A `read` or `write` prefix that does not exist is dropped.
    fn resolve(given: &sandpiper_proto::Fs) -> io::Result<Level> {
        let mut level = Level {
            fs: Fs {
                read: Vec::new(),
                write: Vec::new(),
                deny: Vec::new(),
            },
            read_given: Vec::new(),
            write_given: Vec::new(),
            deny_found: Vec::new(),
        };
        for p in &given.read {
            if let Some(r) = resolve(p)? {
                level.fs.read.push(r);
                level.read_given.push(p.clone());
            }
        }
        for p in &given.write {
            if let Some(r) = resolve(p)? {
                level.fs.write.push(r);
                level.write_given.push(p.clone());
            }
        }
        for p in &given.deny {
            let (r, found) = resolve_deny(p)?;
            // There a symlink leads one way for the agent and another for
            // the exec, such as `/proc/self`: what it resolved to here is
            // not what the exec would reach.
            if r != *p && FRESH.iter().any(|f| under(p, f)) {
                return Err(io::Error::other(format!(
                    "fs.deny {p:?} goes through a symlink, to {r:?}; under /proc and /dev, \
                     which every view makes fresh, that is not where it leads for the exec"
                )));
            }
            level.fs.deny.push(r);
            level.deny_found.push(found);
        }
        Ok(level)
    }

    /// Refuse a level that, with symlinks resolved, is not within the level
    /// above. The host checked the strings; this checks what they point to
    /// now. The message names the prefix and what it resolved to.
    fn check_within(&self, above: &Level) -> io::Result<()> {
        let Err(w) = check_fs(&self.fs, &above.fs) else {
            return Ok(());
        };
        let index = |list: &str| -> Option<usize> {
            w.field
                .strip_prefix(list)?
                .strip_prefix('[')?
                .strip_suffix(']')?
                .parse()
                .ok()
        };
        let named = |field: &str, given: &[String], resolved: &[String]| {
            let i = index(field)?;
            Some(format!(
                "{field} {:?} resolves to {:?}, which is not within {} of the level above",
                given.get(i)?,
                resolved.get(i)?,
                w.parent
            ))
        };
        let message = named("fs.read", &self.read_given, &self.fs.read)
            .or_else(|| named("fs.write", &self.write_given, &self.fs.write))
            .unwrap_or_else(|| format!("with symlinks resolved, {w}"));
        Err(io::Error::other(message))
    }
}

/// `p` with every symlink resolved (`realpath`), or `None` if it does not
/// exist.
fn resolve(p: &str) -> io::Result<Option<String>> {
    if !p.starts_with('/') {
        return Err(io::Error::other(format!("{p:?} is not an absolute path")));
    }
    match fs::canonicalize(p) {
        Ok(r) => {
            r.into_os_string().into_string().map(Some).map_err(|r| {
                io::Error::other(format!("{p:?} resolves to {r:?}, which is not UTF-8"))
            })
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(context(format!("resolve {p:?}"))(e)),
    }
}

/// A denied prefix, resolved like [`resolve`]. One that does not exist is
/// its nearest existing parent, resolved, then the rest of `p`, which holds
/// no symlink because none of it exists. With whether it is a directory, or
/// `None` if it does not exist.
fn resolve_deny(p: &str) -> io::Result<(String, Option<bool>)> {
    if let Some(r) = resolve(p)? {
        let dir = fs::metadata(&r)
            .map_err(context(format!("resolve {p:?}")))?
            .is_dir();
        return Ok((r, Some(dir)));
    }
    let (parent, name) = p.rsplit_once('/').expect("an absolute path holds a /");
    let (parent, _) = resolve_deny(if parent.is_empty() { "/" } else { parent })?;
    let joined = if parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    };
    Ok((joined, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh directory for one test, resolved, holding `dirs`.
    fn scratch(test: &str, dirs: &[&str]) -> String {
        let root =
            std::env::temp_dir().join(format!("sandpiper-view-{test}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        for d in dirs {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        fs::canonicalize(&root)
            .unwrap()
            .into_os_string()
            .into_string()
            .unwrap()
    }

    fn level(read: &[&str], write: &[&str], deny: &[&str]) -> sandpiper_proto::Fs {
        let own = |l: &[&str]| l.iter().map(|s| s.to_string()).collect();
        sandpiper_proto::Fs {
            read: own(read),
            write: own(write),
            deny: own(deny),
        }
    }

    fn layout(chain: Vec<sandpiper_proto::Fs>) -> io::Result<Layout> {
        Layout::of(&Confine {
            fs_chain: chain,
            pids_machine: 64,
            pids_exec: 64,
            no_net: false,
        })
    }

    fn prefixes(list: &[(&str, Access)]) -> Vec<(String, Access)> {
        list.iter().map(|(p, a)| (p.to_string(), *a)).collect()
    }

    #[test]
    fn prefixes_are_mounted_shallowest_first() {
        let t = scratch("depth", &["a/b", "c"]);
        let (ab, c) = (format!("{t}/a/b"), format!("{t}/c"));
        let got = layout(vec![level(&[&t], &[&ab, &c], &[])]).unwrap();
        assert_eq!(
            got.prefixes,
            prefixes(&[
                (&t, Access::Read),
                (&c, Access::Write),
                (&ab, Access::Write)
            ])
        );
        fs::remove_dir_all(&t).unwrap();
    }

    #[test]
    fn a_write_prefix_under_a_read_prefix_is_kept() {
        let t = scratch("write-under-read", &["w"]);
        let w = format!("{t}/w");
        let got = layout(vec![level(&[&t], &[&w], &[])]).unwrap();
        assert_eq!(
            got.prefixes,
            prefixes(&[(&t, Access::Read), (&w, Access::Write)])
        );
        fs::remove_dir_all(&t).unwrap();
    }

    #[test]
    fn a_read_prefix_under_a_write_prefix_is_dropped() {
        let t = scratch("read-under-write", &["r"]);
        let r = format!("{t}/r");
        let got = layout(vec![level(&[&r], &[&t], &[])]).unwrap();
        assert_eq!(got.prefixes, prefixes(&[(&t, Access::Write)]));
        fs::remove_dir_all(&t).unwrap();
    }

    #[test]
    fn a_missing_read_prefix_is_dropped() {
        let t = scratch("missing-read", &["r"]);
        let (missing, r) = (format!("{t}/missing"), format!("{t}/r"));
        let got = layout(vec![level(&[&missing, &r], &[], &[])]).unwrap();
        assert_eq!(got.prefixes, prefixes(&[(&r, Access::Read)]));
        fs::remove_dir_all(&t).unwrap();
    }

    #[test]
    fn a_level_outside_the_level_above_once_resolved_is_refused() {
        let t = scratch("outside", &["inside/sub", "outside"]);
        let inside = format!("{t}/inside");
        let link = format!("{t}/inside/link");
        std::os::unix::fs::symlink(format!("{t}/outside"), &link).unwrap();
        // The same strings, through a real directory, are within.
        let sub = format!("{t}/inside/sub");
        assert!(layout(vec![level(&[&inside], &[], &[]), level(&[&sub], &[], &[])]).is_ok());
        let err = layout(vec![level(&[&inside], &[], &[]), level(&[&link], &[], &[])])
            .expect_err("a level outside the one above is refused");
        assert_eq!(
            err.to_string(),
            format!(
                "fs level 2 of 2: fs.read {link:?} resolves to \"{t}/outside\", which is not \
                 within fs.read [\"{inside}\"] or fs.write [] of the level above"
            )
        );
        fs::remove_dir_all(&t).unwrap();
    }

    #[test]
    fn denied_prefixes_are_covered_made_or_dropped() {
        let t = scratch("deny", &["secret", "w"]);
        fs::write(format!("{t}/key"), "").unwrap();
        let w = format!("{t}/w");
        let (secret, key) = (format!("{t}/secret"), format!("{t}/key"));
        let (made, gone) = (format!("{t}/w/new"), format!("{t}/gone"));
        let under_secret = format!("{t}/secret/inner");
        let got = layout(vec![level(
            &[&t],
            &[&w],
            &[&secret, &key, &made, &gone, &under_secret],
        )])
        .unwrap();
        assert_eq!(
            got.denies,
            vec![
                (secret, Cover::Dir),
                (key, Cover::File),
                // Missing under a write prefix: made, so it cannot be made later.
                (made, Cover::Make),
                // Missing under a read prefix only, and under another deny: dropped.
            ]
        );
        fs::remove_dir_all(&t).unwrap();
    }

    /// `/proc` and `/dev` are in every view, so a deny under them is
    /// covered even with no prefix above it; so is a deny of `/`.
    #[test]
    fn denies_under_proc_and_dev_are_covered() {
        let t = scratch("deny-fresh", &["w"]);
        let w = format!("{t}/w");
        let got = layout(vec![level(&[&t], &[&w], &["/proc", "/dev/shm"])]).unwrap();
        assert_eq!(
            got.denies,
            vec![
                ("/proc".into(), Cover::Dir),
                ("/dev/shm".into(), Cover::Dir)
            ]
        );
        let got = layout(vec![level(&[&t], &[], &["/"])]).unwrap();
        assert_eq!(got.prefixes, Vec::new());
        assert_eq!(got.denies, vec![("/".into(), Cover::Dir)]);
        fs::remove_dir_all(&t).unwrap();
    }

    #[test]
    fn a_deny_through_a_symlink_under_proc_is_refused() {
        let err = layout(vec![level(&["/"], &[], &["/proc/self/environ"])])
            .expect_err("a symlink under /proc leads elsewhere for the exec");
        assert!(
            err.to_string().starts_with(&format!(
                "fs.deny \"/proc/self/environ\" goes through a symlink, to \"/proc/{}/environ\";",
                std::process::id()
            )),
            "{err}"
        );
    }

    /// A cover moves with its directory, so each directory between a write
    /// prefix and a deny under it is pinned. Not under a read prefix, which
    /// the workload cannot rename in, nor for a deny right under its prefix.
    #[test]
    fn the_parents_of_a_deny_under_a_write_prefix_are_pinned_shallowest_first() {
        let t = scratch("pins", &["w/repo", "w/a", "ro/x"]);
        fs::write(format!("{t}/w/repo/.env"), "").unwrap();
        fs::write(format!("{t}/ro/x/key"), "").unwrap();
        let w = format!("{t}/w");
        let got = layout(vec![level(
            &[&t],
            &[&w],
            &[
                &format!("{t}/w/repo/.env"),
                // Missing: made, with its missing parent.
                &format!("{t}/w/a/b/hidden"),
                &format!("{t}/w/top"),
                &format!("{t}/ro/x/key"),
            ],
        )])
        .unwrap();
        assert_eq!(
            got.pins,
            vec![
                format!("{t}/w/a"),
                format!("{t}/w/repo"),
                format!("{t}/w/a/b"),
            ]
        );
        fs::remove_dir_all(&t).unwrap();
    }
}
