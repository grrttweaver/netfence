//! Starts a program as the calling user inside an application's namespace.
//!
//! A network namespace alone is easy to step around on a desktop: filesystem sockets such as
//! Docker's or the session bus still lead to unrestricted processes. The child therefore gets a
//! private mount namespace in which those are hidden, and a private PID namespace, because
//! `/proc/<pid>/root` of any outside process with the same owner would lead straight back to them.

use std::ffi::{CStr, CString};
use std::fs;
use std::io;
use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use netfence_core::model::App;

use crate::sys::NetNs;

pub struct Caller {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

pub struct Launch {
    pub env: Vec<(String, String)>,
    pub cwd: Option<String>,
    pub stdio: Option<[OwnedFd; 3]>,
}

struct Mount {
    source: CString,
    target: CString,
    fstype: &'static CStr,
    flags: libc::c_ulong,
}

fn cstring(path: &Path) -> Result<CString, String> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| format!("bad path {}", path.display()))
}

/// Cover a path: directories with an empty tmpfs, anything else with /dev/null.
fn hide(path: &Path, mounts: &mut Vec<Mount>) -> Result<(), String> {
    let Ok(path) = path.canonicalize() else { return Ok(()) };
    let dir = path.is_dir();
    mounts.push(Mount {
        source: if dir { c"tmpfs" } else { c"/dev/null" }.into(),
        target: cstring(&path)?,
        fstype: if dir { c"tmpfs" } else { c"none" },
        flags: if dir { libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC } else { libc::MS_BIND },
    });
    Ok(())
}

fn mounts(app: &App, uid: u32, runtime: &Path, resolvers: &[IpAddr]) -> Result<Vec<Mount>, String> {
    let mut mounts = vec![];
    let resolv = runtime.join(format!("{}.resolv.conf", app.id));
    let text: String = resolvers.iter().map(|ip| format!("nameserver {ip}\n")).collect();
    fs::write(&resolv, text).map_err(|e| format!("cannot write {}: {e}", resolv.display()))?;
    if let Ok(target) = Path::new("/etc/resolv.conf").canonicalize() {
        mounts.push(Mount {
            source: cstring(&resolv)?,
            target: cstring(&target)?,
            fstype: c"none",
            flags: libc::MS_BIND,
        });
    }

    let user = PathBuf::from(format!("/run/user/{uid}"));
    let mut hidden: Vec<PathBuf> = vec![
        // The daemon's own socket: an application must not be able to edit its policy.
        runtime.into(),
        // Resolver daemons that would answer lookups from outside the namespace.
        "/run/systemd/resolve/io.systemd.Resolve".into(),
        "/run/systemd/resolve/io.systemd.Resolve.Monitor".into(),
        "/run/nscd".into(),
        // Under WSL these sockets start Windows programs, which no Linux firewall sees.
        "/run/WSL".into(),
        // Terminal multiplexers run commands for whoever connects.
        "/run/screen".into(),
        format!("/tmp/tmux-{uid}").into(),
    ];
    if !app.docker_socket {
        hidden.extend(["/run/docker.sock", "/run/containerd", "/run/podman"].map(PathBuf::from));
        hidden.extend(["docker.sock", "podman"].map(|p| user.join(p)));
    }
    if !app.dbus {
        hidden.extend(["/run/dbus", "/run/systemd/private"].map(PathBuf::from));
        hidden.extend(["bus", "systemd"].map(|p| user.join(p)));
    }
    for path in hidden {
        hide(&path, &mut mounts)?;
    }
    Ok(mounts)
}

/// The caller's groups, minus those that open the container engines' sockets. Unlike hiding the
/// sockets, this also holds when an engine restarts and creates a new one.
fn supplementary_groups(app: &App, pid: i32) -> Result<Vec<libc::gid_t>, String> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).map_err(|_| "the caller is gone".to_string())?;
    let groups = status.lines().find_map(|l| l.strip_prefix("Groups:")).unwrap_or("");
    let mut groups: Vec<libc::gid_t> = groups.split_whitespace().filter_map(|g| g.parse().ok()).collect();
    if !app.docker_socket {
        for socket in ["/run/docker.sock", "/run/podman/podman.sock"] {
            if let Ok(meta) = fs::metadata(socket) {
                groups.retain(|g| *g != meta.gid());
            }
        }
    }
    Ok(groups)
}

fn check(result: libc::c_int) -> io::Result<()> {
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Fork twice and return in the grandchild, which goes on to become the application.
///
/// `unshare` only moves *children* into the new PID namespace, so this process stays outside to
/// report the exit code. The first child is the namespace's process 1, which has to reap orphans
/// and whose exit kills everything else in there.
///
/// # Safety
/// Only call between fork and exec.
unsafe fn enter_pid_namespace(uid: u32, gid: u32, groups: &[libc::gid_t]) -> io::Result<()> {
    let child = libc::fork();
    check(child)?;
    if child > 0 {
        become_helper(uid, gid, groups);
        libc::_exit(reap_until_empty(child));
    }
    let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    check(libc::mount(c"proc".as_ptr(), c"/proc".as_ptr(), c"proc".as_ptr(), flags, std::ptr::null()))?;
    let child = libc::fork();
    check(child)?;
    if child > 0 {
        become_helper(uid, gid, groups);
        libc::_exit(reap_until_empty(child));
    }
    Ok(())
}

/// Give up everything a helper does not need. Its descriptors include the pipe `spawn` waits on.
unsafe fn become_helper(uid: u32, gid: u32, groups: &[libc::gid_t]) {
    libc::prctl(libc::PR_SET_NAME, c"netfence-init".as_ptr());
    // The application decides how to react to these; the helpers leave when it is gone.
    for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        libc::signal(signal, libc::SIG_IGN);
    }
    libc::syscall(libc::SYS_close_range, 0, u32::MAX, 0);
    if libc::setgroups(groups.len(), groups.as_ptr()) != 0
        || libc::setresgid(gid, gid, gid) != 0
        || libc::setresuid(uid, uid, uid) != 0
    {
        libc::_exit(126);
    }
}

/// Wait for every child and return the exit code of the one that matters.
unsafe fn reap_until_empty(main: libc::pid_t) -> libc::c_int {
    let mut code = 0;
    loop {
        let mut status = 0;
        match libc::wait(&mut status) {
            -1 if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) => {}
            -1 => return code,
            pid if pid == main && libc::WIFEXITED(status) => code = libc::WEXITSTATUS(status),
            pid if pid == main => code = 128 + libc::WTERMSIG(status),
            _ => {}
        }
    }
}

pub fn spawn(
    app: &App,
    ns: &NetNs,
    caller: &Caller,
    launch: Launch,
    runtime: &Path,
    resolvers: &[IpAddr],
) -> Result<Child, String> {
    let (program, args) = app.command.split_first().ok_or("the application has no command")?;
    let mounts = mounts(app, caller.uid, runtime, resolvers)?;
    let groups = supplementary_groups(app, caller.pid)?;
    let (uid, gid, ns_fd) = (caller.uid, caller.gid, ns.raw_fd());
    let cwd = app.cwd.clone().or(launch.cwd).unwrap_or_else(|| "/".into());
    let cwd = cstring(Path::new(&cwd))?;

    let mut command = Command::new(program);
    command.args(args).env_clear().envs(launch.env).env("NETFENCE_APP", &app.id);
    if !app.dbus {
        command.env_remove("DBUS_SESSION_BUS_ADDRESS");
    }
    match launch.stdio {
        Some([stdin, stdout, stderr]) => command.stdin(stdin).stdout(stdout).stderr(stderr),
        None => command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()),
    };

    // SAFETY: runs between fork and exec, so it only makes direct system calls on memory that was
    // prepared above. Any failure aborts the launch; nothing runs with part of the isolation.
    unsafe {
        command.pre_exec(move || {
            let null = std::ptr::null::<libc::c_char>();
            check(libc::setsid())?;
            check(libc::setns(ns_fd, libc::CLONE_NEWNET))?;
            check(libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWPID))?;
            check(libc::mount(null, c"/".as_ptr(), null, libc::MS_REC | libc::MS_SLAVE, null.cast()))?;
            for m in &mounts {
                let (source, target) = (m.source.as_ptr(), m.target.as_ptr());
                check(libc::mount(source, target, m.fstype.as_ptr(), m.flags, null.cast()))?;
            }
            enter_pid_namespace(uid, gid, &groups)?;
            check(libc::setgroups(groups.len(), groups.as_ptr()))?;
            check(libc::setresgid(gid, gid, gid))?;
            check(libc::setresuid(uid, uid, uid))?;
            // Without this, sudo or any other setuid program could hand back the power to leave.
            check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
            if libc::chdir(cwd.as_ptr()) != 0 {
                check(libc::chdir(c"/".as_ptr()))?;
            }
            Ok(())
        });
    }
    command.spawn().map_err(|e| format!("cannot start \"{program}\": {e}"))
}
