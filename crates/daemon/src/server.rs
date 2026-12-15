//! The Unix socket in front of the engine.

use std::ffi::CString;
use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::mem::{size_of, size_of_val, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::Child;
use std::sync::mpsc::{channel, Sender};
use std::thread;
use std::time::{Duration, Instant};

use netfence_core::proto::{socket_path, Request, Response};

use crate::engine::Msg;
use crate::firewall;
use crate::launch::{Caller, Launch};
use crate::sys::{self, log};
use crate::Options;

const MAX_REQUEST: usize = 4 << 20;

pub fn serve(options: &Options, tx: Sender<Msg>) -> Result<(), String> {
    let path = socket_path();
    let fail = |e: io::Error| format!("cannot listen on {}: {e}", path.display());
    let _ = fs::remove_file(&path);
    let listener = UnixListener::bind(&path).map_err(fail)?;
    grant(&path, options).map_err(fail)?;
    log(format!("listening on {}", path.display()));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let tx = tx.clone();
        thread::spawn(move || {
            if let Err(message) = handle(&stream, &tx) {
                let _ = respond(&stream, &Response::Error { message });
            }
        });
    }
    Ok(())
}

/// The socket is closed to everyone but root, one named user, and the members of the netfence group.
fn grant(path: &Path, options: &Options) -> io::Result<()> {
    let mut uid = None;
    let mut gid = None;
    // SAFETY: each returned entry is only read before the next lookup.
    unsafe {
        if let Some(user) = &options.allow_user {
            let entry = libc::getpwnam(CString::new(user.as_str())?.as_ptr());
            if entry.is_null() {
                return Err(io::Error::other(format!("there is no user \"{user}\"")));
            }
            uid = Some((*entry).pw_uid);
        }
        let group = libc::getgrnam(c"netfence".as_ptr());
        if !group.is_null() {
            gid = Some((*group).gr_gid);
        }
    }
    std::os::unix::fs::chown(path, uid, gid)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))
}

fn caller(stream: &UnixStream) -> Result<Caller, String> {
    // SAFETY: the kernel fills in the structure, whose size is passed along.
    let cred = unsafe {
        let mut cred: libc::ucred = zeroed();
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        let target = (&raw mut cred).cast();
        if libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, target, &mut len) != 0 {
            return Err("cannot identify the caller".into());
        }
        cred
    };
    // Second line of defence behind hiding the socket: confined programs may not talk to us.
    let theirs = sys::ns_id(format!("/proc/{}/ns/net", cred.pid)).map_err(|_| "cannot identify the caller")?;
    if theirs != sys::ns_id("/proc/self/ns/net").map_err(|e| e.to_string())? {
        return Err("requests from inside another network namespace are refused".into());
    }
    Ok(Caller { pid: cred.pid, uid: cred.uid, gid: cred.gid })
}

fn handle(stream: &UnixStream, tx: &Sender<Msg>) -> Result<(), String> {
    const GONE: &str = "the daemon is shutting down";
    let caller = caller(stream)?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).map_err(|e| e.to_string())?;
    let (line, fds) = read_request(stream)?;
    let request: Request = serde_json::from_slice(&line).map_err(|e| format!("bad request: {e}"))?;

    if matches!(request, Request::Firewall) {
        // Takes a few commands and nothing of the engine, which has better things to do meanwhile.
        return respond(stream, &Response::Firewall { firewall: firewall::read()? });
    }
    let Request::Launch { app, env, cwd, attached } = request else {
        let (reply, answer) = channel();
        tx.send(Msg::Request(request, reply)).map_err(|_| GONE)?;
        return respond(stream, &answer.recv().map_err(|_| GONE)?);
    };
    let stdio = match (attached, <[OwnedFd; 3]>::try_from(fds)) {
        (true, Ok(fds)) => Some(fds),
        (true, Err(_)) => return Err("an attached launch needs three file descriptors".into()),
        (false, _) => None,
    };
    let (reply, answer) = channel();
    let launch = Launch { env, cwd, stdio };
    tx.send(Msg::Launch { app: app.clone(), caller, launch, reply }).map_err(|_| GONE)?;
    let mut child = answer.recv().map_err(|_| GONE)??;
    if !attached {
        // The client may leave now; this thread stays to collect the exit code.
        let _ = respond(stream, &Response::Ok);
        let _ = stream.shutdown(std::net::Shutdown::Both);
    }
    let code = wait(&mut child, attached.then_some(stream));
    let _ = tx.send(Msg::Exited { app, code });
    if attached {
        respond(stream, &Response::Exited { code })?;
    }
    Ok(())
}

/// Wait for a child. If an attached client disappears, for example on Ctrl-C, end the child too.
fn wait(child: &mut Child, client: Option<&UnixStream>) -> i32 {
    let mut hung_up: Option<Instant> = None;
    let status = loop {
        let Some(client) = client else { break child.wait() };
        match child.try_wait() {
            Ok(None) => {}
            Ok(Some(status)) => break Ok(status),
            Err(e) => break Err(e),
        }
        let group = -(child.id() as i32);
        // SAFETY: plain system calls; the child is not reaped yet, so its id is still ours.
        unsafe {
            match hung_up {
                None => {
                    let mut poll = libc::pollfd { fd: client.as_raw_fd(), events: libc::POLLRDHUP, revents: 0 };
                    if libc::poll(&mut poll, 1, 50) > 0 {
                        hung_up = Some(Instant::now());
                        libc::kill(group, libc::SIGTERM);
                    }
                }
                Some(since) => {
                    if since.elapsed() > Duration::from_secs(3) {
                        libc::kill(group, libc::SIGKILL);
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    };
    status.map_or(-1, |s| s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(0)))
}

fn respond(mut stream: &UnixStream, response: &Response) -> Result<(), String> {
    let mut line = serde_json::to_vec(response).map_err(|e| e.to_string())?;
    line.push(b'\n');
    stream.write_all(&line).map_err(|e| e.to_string())
}

/// Read one line, plus any descriptors attached to its first bytes.
fn read_request(mut stream: &UnixStream) -> Result<(Vec<u8>, Vec<OwnedFd>), String> {
    let mut data = vec![0u8; 64 << 10];
    let mut fds = vec![];
    let mut control = [0u64; 8];
    // SAFETY: the message header points at live buffers with their true sizes, and each received
    // descriptor is wrapped exactly once.
    let n = unsafe {
        let mut iov = libc::iovec { iov_base: data.as_mut_ptr().cast(), iov_len: data.len() };
        let mut msg: libc::msghdr = zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = size_of_val(&control) as _;
        let n = libc::recvmsg(stream.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC);
        if n > 0 {
            let mut header = libc::CMSG_FIRSTHDR(&msg);
            while !header.is_null() {
                if (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS {
                    let bytes = (*header).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                    let first = libc::CMSG_DATA(header).cast::<i32>();
                    for i in 0..bytes / size_of::<i32>() {
                        fds.push(OwnedFd::from_raw_fd(first.add(i).read_unaligned()));
                    }
                }
                header = libc::CMSG_NXTHDR(&msg, header);
            }
        }
        n
    };
    data.truncate(usize::try_from(n).map_err(|_| "cannot read the request")?);
    while !data.ends_with(b"\n") {
        let mut chunk = [0u8; 64 << 10];
        match stream.read(&mut chunk) {
            Ok(n) if n > 0 && data.len() + n <= MAX_REQUEST => data.extend_from_slice(&chunk[..n]),
            _ => return Err("incomplete or oversized request".into()),
        }
    }
    Ok((data, fds))
}

/// Client side of an attached launch: hand over our stdio and wait for the exit code.
pub fn run_attached(app: &str) -> Result<i32, String> {
    let path = socket_path();
    let stream = UnixStream::connect(&path).map_err(|e| format!("cannot reach the daemon at {}: {e}", path.display()))?;
    let request = Request::Launch {
        app: app.into(),
        env: std::env::vars_os().filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?))).collect(),
        cwd: std::env::current_dir().ok().and_then(|d| d.into_os_string().into_string().ok()),
        attached: true,
    };
    let mut line = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
    line.push(b'\n');
    let fds = [0i32, 1, 2];
    let mut control = [0u64; 8];
    // SAFETY: as in `read_request`; the control buffer is large and aligned enough for three descriptors.
    let sent = unsafe {
        let mut iov = libc::iovec { iov_base: line.as_mut_ptr().cast(), iov_len: line.len() };
        let mut msg: libc::msghdr = zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(size_of_val(&fds) as u32) as _;
        let header = libc::CMSG_FIRSTHDR(&msg);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(size_of_val(&fds) as u32) as _;
        std::ptr::copy_nonoverlapping(fds.as_ptr(), libc::CMSG_DATA(header).cast(), fds.len());
        libc::sendmsg(stream.as_raw_fd(), &msg, 0)
    };
    let sent = usize::try_from(sent).map_err(|_| "cannot send the request")?;
    (&stream).write_all(&line[sent..]).map_err(|e| e.to_string())?;
    match netfence_core::proto::read_response(&mut BufReader::new(&stream))? {
        Response::Exited { code } => Ok(code),
        other => Err(format!("unexpected answer: {other:?}")),
    }
}
