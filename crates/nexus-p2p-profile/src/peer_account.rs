//! File: crates/nexus-p2p-profile/src/peer_account.rs
//!
//! Purpose: tells which system account is at the other end of a connection inside this computer (easy-use plan row
//! `UIX-21`, docs/roadmap/SHARED-COMPUTER-DESIGN.md). Every account can reach 127.0.0.1, so without this check a second
//! person who is signed in could use the runtime, proxy or router of the first one. NEXUS Desktop compiles the same
//! file (claude-rust/core/src/lib.rs) to see whose program listens on a port before it talks to it.
//!
//! Inputs: the two addresses of a connection, or a port; the connection tables of the system (`/proc/self/net/tcp` and
//! `tcp6`, or `GetExtendedTcpTable`). Outputs: an [`Owner`]. Trust boundary: the caller chooses nothing that is used
//! here; the kernel writes both the addresses and the owner.
//!
//! Security controls (NIST SP 800-53 AC-3, AC-6, IA-3, SC-7):
//! - Another account uses a service (CWE-306, CWE-668): the owner of the client's end must be the account of the service.
//! - No secret is needed, so none can leak (CWE-522), and editors and scripts of the same account work without a key.
//! - Deny by default (CWE-636): an end that is already closed, cannot be found or cannot be read is not "mine".
//! - What this does not do: tell two programs of one account apart, or stop an administrator of the computer.
//!
//! Dependencies: none on Linux; `windows-sys` (already pinned in both workspaces) on Windows. On other systems the
//! answer is [`Owner::Unknown`], and the caller must say that the lock does not work there.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Who holds one end of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// The account that runs this program.
    Mine,
    /// The system itself: root or a service account on Linux, a service on Windows.
    System,
    /// Another person's account.
    Other,
    /// There is no such connection or listener (any more), or its owner cannot be read.
    NotFound,
    /// This system has no way to ask (neither Linux nor Windows).
    Unknown,
}

/// An IPv4 address that is written as IPv6 (`::ffff:127.0.0.1`) is the same address.
fn plain(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

/// Who holds the client's end of the connection from `client` to `server`, both as the server sees them.
pub fn connection_owner(client: SocketAddr, server: SocketAddr) -> Owner {
    sys::connection_owner(plain(client), plain(server))
}

/// May the program at the other end use a service that is locked to this account?
///
/// - This account: yes. Root on Linux: yes, it can read everything anyway.
/// - Another account, a service account, or an end that cannot be found: no (CWE-636).
/// - From another machine or a container: this check says nothing about them, so yes; the service's own rules for its
///   address and its token still hold. On a system without a way to ask: yes, too.
pub fn may_connect(client: SocketAddr, server: SocketAddr) -> bool {
    match connection_owner(client, server) {
        Owner::Mine | Owner::Unknown => true,
        // SECURITY: on Windows a person who signed in over SSH, or a planned task, also runs outside every desktop
        // session, so "the system" is not enough there (CWE-863).
        Owner::System => cfg!(target_os = "linux"),
        Owner::Other => false,
        Owner::NotFound => !plain(client).ip().is_loopback() && client.ip() != server.ip(),
    }
}

/// Who listens on `port` of this computer's loopback address. When several programs share the port, another person's
/// one counts first, because it could be the one that answers.
pub fn listener_owner(port: u16) -> Owner {
    let found = sys::listeners(port);
    for o in [Owner::Other, Owner::Unknown, Owner::System, Owner::Mine] {
        if found.contains(&o) {
            return o;
        }
    }
    Owner::NotFound
}

/// True for an address on which a call to loopback can arrive.
#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
fn answers_loopback(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback() || ip.is_unspecified() || ip == IpAddr::V4(Ipv4Addr::LOCALHOST)
}

#[cfg(target_os = "linux")]
mod sys {
    use super::{answers_loopback, plain, Owner};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    /// Most bytes read of one table (CWE-400); a line has 150, so this is far above any desktop.
    const MAX_TABLE: u64 = 64 << 20;
    const LISTEN: u8 = 0x0A;

    /// One line of the kernel's table.
    #[derive(Debug, PartialEq)]
    pub(super) struct Row {
        pub local: SocketAddr,
        pub remote: SocketAddr,
        pub state: u8,
        pub uid: u32,
        pub inode: u64,
    }

    /// `0100007F:1F90`: each 32 bits of the address as a number in the order of this machine, then the port.
    fn address(s: &str) -> Option<SocketAddr> {
        let (ip, port) = s.split_once(':')?;
        let port = u16::from_str_radix(port, 16).ok()?;
        let word = |i: usize| {
            u32::from_str_radix(ip.get(i * 8..i * 8 + 8)?, 16)
                .ok()
                .map(u32::to_ne_bytes)
        };
        let ip = match ip.len() {
            8 => IpAddr::V4(Ipv4Addr::from(word(0)?)),
            32 => {
                let mut b = [0u8; 16];
                for i in 0..4 {
                    b[i * 4..i * 4 + 4].copy_from_slice(&word(i)?);
                }
                IpAddr::V6(Ipv6Addr::from(b))
            }
            _ => return None,
        };
        Some(plain(SocketAddr::new(ip, port)))
    }

    /// One line; `None` for the heading and for anything that cannot be read.
    pub(super) fn row(line: &str) -> Option<Row> {
        let f: Vec<&str> = line.split_ascii_whitespace().take(10).collect();
        Some(Row {
            local: address(f.get(1)?)?,
            remote: address(f.get(2)?)?,
            state: u8::from_str_radix(f.get(3)?, 16).ok()?,
            uid: f.get(7)?.parse().ok()?,
            inode: f.get(9)?.parse().ok()?,
        })
    }

    fn rows() -> impl Iterator<Item = Row> {
        use std::io::Read;
        ["/proc/self/net/tcp", "/proc/self/net/tcp6"]
            .into_iter()
            .filter_map(|p| {
                let mut s = String::new();
                std::fs::File::open(p)
                    .ok()?
                    .take(MAX_TABLE)
                    .read_to_string(&mut s)
                    .ok()?;
                Some(s)
            })
            .flat_map(|s| s.lines().filter_map(row).collect::<Vec<_>>())
    }

    /// The effective user id of this process, and where the ids of people begin.
    fn my_uid() -> Option<u32> {
        // Not the owner of /proc/self: that is root for a process that may not be dumped.
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let line = status.lines().find(|l| l.starts_with("Uid:"))?;
        line.split_ascii_whitespace().nth(2)?.parse().ok()
    }

    /// Accounts below this number belong to the system (`UID_MIN` of login.defs).
    const FIRST_PERSON: u32 = 1000;

    /// `system`: accounts below this number count as the system.
    fn owner(uid: u32, system: u32) -> Owner {
        match my_uid() {
            None => Owner::NotFound,
            Some(me) if me == uid => Owner::Mine,
            _ if uid < system => Owner::System,
            _ => Owner::Other,
        }
    }

    /// The owner of the open end `client` among `rows`.
    /// SECURITY: a socket whose program closed it already is listed with user id 0 and inode 0. Taking that for root
    /// would let anybody in who sends a request and closes at once, so only an end that a program still holds counts.
    pub(super) fn client_uid(
        rows: impl Iterator<Item = Row>,
        client: SocketAddr,
        server: SocketAddr,
    ) -> Option<u32> {
        rows.filter(|r| r.local == client && r.remote == server)
            .find(|r| r.inode != 0)
            .map(|r| r.uid)
    }

    pub(super) fn connection_owner(client: SocketAddr, server: SocketAddr) -> Owner {
        // SECURITY: of the system accounts only root may call; a web server's account, for example, may not (AC-6).
        client_uid(rows(), client, server).map_or(Owner::NotFound, |uid| owner(uid, 1))
    }

    pub(super) fn listeners(port: u16) -> Vec<Owner> {
        rows()
            .filter(|r| {
                r.state == LISTEN && r.local.port() == port && answers_loopback(r.local.ip())
            })
            // A service that was set up for the whole computer, such as Ollama's own account, is no other person.
            .map(|r| owner(r.uid, FIRST_PERSON))
            .collect()
    }
}

#[cfg(windows)]
mod sys {
    use super::{answers_loopback, plain, Owner};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Security::{
        EqualSid, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, OpenProcess, OpenProcessToken,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    /// `MIB_TCP_STATE_LISTEN`.
    const LISTEN: u32 = 2;
    /// Largest table that is read (CWE-400).
    const MAX_TABLE: u32 = 64 << 20;

    struct Row {
        local: SocketAddr,
        remote: SocketAddr,
        state: u32,
        pid: u32,
    }

    /// The low 16 bits hold the port in network order.
    fn port(p: u32) -> u16 {
        u16::from_be(p as u16)
    }

    /// The raw table of one address family, as 32-bit words so that every row is aligned.
    fn table(family: u32) -> Option<Vec<u32>> {
        let mut size = 0u32;
        // The table can grow between two calls, so the size is asked for again a few times.
        for _ in 0..5 {
            let mut buf = vec![0u32; (size as usize).div_ceil(4).max(1)];
            let mut have = (buf.len() * 4) as u32;
            // SAFETY: `buf` is writable for `have` bytes, and the system writes no more than that.
            let rc = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr().cast(),
                    &mut have,
                    0,
                    family,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            match rc {
                NO_ERROR => return Some(buf),
                ERROR_INSUFFICIENT_BUFFER if have <= MAX_TABLE => size = have.saturating_add(4096),
                _ => return None,
            }
        }
        None
    }

    /// Reads the rows of a table: a count, then the rows. A count larger than the buffer is cut (CWE-125).
    fn read<T: Copy>(buf: &[u32], make: impl Fn(T) -> Row) -> Vec<Row> {
        let fit = (buf.len() - 1) * 4 / std::mem::size_of::<T>();
        let n = (buf[0] as usize).min(fit);
        (0..n)
            // SAFETY: the row lies inside `buf` (see `fit`), and T holds only integers, for which any bytes are valid.
            .map(|i| make(unsafe { buf.as_ptr().add(1).cast::<T>().add(i).read_unaligned() }))
            .collect()
    }

    fn rows() -> Vec<Row> {
        let v4 =
            |a: u32, p: u32| SocketAddr::new(IpAddr::V4(Ipv4Addr::from(a.to_ne_bytes())), port(p));
        let v6 =
            |a: [u8; 16], p: u32| plain(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(a)), port(p)));
        let mut out = Vec::new();
        if let Some(b) = table(AF_INET) {
            out.extend(read(&b, |r: MIB_TCPROW_OWNER_PID| Row {
                local: v4(r.dwLocalAddr, r.dwLocalPort),
                remote: v4(r.dwRemoteAddr, r.dwRemotePort),
                state: r.dwState,
                pid: r.dwOwningPid,
            }));
        }
        if let Some(b) = table(AF_INET6) {
            out.extend(read(&b, |r: MIB_TCP6ROW_OWNER_PID| Row {
                local: v6(r.ucLocalAddr, r.dwLocalPort),
                remote: v6(r.ucRemoteAddr, r.dwRemotePort),
                state: r.dwState,
                pid: r.dwOwningPid,
            }));
        }
        out
    }

    /// A handle that is closed when it goes out of use.
    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle came from a successful open and is closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// The `TOKEN_USER` record of a process, as aligned words. `process` must be a valid process handle.
    fn user(process: HANDLE) -> Option<Vec<u64>> {
        let mut t: HANDLE = std::ptr::null_mut();
        // SAFETY: `t` is a valid place for the new handle.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut t) } == 0 {
            return None;
        }
        let t = Handle(t);
        // TOKEN_USER and the longest SID (68 bytes) fit well.
        let mut buf = vec![0u64; 32];
        let mut need = 0u32;
        // SAFETY: `buf` is writable for the given number of bytes.
        let ok = unsafe {
            GetTokenInformation(
                t.0,
                TokenUser,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
                &mut need,
            )
        };
        (ok != 0).then_some(buf)
    }

    fn session(pid: u32) -> Option<u32> {
        let mut s = 0u32;
        // SAFETY: `s` is a valid place for the answer.
        (unsafe { ProcessIdToSessionId(pid, &mut s) } != 0).then_some(s)
    }

    fn owner(pid: u32) -> Owner {
        // SAFETY: no pointers are passed; a zero answer is checked below.
        if pid == unsafe { GetCurrentProcessId() } {
            return Owner::Mine;
        }
        // SAFETY: as above. The right asked for is the smallest that shows the user of a process (NIST AC-6).
        let p = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if !p.is_null() {
            let p = Handle(p);
            // SAFETY: the pseudo handle of this process is always valid and needs no closing.
            let mine = user(unsafe { GetCurrentProcess() });
            if let (Some(a), Some(b)) = (mine, user(p.0)) {
                // SAFETY: both buffers hold a TOKEN_USER whose SID pointer points into the same live buffer.
                let same = unsafe {
                    EqualSid(
                        (*a.as_ptr().cast::<TOKEN_USER>()).User.Sid,
                        (*b.as_ptr().cast::<TOKEN_USER>()).User.Sid,
                    )
                };
                if same != 0 {
                    return Owner::Mine;
                }
            }
        }
        // Windows does not show a normal account the user of a service, of an elevated program or of another person's
        // program. Services run in session 0; every other session belongs to one person's desktop, and only an
        // administrator can put a program into the desktop of somebody else.
        // SAFETY: as above.
        let mine = session(unsafe { GetCurrentProcessId() });
        match session(pid) {
            Some(0) => Owner::System,
            s @ Some(_) if s == mine => Owner::Mine,
            Some(_) => Owner::Other,
            None => Owner::NotFound,
        }
    }

    pub(super) fn connection_owner(client: SocketAddr, server: SocketAddr) -> Owner {
        rows()
            .into_iter()
            // SECURITY: an end whose program has gone is listed under process 0 and is nobody's.
            .find(|r| r.pid != 0 && r.local == client && r.remote == server)
            .map_or(Owner::NotFound, |r| owner(r.pid))
    }

    pub(super) fn listeners(port: u16) -> Vec<Owner> {
        rows()
            .into_iter()
            .filter(|r| {
                r.state == LISTEN && r.local.port() == port && answers_loopback(r.local.ip())
            })
            .map(|r| owner(r.pid))
            .collect()
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod sys {
    use super::Owner;
    use std::net::SocketAddr;

    pub(super) fn connection_owner(_: SocketAddr, _: SocketAddr) -> Owner {
        Owner::Unknown
    }
    pub(super) fn listeners(_: u16) -> Vec<Owner> {
        vec![Owner::Unknown]
    }
}

#[cfg(all(test, any(target_os = "linux", windows)))]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn a_connection_of_this_account_is_mine_on_both_address_families() {
        for bind in ["127.0.0.1:0", "[::1]:0", "0.0.0.0:0"] {
            // A machine without IPv6 has nothing to test there.
            let Ok(l) = TcpListener::bind(bind) else {
                continue;
            };
            let port = l.local_addr().unwrap().port();
            assert_eq!(listener_owner(port), Owner::Mine, "{bind}");
            let host = if bind.starts_with('[') {
                "[::1]"
            } else {
                "127.0.0.1"
            };
            let c = TcpStream::connect(format!("{host}:{port}")).unwrap();
            let (s, client) = l.accept().unwrap();
            let server = s.local_addr().unwrap();
            assert_eq!(connection_owner(client, server), Owner::Mine, "{bind}");
            // The ends the other way round are the server's own socket, and an unknown port is nobody's.
            assert_eq!(connection_owner(server, client), Owner::Mine);
            // SECURITY: a client that hangs up at once has no owner any more, and is not taken for the system.
            drop(c);
            std::thread::sleep(std::time::Duration::from_millis(50));
            assert_eq!(connection_owner(client, server), Owner::NotFound, "{bind}");
            assert!(!may_connect(client, server), "{bind}");
        }
        let free = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        assert_eq!(listener_owner(free.port()), Owner::NotFound);
        // Another machine is not in the tables: the service's own rules decide about it.
        let far = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert!(may_connect(far("192.0.2.7:50000"), far("192.0.2.1:1")));
        // The computer's own outer address is this computer.
        assert!(!may_connect(far("192.0.2.1:50000"), far("192.0.2.1:1")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_line_of_the_table_is_read_and_a_closed_end_has_no_owner() {
        let line = |st: &str, uid: &str, inode: &str| {
            format!("   3: 0100007F:C350 0100007F:2CAC {st} 00000000:00000000 00:00000000 00000000  {uid}        0 {inode} 1 0000 20 4 30 10 -1")
        };
        let c: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let s: SocketAddr = "127.0.0.1:11436".parse().unwrap();
        let uid = |l: String| sys::client_uid(sys::row(&l).into_iter(), c, s);
        if cfg!(target_endian = "little") {
            assert_eq!(uid(line("01", "1001", "77")), Some(1001));
            // FIN_WAIT2 and TIME_WAIT, and an end whose program has gone: listed as user 0.
            for l in [
                line("05", "0", "0"),
                line("06", "0", "0"),
                line("01", "0", "0"),
            ] {
                assert_eq!(uid(l), None);
            }
            let v6 = sys::row("0: 0000000000000000FFFF00000100007F:C350 0000000000000000FFFF00000100007F:2CAC 01 0:0 0:0 0 5 0 9").unwrap();
            assert_eq!((v6.local, v6.remote), (c, s));
        }
        for bad in [
            "",
            "sl local_address rem_address st",
            "0: xyz:1 0:0 01 0 0 0 0 0 0",
            "0: 0100007F 0100007F 01",
        ] {
            assert!(sys::row(bad).is_none(), "{bad}");
        }
    }
}
