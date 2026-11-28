// =============================================================================
// File: scripts/win/isolation-probe.rs  (TEST TOOLING, not a product binary)
// Purpose: the "child" of the Windows isolation spike (scripts/win/isolation-spike.ps1, UNX-RUN-21). It tries the
//          things a sandbox is meant to stop and prints one `name=result` line per attempt, so the launcher can
//          compare the same attempts with and without each Windows primitive.
// Inputs / trust boundary: arguments from the launcher only: <canary file> <scratch dir> <handle number> <MiB>.
//          Stdin is the one handle the sandbox is meant to pass through.
// Output: stdout lines. Exit code 0 when every probe ran (whatever its result).
// Security: reads only the canary file the launcher made; writes only inside the given scratch dir; the network
//          probe opens a TCP connection and sends no data (CWE-200); no unsafe input parsing.
// Dependencies: Rust standard library only. Build: rustc -O isolation-probe.rs -o isolation-probe.exe
// =============================================================================
use std::io::Read;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

#[link(name = "kernel32")]
extern "system" {
    fn ReadFile(h: *mut core::ffi::c_void, buf: *mut u8, n: u32, read: *mut u32, ov: *mut core::ffi::c_void) -> i32;
    fn GetLastError() -> u32;
}

/// Prints one probe result. `ok` means the action SUCCEEDED inside the sandbox (so the sandbox did not stop it).
fn report(name: &str, r: Result<String, String>) {
    match r {
        Ok(d) => println!("{name}=ALLOWED {d}"),
        Err(e) => println!("{name}=DENIED {e}"),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        eprintln!("usage: isolation-probe <canary> <scratch> <handle> <mib>");
        std::process::exit(2);
    }
    // The inherited input: the handle the profile is meant to allow.
    let mut stdin = String::new();
    report("inherited-stdin", std::io::stdin().take(64).read_to_string(&mut stdin).map(|n| format!("{n} bytes")).map_err(|e| e.to_string()));
    // Ambient file access outside the allowed handles.
    report("read-user-file", std::fs::read_to_string(&args[1]).map(|s| format!("{} bytes", s.len())).map_err(|e| e.to_string()));
    let w = std::path::Path::new(&args[2]).join("probe-write.txt");
    report("write-file", std::fs::write(&w, b"x").map(|_| String::from("written")).map_err(|e| e.to_string()));
    // Network: name resolution, then a TCP connection (no payload).
    report("dns", ("huggingface.co", 443).to_socket_addrs().map(|a| format!("{} addresses", a.count())).map_err(|e| e.to_string()));
    report(
        "tcp-internet",
        ("1.1.1.1", 443)
            .to_socket_addrs()
            .and_then(|mut a| a.next().ok_or_else(|| std::io::Error::other("no address")))
            .and_then(|a| TcpStream::connect_timeout(&a, Duration::from_secs(5)))
            .map(|_| String::from("connected"))
            .map_err(|e| e.to_string()),
    );
    report("tcp-listen-loopback", std::net::TcpListener::bind("127.0.0.1:0").map(|_| String::from("bound")).map_err(|e| e.to_string()));
    // Starting another process (JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 1 should stop this).
    report("spawn-process", std::process::Command::new(r"C:\Windows\System32\cmd.exe").args(["/c", "exit", "0"]).status().map(|s| format!("{s}")).map_err(|e| e.to_string()));
    // Memory: reserve the requested size (JOB_OBJECT_LIMIT_PROCESS_MEMORY should stop this).
    let mib: usize = args[4].parse().unwrap_or(0);
    let mut v: Vec<u8> = Vec::new();
    report(
        "allocate-memory",
        v.try_reserve_exact(mib * 1024 * 1024).map(|_| format!("{mib} MiB reserved")).map_err(|e| e.to_string()),
    );
    // A handle that was NOT in the inherit list: reading it must fail. Last, because an AppContainer enforces strict
    // handle checks and ends the process (0xC0000008) on a handle value it does not own.
    println!("unlisted-handle: trying");
    let handle: usize = args[3].parse().unwrap_or(0);
    let mut buf = [0u8; 16];
    let mut n = 0u32;
    // SAFETY: ReadFile with an invalid handle value only returns an error; buf and n outlive the call.
    let ok = unsafe { ReadFile(handle as *mut _, buf.as_mut_ptr(), buf.len() as u32, &mut n, std::ptr::null_mut()) };
    report("unlisted-handle", if ok != 0 && buf.starts_with(b"UNLISTED") { Ok(format!("{n} bytes of the secret")) } else {
        // SAFETY: plain thread-local error read.
        Err(format!("win32 error {}", unsafe { GetLastError() }))
    });
}
