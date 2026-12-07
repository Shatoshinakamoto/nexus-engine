#[path = "/home/user/nexus-engine/claude-rust/core/src/win_sandbox.rs"]
pub mod win_sandbox;
use std::path::Path;
type Reader = Box<dyn tokio::io::AsyncRead + Send + Unpin>;
pub enum Proc { Tokio(tokio::process::Child), Raw(win_sandbox::spawn::RawChild) }
pub struct Session {
    child: Proc,
    stdin: Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
    stdout: tokio::io::BufReader<Reader>,
    job: Option<win_sandbox::job::Job>,
}
fn read_stderr(_e: Reader) {}
pub fn start(argv: &[String], env: &[(String, String)], workdir: &Path) -> Result<Session, String> {
    let path_var = env.iter().rev().find(|(k, _)| k.eq_ignore_ascii_case("PATH")).map(|(_, v)| v.as_str()).unwrap_or("");
    let prog = win_sandbox::plan::resolve(argv, path_var, &|p| Path::new(p).is_file())?;
    let sp = win_sandbox::spawn::start(&prog, env, workdir)?;
    let stderr: Reader = Box::new(tokio::fs::File::from_std(sp.stderr));
    read_stderr(stderr);
    let out: Reader = Box::new(tokio::fs::File::from_std(sp.stdout));
    let mut s = Session { child: Proc::Raw(sp.child), stdin: Box::new(tokio::fs::File::from_std(sp.stdin)), stdout: tokio::io::BufReader::with_capacity(64 * 1024, out), job: Some(sp.job) };
    let alive = match &mut s.child { Proc::Tokio(c) => matches!(c.try_wait(), Ok(None)), Proc::Raw(c) => c.alive() };
    if !alive { if let Proc::Raw(c) = &s.child { c.kill(); } }
    let _ = (&s.stdin, &s.stdout);
    drop(s.job.take());
    Ok(s)
}
fn _assert_send<T: Send>() {} 
pub fn _check() { _assert_send::<Session>(); }
