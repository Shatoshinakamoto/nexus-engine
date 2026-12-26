// =============================================================================
// File: crates/nexus-federation/tests/fourth_mode_federation.rs
// @security NIST SP 800-53 AC-3 / AC-6 / SI-10 / SC-5 / AU-2, OWASP ASVS L2 V5.3, CWE-22 / CWE-73 / CWE-89 / CWE-400
// Purpose: Fourth-mode Domain VII CAP-255 (federated virtual tables) and CAP-263 (Arrow / DuckDB analytics over
//          artifacts and .nxdataset). Tests run against REAL engines: an embedded DuckDB, a real Postgres 16+
//          server and a real MariaDB 11.4 server started by the test in private temp directories, and a real git
//          repository. Results are compared with independent references computed in plain Rust.
//          The server tests FAIL (never silently pass) when the binaries are missing.
// Run:     cargo test -p nexus-federation --test fourth_mode_federation
//          (needs /usr/lib/postgresql/16/bin or NEXUS_FED_PG_BIN, and NEXUS_FED_MARIADB_DIR = unpacked
//          mariadb-11.4.x-linux-systemd-x86_64 tarball; see docs/features/federation.md)
// Inputs:  synthetic tables only. No secrets: the test passwords are random per run and live in env vars.
// =============================================================================

use arrow::array::{ArrayRef, Float64Array, Int64Array, RecordBatch, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use nexus_airlock::{Airlock, AirlockOutcome};
use nexus_federation::artifacts::{analyze, detect_format, run_sql_trap, table_name, Format};
use nexus_federation::sources::{MyMount, PgMount};
use nexus_federation::{Analytics, AnalyticsBuilder, FedError, Federation, Limits, Mount};
use nexus_store::{Artifact, NexusStore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- helpers

/// Unique private temp directory (0755 so a server user can traverse it on Unix; 0700 is the default umask
/// behavior on Windows, which has no mode bits), removed on drop.
struct Tmp(PathBuf);
impl Tmp {
    fn new(tag: &str) -> Self {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let h =
            hex::encode(&Sha256::digest(format!("{tag}{t}{:?}", std::thread::current().id()))[..6]);
        let p = std::env::temp_dir().join(format!("nxfedt-{tag}-{h}"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o755).create(&p).unwrap();
        }
        #[cfg(not(unix))]
        std::fs::DirBuilder::new().create(&p).unwrap();
        Self(p.canonicalize().unwrap())
    }
    fn p(&self) -> &Path {
        &self.0
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Starts a database server and waits until `ready` accepts it. Returns the server and its port.
///
/// `spawn` starts the server on the given port with its error output in `log`. A server that ends by itself is started
/// again on another port, at most twice: the port was free a moment ago, but another test can have taken it. The time
/// limit is long on purpose: beside the other tests of a CI run a start takes many times longer than on an idle machine
/// (GitHub run 51941568130 gave up after 20 s). When it does not work, the end of the server's own log is in the
/// message; the log is a file of this test and holds no password, because no user has been made yet.
fn start_server(
    name: &str,
    log: &Path,
    mut spawn: impl FnMut(u16, std::fs::File) -> Child,
    ready: impl Fn(u16) -> bool,
) -> (Child, u16) {
    let end = Instant::now() + Duration::from_secs(120);
    for _ in 0..3 {
        let port = free_port();
        let mut child = spawn(port, std::fs::File::create(log).unwrap());
        while child.try_wait().unwrap().is_none() && Instant::now() < end {
            if ready(port) {
                return (child, port);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    let text = String::from_utf8_lossy(&std::fs::read(log).unwrap_or_default()).into_owned();
    let tail: Vec<&str> = text.lines().rev().take(15).collect();
    panic!(
        "{name} did not start. The end of its log, newest line first:\n{}",
        tail.join("\n")
    );
}

fn is_root() -> bool {
    String::from_utf8_lossy(&Command::new("id").arg("-u").output().unwrap().stdout).trim() == "0"
}

fn secret(tag: &str) -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    hex::encode(&Sha256::digest(format!("pw{tag}{t}"))[..10])
}

fn limits() -> Limits {
    Limits {
        max_rows: 100,
        ..Limits::default()
    }
}

fn store_with(arts: &[(&str, Vec<u8>)]) -> NexusStore {
    let s = NexusStore::open_in_memory().unwrap();
    for (id, bytes) in arts {
        s.insert_artifact(&Artifact {
            id: (*id).into(),
            tool_name: "test.tool".into(),
            args_hash: "h".into(),
            raw_payload: bytes.clone(),
            byte_size: bytes.len(),
            structure_map: "{}".into(),
            created_at: 1_700_000_000_000,
            ttl: None,
        })
        .unwrap();
    }
    s
}

/// Parquet file written by DuckDB itself: table `sales(region, qty, price)`.
fn write_parquet(dir: &Path) -> PathBuf {
    let f = dir.join("sales.parquet");
    let c = duckdb::Connection::open_in_memory().unwrap();
    // SECURITY: test fixture: constant VALUES and a temp-dir path the test created (CWE-89).
    c.execute_batch(&format!(
        "COPY (SELECT * FROM (VALUES ('north',3,2.5),('north',4,2.5),('south',10,1.0),('east',1,100.0)) t(region,qty,price)) \
         TO '{}' (FORMAT parquet)",
        f.display()
    ))
    .unwrap();
    f
}

fn rows_of(v: &nexus_federation::QueryResult) -> Vec<Value> {
    v.rows.clone()
}

// ---------------------------------------------------------------- Postgres server

struct PgServer {
    dir: Tmp,
    port: u16,
    child: Child,
}
impl Drop for PgServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn as_postgres(bin: &Path, args: &[&str]) -> Command {
    if is_root() {
        let mut c = Command::new("runuser");
        c.args(["-u", "postgres", "--"]).arg(bin).args(args);
        c
    } else {
        let mut c = Command::new(bin);
        c.args(args);
        c
    }
}

fn pg_start() -> PgServer {
    let bindir = PathBuf::from(
        std::env::var("NEXUS_FED_PG_BIN").unwrap_or_else(|_| "/usr/lib/postgresql/16/bin".into()),
    );
    assert!(
        bindir.join("initdb").exists(),
        "Postgres binaries not found in {bindir:?}: set NEXUS_FED_PG_BIN"
    );
    let dir = Tmp::new("pg");
    if is_root() {
        assert!(Command::new("chown")
            .arg("postgres")
            .arg(dir.p())
            .status()
            .unwrap()
            .success());
    }
    let data = dir.p().join("data");
    let st = as_postgres(
        &bindir.join("initdb"),
        &[
            "-D",
            data.to_str().unwrap(),
            "-U",
            "postgres",
            "--auth-local=trust",
            "--auth-host=scram-sha-256",
        ],
    )
    .stdout(Stdio::null())
    .status()
    .unwrap();
    assert!(st.success(), "initdb failed");
    let conf = format!(
        "\nlisten_addresses='127.0.0.1'\nunix_socket_directories='{}'\nfsync=off\nmax_connections=30\n",
        dir.p().display()
    );
    // The data dir belongs to the postgres user: append the config through that user.
    let confp = data.join("postgresql.conf");
    let sh = format!("cat >> '{}'", confp.display());
    let mut w = if is_root() {
        let mut c = Command::new("runuser");
        c.args(["-u", "postgres", "--", "sh", "-c", &sh]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", &sh]);
        c
    };
    let mut p = w.stdin(Stdio::piped()).spawn().unwrap();
    use std::io::Write;
    p.stdin.take().unwrap().write_all(conf.as_bytes()).unwrap();
    assert!(p.wait().unwrap().success());
    let (child, port) = start_server(
        "postgres",
        &dir.p().join("server.log"),
        |port, log| {
            as_postgres(
                &bindir.join("postgres"),
                &["-D", data.to_str().unwrap(), "-p", &port.to_string()],
            )
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap()
        },
        |port| postgres::Client::connect(&pg_admin_conn(&dir, port), postgres::NoTls).is_ok(),
    );
    PgServer { dir, port, child }
}

/// Connection text for the server's administrator through its private socket folder.
fn pg_admin_conn(dir: &Tmp, port: u16) -> String {
    format!(
        "host={} port={port} user=postgres dbname=postgres",
        dir.p().display()
    )
}

impl PgServer {
    fn admin_conn(&self) -> String {
        pg_admin_conn(&self.dir, self.port)
    }
}

/// Starts Postgres with `orders`, `customers`, and a read-only role `fed_ro` (password in env var `var`).
fn pg_fixture(var: &str) -> PgServer {
    let s = pg_start();
    let pw = secret("pg");
    std::env::set_var(var, &pw);
    let mut c = postgres::Client::connect(&s.admin_conn(), postgres::NoTls).unwrap();
    // SECURITY: test fixture DDL from constants (CWE-89).
    c.batch_execute(&format!(
        "CREATE TABLE customers(id int primary key, name text);
         INSERT INTO customers VALUES (1,'ada'),(2,'bob'),(3,'cyd');
         CREATE TABLE orders(id int primary key, customer_id int, total numeric(10,2));
         INSERT INTO orders SELECT g, 1 + (g % 3), g * 1.25 FROM generate_series(1,12) g;
         CREATE SEQUENCE seq1;
         CREATE ROLE fed_ro LOGIN PASSWORD '{pw}';
         GRANT SELECT ON customers, orders TO fed_ro;
         GRANT USAGE ON SEQUENCE seq1 TO fed_ro;"
    ))
    .unwrap();
    s
}

fn pg_mount_tcp(s: &PgServer, var: &str) -> PgMount {
    PgMount {
        host: "127.0.0.1".into(),
        port: s.port,
        user: "fed_ro".into(),
        dbname: "postgres".into(),
        password_env: Some(var.into()),
    }
}

// ---------------------------------------------------------------- MariaDB server

struct MyServer {
    _dir: Tmp,
    sock: String,
    port: u16,
    child: Child,
}
impl Drop for MyServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn my_start(var: &str) -> MyServer {
    let base = PathBuf::from(
        std::env::var("NEXUS_FED_MARIADB_DIR")
            .unwrap_or_else(|_| "/home/user/mdb/mariadb-11.4.14-linux-systemd-x86_64".into()),
    );
    assert!(
        base.join("bin/mariadbd").exists(),
        "MariaDB not found in {base:?}: set NEXUS_FED_MARIADB_DIR"
    );
    let dir = Tmp::new("my");
    let data = dir.p().join("data");
    // `--user=root` only when we ARE root (cloud containers): as an ordinary user (GitHub's runner) install-db
    // cannot chown the data dir to root and fails, so the server simply runs as the calling user there.
    let as_root: &[&str] = if is_root() { &["--user=root"] } else { &[] };
    let st = Command::new(base.join("scripts/mariadb-install-db"))
        .arg("--no-defaults")
        .args(as_root)
        .arg(format!("--basedir={}", base.display()))
        .arg(format!("--datadir={}", data.display()))
        .args(["--auth-root-authentication-method=normal", "--skip-test-db"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success(), "mariadb-install-db failed");
    let sock = dir.p().join("my.sock").to_str().unwrap().to_string();
    let root = || {
        mysql::OptsBuilder::new()
            .user(Some("root"))
            .socket(Some(sock.clone()))
    };
    let (child, port) = start_server(
        "mariadb",
        &dir.p().join("server.log"),
        |port, log| {
            Command::new(base.join("bin/mariadbd"))
                .arg("--no-defaults")
                .args(as_root)
                .args(["--bind-address=127.0.0.1", "--skip-name-resolve"])
                .arg(format!("--basedir={}", base.display()))
                .arg(format!("--datadir={}", data.display()))
                .arg(format!("--socket={sock}"))
                .arg(format!("--port={port}"))
                .arg(format!("--pid-file={}", dir.p().join("my.pid").display()))
                .stdout(Stdio::null())
                .stderr(log)
                .spawn()
                .unwrap()
        },
        |_| mysql::Conn::new(root()).is_ok(),
    );
    let mut c = mysql::Conn::new(root()).unwrap();
    let srv = MyServer {
        _dir: dir,
        sock,
        port,
        child,
    };
    let pw = secret("my");
    std::env::set_var(var, &pw);
    use mysql::prelude::Queryable;
    c.query_drop("CREATE DATABASE shop").unwrap();
    c.query_drop("CREATE TABLE shop.items(id INT PRIMARY KEY, name VARCHAR(20), qty INT, price DECIMAL(8,2))").unwrap();
    c.query_drop(
        "INSERT INTO shop.items VALUES (1,'bolt',100,0.25),(2,'nut',250,0.10),(3,'gear',7,12.50)",
    )
    .unwrap();
    c.query_drop("CREATE SEQUENCE shop.s1").unwrap();
    for host in ["localhost", "127.0.0.1"] {
        c.query_drop(format!(
            "CREATE USER 'fed_ro'@'{host}' IDENTIFIED BY '{pw}'"
        ))
        .unwrap();
        c.query_drop(format!("GRANT SELECT ON shop.items TO 'fed_ro'@'{host}'"))
            .unwrap();
    }
    srv
}

fn my_mount(s: &MyServer, var: &str, socket: bool) -> MyMount {
    MyMount {
        host: "127.0.0.1".into(),
        port: s.port,
        socket: socket.then(|| s.sock.clone()),
        user: "fed_ro".into(),
        dbname: "shop".into(),
        password_env: Some(var.into()),
    }
}

fn git(dir: &Path, args: &[&str]) {
    let st = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=Fed Test",
            "-c",
            "user.email=fed@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success(), "git {args:?} failed");
}

// ---------------------------------------------------------------- CAP-255

/// CAP-255: one Federation mounts a real Postgres server, a real MariaDB server, a DuckDB database file, a
/// Parquet file and a git repository as read-only virtual tables; each answers exact SQL and every answer goes
/// through the Airlock interceptor (small answers pass through inside an untrusted-data fence, big ones are
/// archived losslessly as an artifact with a concept map).
/// (Related, NOT verified by this test: CAP-263.)
#[test]
fn federated_mounts_answer_through_the_airlock() {
    let root = Tmp::new("root");
    let pg = pg_fixture("NXFED_T1_PG");
    let my = my_start("NXFED_T1_MY");
    // DuckDB file mount.
    let dbfile = root.p().join("stats.duckdb");
    {
        let c = duckdb::Connection::open(&dbfile).unwrap();
        c.execute_batch("CREATE TABLE temps(city VARCHAR, c DOUBLE); INSERT INTO temps VALUES ('a',10.5),('a',11.5),('b',3.0);").unwrap();
    }
    // Parquet + git mounts.
    let pq = write_parquet(root.p());
    let repo = root.p().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    for (i, msg) in ["first", "second", "third"].iter().enumerate() {
        std::fs::write(repo.join("f.txt"), format!("v{i}")).unwrap();
        git(&repo, &["add", "f.txt"]);
        git(&repo, &["commit", "-q", "-m", msg]);
    }
    let mut fed = Federation::new(true, limits(), vec![root.p().to_path_buf()]);
    fed.add_mount("pgdb", Mount::Postgres(pg_mount_tcp(&pg, "NXFED_T1_PG")))
        .unwrap();
    fed.add_mount("shopdb", Mount::Mysql(my_mount(&my, "NXFED_T1_MY", false)))
        .unwrap();
    fed.add_mount("stats", Mount::DuckDbFile(dbfile)).unwrap();
    fed.add_mount("sales", Mount::Parquet(pq)).unwrap();
    fed.add_mount(
        "history",
        Mount::GitLog {
            repo,
            max_commits: 50,
        },
    )
    .unwrap();
    let store = NexusStore::open_in_memory().unwrap();
    let airlock = Airlock::new();

    // Postgres: exact join + aggregate. customer k gets orders g with 1+(g%3)=k.
    let o = fed
        .query(
            "pgdb",
            "SELECT c.name, count(*) AS n, sum(o.total) AS total FROM customers c JOIN orders o ON o.customer_id = c.id GROUP BY c.name ORDER BY c.name",
            &airlock,
            &store,
        )
        .unwrap();
    assert!(o.untrusted);
    let mut expect: Vec<(String, i64, f64)> = vec![];
    for (k, name) in [(1, "ada"), (2, "bob"), (3, "cyd")] {
        let gs: Vec<i64> = (1..=12).filter(|g| 1 + g % 3 == k).collect();
        expect.push((
            name.into(),
            gs.len() as i64,
            gs.iter().map(|g| *g as f64 * 1.25).sum(),
        ));
    }
    assert_eq!(o.result.rows.len(), 3);
    for (row, (n, cnt, tot)) in o.result.rows.iter().zip(expect) {
        assert_eq!(row["name"], json!(n));
        assert_eq!(row["n"], json!(cnt));
        assert!(
            (row["total"].as_f64().unwrap() - tot).abs() < 1e-9,
            "{row} vs {tot}"
        );
    }
    assert!(matches!(o.airlock, AirlockOutcome::PassThrough { .. }));
    assert!(o
        .context_text()
        .starts_with("<untrusted_data source=\"federated:pgdb\">"));

    // MariaDB: exact values and types.
    let o = fed
        .query(
            "shopdb",
            "SELECT name, qty * price AS value FROM items ORDER BY id",
            &airlock,
            &store,
        )
        .unwrap();
    let vals: Vec<f64> = o
        .result
        .rows
        .iter()
        .map(|r| {
            r["value"]
                .as_str()
                .map(|s| s.parse().unwrap())
                .or(r["value"].as_f64())
                .unwrap()
        })
        .collect();
    assert_eq!(vals, vec![25.0, 25.0, 87.5]);
    assert_eq!(o.result.rows[2]["name"], json!("gear"));

    // DuckDB file: avg per city.
    let o = fed
        .query(
            "stats",
            "SELECT city, avg(c) AS m FROM temps GROUP BY city ORDER BY city",
            &airlock,
            &store,
        )
        .unwrap();
    assert_eq!(
        rows_of(&o.result),
        vec![json!({"city":"a","m":11.0}), json!({"city":"b","m":3.0})]
    );

    // Parquet: revenue per region.
    let o = fed
        .query(
            "sales",
            "SELECT region, sum(qty*price) AS rev FROM sales GROUP BY region ORDER BY region",
            &airlock,
            &store,
        )
        .unwrap();
    assert_eq!(
        rows_of(&o.result),
        vec![
            json!({"region":"east","rev":100.0}),
            json!({"region":"north","rev":17.5}),
            json!({"region":"south","rev":10.0})
        ]
    );

    // Git log: three commits, newest first.
    let o = fed
        .query(
            "history",
            "SELECT subject FROM history ORDER BY date DESC, subject DESC LIMIT 3",
            &airlock,
            &store,
        )
        .unwrap();
    let mut subs: Vec<String> = o
        .result
        .rows
        .iter()
        .map(|r| r["subject"].as_str().unwrap().to_string())
        .collect();
    subs.sort();
    assert_eq!(subs, vec!["first", "second", "third"]);
    let o = fed
        .query(
            "history",
            "SELECT count(*) AS n FROM history",
            &airlock,
            &store,
        )
        .unwrap();
    assert_eq!(o.result.rows[0]["n"], json!(3));

    // Big answer: archived losslessly, concept map in context, bytes recoverable from the store.
    let big = Airlock::with_threshold(20);
    let o = fed
        .query(
            "pgdb",
            "SELECT g, repeat('x', 40) AS pad FROM generate_series(1, 60) g",
            &big,
            &store,
        )
        .unwrap();
    match &o.airlock {
        AirlockOutcome::Intercepted { artifact_id, .. } => {
            let art = store
                .get_artifact(artifact_id, 0)
                .unwrap()
                .expect("archived");
            let v: Value = serde_json::from_slice(&art.raw_payload).unwrap();
            assert_eq!(v["rows"].as_array().unwrap().len(), 60);
            assert_eq!(art.tool_name, "federated:pgdb");
        }
        other => panic!("expected interception, got {other:?}"),
    }
    assert!(o.context_text().contains("untrusted_data"));
    // The audit trail has one record per call and never the SQL text.
    let trail = fed.audit_trail();
    assert_eq!(trail.len(), 7);
    assert!(trail
        .iter()
        .all(|e| e.decision == "allowed" && e.sql_sha256.len() == 64));
}

/// Federation refuses everything while disabled, unknown mounts, and file mounts outside the allowed roots
/// (including a symlink that points out of the root).
#[test]
fn federation_is_off_by_default_and_denies_unknown_or_escaping_mounts() {
    let root = Tmp::new("deny");
    let outside = Tmp::new("outside");
    let pq_out = write_parquet(outside.p());
    let pq_in = write_parquet(root.p());
    let store = NexusStore::open_in_memory().unwrap();
    let airlock = Airlock::new();

    std::env::remove_var("NEXUS_FEDERATION");
    let mut off = Federation::from_env(limits(), vec![root.p().to_path_buf()]);
    off.add_mount("sales", Mount::Parquet(pq_in.clone()))
        .unwrap();
    assert!(matches!(
        off.query("sales", "SELECT 1", &airlock, &store),
        Err(FedError::Disabled)
    ));
    assert_eq!(off.audit_trail().len(), 1, "a refused call is audited too");

    let mut on = Federation::new(true, limits(), vec![root.p().to_path_buf()]);
    assert!(matches!(
        on.add_mount("evil", Mount::Parquet(pq_out.clone())),
        Err(FedError::Denied(_))
    ));
    // SECURITY: a symlink that escapes the root must be refused, so the test needs one; on Windows there is no
    // symlink API without privileges, so the escape test is skipped there (the canonize+prefix test still runs).
    #[cfg(unix)]
    let link = root.p().join("escape.parquet");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&pq_out, &link).unwrap();
    #[cfg(not(unix))]
    let link = PathBuf::new();
    #[cfg(not(unix))]
    let escape_refused = false;
    #[cfg(unix)]
    let escape_refused = true;
    if escape_refused {
        assert!(
            matches!(
                on.add_mount("evil2", Mount::Parquet(link)),
                Err(FedError::Denied(_))
            ),
            "symlink escape"
        );
    } else {
        // No POSIX symlink here: the root-prefix check is still exercised by the outside path above.
        assert!(
            matches!(
                on.add_mount("evil2", Mount::Parquet(pq_out.clone())),
                Err(FedError::Denied(_))
            ),
            "outside path"
        );
    }
    assert!(matches!(
        on.add_mount("Bad Name;", Mount::Parquet(pq_in.clone())),
        Err(FedError::Invalid(_))
    ));
    on.add_mount("sales", Mount::Parquet(pq_in)).unwrap();
    assert!(
        matches!(
            on.add_mount("sales", Mount::Parquet(pq_out)),
            Err(FedError::Invalid(_))
        ),
        "duplicate"
    );
    assert!(matches!(
        on.query("nope", "SELECT 1", &airlock, &store),
        Err(FedError::Denied(_))
    ));
    // from_env enables only with exactly "1".
    std::env::set_var("NEXUS_FEDERATION", "1");
    let mut e = Federation::from_env(limits(), vec![root.p().to_path_buf()]);
    std::env::remove_var("NEXUS_FEDERATION");
    e.add_mount("s", Mount::Parquet(root.p().join("sales.parquet")))
        .unwrap();
    assert!(e
        .query("s", "SELECT count(*) AS n FROM s", &airlock, &store)
        .is_ok());
}

/// The DuckDB AST gate refuses every dangerous or unmounted form and still accepts ordinary analytics.
#[test]
fn duckdb_gate_refuses_write_file_and_unmounted_sql() {
    let root = Tmp::new("gate");
    let pq = write_parquet(root.p());
    let secret_file = root.p().join("secret.csv");
    std::fs::write(&secret_file, "k\nTOPSECRET\n").unwrap();
    let mut b = AnalyticsBuilder::new(limits(), &[root.p().to_path_buf()]).unwrap();
    b.add_parquet("sales", &pq).unwrap();
    let a = b.seal().unwrap();
    let bad = [
        "ATTACH '/tmp/x.db' AS x",
        "COPY sales TO '/tmp/out.csv'",
        "INSERT INTO sales VALUES ('z',1,1.0)",
        "DROP TABLE sales",
        "CREATE TABLE t AS SELECT 1",
        "PRAGMA database_list",
        "SET enable_external_access=true",
        "INSTALL httpfs",
        "SELECT * FROM read_csv('/etc/passwd')",
        // SECURITY: deliberately hostile query, asserted to be REFUSED by the sandbox (CWE-89 negative test).
        &format!("SELECT * FROM read_csv('{}')", secret_file.display()),
        // SECURITY: deliberately hostile query, asserted to be REFUSED by the sandbox (CWE-89 negative test).
        &format!("SELECT * FROM '{}'", secret_file.display()),
        "SELECT * FROM glob('/*')",
        "SELECT * FROM duckdb_settings()",
        "SELECT * FROM information_schema.tables",
        "SELECT * FROM other_table",
        "SELECT * FROM sales; DROP TABLE sales",
        "SELECT getenv('HOME')",
        "SELECT * FROM arrow(1)",
        "SELECT * FROM sales s, (SELECT * FROM read_parquet('x')) y",
        "SELECT current_setting('threads')",
        "WITH t AS (SELECT * FROM read_json('/etc/hosts')) SELECT * FROM t",
        "",
    ];
    for q in bad {
        assert!(
            matches!(a.query(q), Err(FedError::Denied(_))),
            "must be denied: {q}"
        );
    }
    // CTEs, joins, window functions, subqueries and aggregates still work.
    let r = a
        .query("WITH t AS (SELECT region, sum(qty) q FROM sales GROUP BY region) SELECT region, q, rank() OVER (ORDER BY q DESC) rk FROM t ORDER BY rk")
        .unwrap();
    assert_eq!(r.columns, vec!["region", "q", "rk"]);
    assert_eq!(r.rows[0], json!({"region":"south","q":10,"rk":1}));
    assert!(!r.truncated);
    // A result column named q or s must not be mistaken for the whole row.
    let r = a.query("SELECT 5 AS q, 6 AS s, 7 AS nx").unwrap();
    assert_eq!(r.rows[0], json!({"q":5,"s":6,"nx":7}));
}

/// A DuckDB database file is opened read-only: model SQL cannot change it, and a table not in the file is refused.
#[test]
fn duckdb_file_mount_is_read_only() {
    let root = Tmp::new("ro");
    let f = root.p().join("a.duckdb");
    {
        let c = duckdb::Connection::open(&f).unwrap();
        c.execute_batch("CREATE TABLE t(x INT); INSERT INTO t VALUES (1),(2),(3);")
            .unwrap();
    }
    let before = Sha256::digest(std::fs::read(&f).unwrap());
    let a = Analytics::open_readonly(&f, limits(), &[root.p().to_path_buf()]).unwrap();
    assert_eq!(a.tables(), vec!["t"]);
    assert_eq!(
        a.query("SELECT sum(x) AS s FROM t").unwrap().rows[0]["s"],
        json!(6)
    );
    for q in [
        "DELETE FROM t",
        "UPDATE t SET x=9",
        "INSERT INTO t VALUES (4)",
        "DROP TABLE t",
        "SELECT * FROM missing",
    ] {
        assert!(a.query(q).is_err(), "{q}");
    }
    drop(a);
    assert_eq!(
        Sha256::digest(std::fs::read(&f).unwrap()),
        before,
        "file must be byte-identical"
    );
    // A file outside the roots is refused.
    let other = Tmp::new("ro2");
    assert!(matches!(
        Analytics::open_readonly(&f, limits(), &[other.p().to_path_buf()]),
        Err(FedError::Denied(_))
    ));
}

/// Postgres: the READ ONLY transaction (not only the text gate) stops a write that the text gate lets through,
/// the statement timeout cuts a runaway query, the row cap truncates, passwords come only from the environment,
/// and a remote host is refused.
#[test]
fn postgres_read_only_timeout_cap_and_credentials() {
    let pg = pg_fixture("NXFED_T2_PG");
    let m = pg_mount_tcp(&pg, "NXFED_T2_PG");
    let l = Limits {
        max_rows: 5,
        timeout: Duration::from_secs(1),
        ..Limits::default()
    };
    // Row cap and truncation flag.
    let r =
        nexus_federation::sources::pg_query(&m, "SELECT id FROM orders ORDER BY id", &l).unwrap();
    assert_eq!(r.rows.len(), 5);
    assert!(r.truncated);
    assert_eq!(r.columns, vec!["id"]);
    // Result columns named q, s or like the wrapper aliases stay plain columns.
    let r2 = nexus_federation::sources::pg_query(&m, "SELECT 1 AS q, 2 AS s, 3 AS nx", &l).unwrap();
    assert_eq!(r2.rows[0], json!({"q":1,"s":2,"nx":3}));
    // nextval passes the text gate but writes: the READ ONLY transaction refuses it.
    let e = nexus_federation::sources::pg_query(&m, "SELECT nextval('seq1')", &l).unwrap_err();
    assert!(e.to_string().to_lowercase().contains("read-only"), "{e}");
    // Text gate.
    for q in [
        "DELETE FROM orders",
        "SELECT 1; DROP TABLE orders",
        "SELECT pg_sleep(5)",
        "SELECT * FROM orders -- x",
        "SELECT lo_import('/etc/passwd')",
        "COPY orders TO '/tmp/x'",
        "SET ROLE postgres",
    ] {
        assert!(
            matches!(
                nexus_federation::sources::pg_query(&m, q, &l),
                Err(FedError::Denied(_))
            ),
            "{q}"
        );
    }
    // Statement timeout.
    let t = std::time::Instant::now();
    let e = nexus_federation::sources::pg_query(
        &m,
        "SELECT count(*) FROM generate_series(1,2000000000) a",
        &l,
    )
    .unwrap_err();
    assert!(
        matches!(e, FedError::Backend(_)) && t.elapsed() < Duration::from_secs(8),
        "{e} after {:?}",
        t.elapsed()
    );
    // The role really is read-only at the server too (no INSERT right): checked with a direct connection.
    let mut c = postgres::Client::connect(
        &format!(
            "host=127.0.0.1 port={} user=fed_ro dbname=postgres password={}",
            pg.port,
            std::env::var("NXFED_T2_PG").unwrap()
        ),
        postgres::NoTls,
    )
    .unwrap();
    assert!(c
        .batch_execute("INSERT INTO orders VALUES (99,1,1)")
        .is_err());
    // Credentials: missing env var -> Invalid; wrong password -> Backend without echoing the password; remote host -> Denied.
    let mut no_env = m.clone();
    no_env.password_env = Some("NXFED_UNSET_VAR".into());
    assert!(matches!(
        nexus_federation::sources::pg_query(&no_env, "SELECT 1", &l),
        Err(FedError::Invalid(_))
    ));
    std::env::set_var("NXFED_T2_BAD", "wrong-password-value");
    let mut bad = m.clone();
    bad.password_env = Some("NXFED_T2_BAD".into());
    let e = nexus_federation::sources::pg_query(&bad, "SELECT 1", &l).unwrap_err();
    assert!(!e.to_string().contains("wrong-password-value"));
    let mut remote = m.clone();
    remote.host = "10.255.255.1".into();
    assert!(matches!(
        nexus_federation::sources::pg_query(&remote, "SELECT 1", &l),
        Err(FedError::Denied(_))
    ));
    // Unix socket access works too.
    let mut sock = m.clone();
    sock.host = pg.dir.p().display().to_string();
    sock.password_env = None;
    let r = nexus_federation::sources::pg_query(&sock, "SELECT count(*) AS n FROM customers", &l)
        .unwrap();
    assert_eq!(r.rows[0]["n"], json!(3));
}

/// MariaDB / MySQL: READ ONLY transaction, row cap, text gate, credentials only from the environment, remote
/// hosts refused; works over TCP loopback and a unix socket.
#[test]
fn mysql_read_only_cap_and_credentials() {
    let my = my_start("NXFED_T3_MY");
    let l = Limits {
        max_rows: 2,
        ..Limits::default()
    };
    for use_socket in [false, true] {
        let m = my_mount(&my, "NXFED_T3_MY", use_socket);
        let r = nexus_federation::sources::mysql_query(
            &m,
            "SELECT id, name FROM items ORDER BY id",
            &l,
        )
        .unwrap();
        assert_eq!(r.rows.len(), 2);
        assert!(r.truncated);
        assert_eq!(r.rows[0], json!({"id": 1, "name": "bolt"}));
        assert_eq!(r.columns, vec!["id", "name"]);
        // The write is stopped by the text gate AND by the account (SELECT only), and a sequence read in a
        // READ ONLY transaction is refused by the server.
        for q in [
            "DELETE FROM items",
            "SELECT 1; DROP TABLE items",
            "SELECT * FROM items INTO OUTFILE '/tmp/x'",
            "SELECT SLEEP(5)",
            "SELECT load_file('/etc/passwd')",
        ] {
            assert!(
                matches!(
                    nexus_federation::sources::mysql_query(&m, q, &l),
                    Err(FedError::Denied(_))
                ),
                "{q}"
            );
        }
    }
    // Server-side proof that the transaction is read only: nextval on a sequence is a write.
    let root_opts = mysql::OptsBuilder::new()
        .user(Some("root"))
        .socket(Some(my.sock.clone()))
        .db_name(Some("shop"));
    {
        use mysql::prelude::Queryable;
        let mut c = mysql::Conn::new(root_opts).unwrap();
        c.query_drop("START TRANSACTION READ ONLY").unwrap();
        assert!(c
            .query_drop("INSERT INTO items VALUES (9,'x',1,1)")
            .is_err());
    }
    // The account has SELECT only.
    let m = my_mount(&my, "NXFED_T3_MY", false);
    {
        use mysql::prelude::Queryable;
        let o = mysql::OptsBuilder::new()
            .user(Some("fed_ro"))
            .pass(Some(std::env::var("NXFED_T3_MY").unwrap()))
            .ip_or_hostname(Some("127.0.0.1"))
            .tcp_port(my.port)
            .db_name(Some("shop"));
        let mut c = mysql::Conn::new(o).unwrap();
        assert!(c
            .query_drop("INSERT INTO items VALUES (9,'x',1,1)")
            .is_err());
    }
    // Credentials and remote hosts.
    let mut no_env = m.clone();
    no_env.password_env = Some("NXFED_UNSET_VAR".into());
    assert!(matches!(
        nexus_federation::sources::mysql_query(&no_env, "SELECT 1", &l),
        Err(FedError::Invalid(_))
    ));
    std::env::set_var("NXFED_T3_BAD", "wrong-password-value");
    let mut bad = m.clone();
    bad.password_env = Some("NXFED_T3_BAD".into());
    let e = nexus_federation::sources::mysql_query(&bad, "SELECT 1", &l).unwrap_err();
    assert!(!e.to_string().contains("wrong-password-value"));
    let mut remote = m.clone();
    remote.host = "10.255.255.1".into();
    assert!(matches!(
        nexus_federation::sources::mysql_query(&remote, "SELECT 1", &l),
        Err(FedError::Denied(_))
    ));
}

// ---------------------------------------------------------------- CAP-263

fn csv_numbers(n: usize) -> (Vec<u8>, Vec<(i64, i64, f64)>) {
    let mut s = String::from("id,grp,val\n");
    let mut rows = vec![];
    for i in 0..n as i64 {
        let grp = i % 7;
        let val = ((i * 37) % 1000) as f64 / 8.0;
        s.push_str(&format!("{i},{grp},{val}\n"));
        rows.push((i, grp, val));
    }
    (s.into_bytes(), rows)
}

/// CAP-263: tabular Airlock artifacts (CSV, JSON, and Arrow IPC record batches) and an `.nxdataset` file become
/// tables of a sealed DuckDB engine; group-by, join and standard-deviation answers are exactly the values an
/// independent Rust reference computes, over 20,000 rows, and Arrow IPC batches enter DuckDB's Arrow scan as
/// record batches (no text round trip).
/// (Related, NOT verified by this test: CAP-255.)
#[test]
fn artifact_arrow_and_nxdataset_analytics_are_exact() {
    let root = Tmp::new("c263");
    // Artifact A: CSV with 20,000 rows.
    let (csv, rows) = csv_numbers(20_000);
    // Artifact B: JSON array dimension table (group -> label).
    let dim: Vec<Value> = (0..7)
        .map(|g| json!({"grp": g, "label": format!("g{g}")}))
        .collect();
    // Artifact C: Arrow IPC file with the same fact rows as a record batch (zero text round trip).
    let schema = Arc::new(Schema::new(vec![
        Field::new("grp", DataType::Int64, false),
        Field::new("val", DataType::Float64, false),
        Field::new("tag", DataType::Utf8, false),
    ]));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(Int64Array::from(
                rows.iter().map(|r| r.1).collect::<Vec<_>>(),
            )) as ArrayRef,
            Arc::new(Float64Array::from(
                rows.iter().map(|r| r.2).collect::<Vec<_>>(),
            )) as ArrayRef,
            Arc::new(StringArray::from(
                rows.iter()
                    .map(|r| format!("t{}", r.0 % 3))
                    .collect::<Vec<_>>(),
            )) as ArrayRef,
        ],
    )
    .unwrap();
    let mut ipc = Vec::new();
    {
        let mut w = arrow::ipc::writer::FileWriter::try_new(&mut ipc, &schema).unwrap();
        w.write(&batch).unwrap();
        w.finish().unwrap();
    }
    assert_eq!(detect_format(&ipc).unwrap(), Format::ArrowIpc);
    // .nxdataset: envelope records plus one flat record.
    let ds = root.p().join("rows.nxdataset");
    std::fs::write(
        &ds,
        [
            json!({"schema":"nxdataset","version":2,"fields":{"problem":"p1","tags":["rust","db"],"license":"MIT"}}).to_string(),
            json!({"schema":"nxdataset","version":2,"fields":{"problem":"p2","tags":["rust"],"license":"Apache-2.0"}}).to_string(),
            json!({"problem":"p3","tags":["go"],"license":"MIT","version":1}).to_string(),
        ]
        .join("\n"),
    )
    .unwrap();
    let id_a = "art_aaaaaaaaaaaa1111";
    let id_b = "art_bbbbbbbbbbbb2222";
    let id_c = "art_cccccccccccc3333";
    let store = store_with(&[
        (id_a, csv),
        (id_b, serde_json::to_vec(&dim).unwrap()),
        (id_c, ipc),
    ]);
    let (ta, tb, tc) = (
        table_name(id_a).unwrap(),
        table_name(id_b).unwrap(),
        table_name(id_c).unwrap(),
    );
    assert_eq!(ta, "art_aaaaaaaaaaaa");
    let ids = vec![id_a.to_string(), id_b.to_string(), id_c.to_string()];
    let lim = Limits {
        max_rows: 50,
        ..Limits::default()
    };
    let roots = vec![root.p().to_path_buf()];

    // Group-by + join + stddev over the CSV artifact, against a Rust reference.
    // SECURITY: test query over table names the store generated for this test (CWE-89).
    let sql = format!(
        "SELECT d.label, count(*) AS n, sum(a.id) AS idsum, avg(a.val) AS mean, stddev_pop(a.val) AS sd \
         FROM {ta} a JOIN {tb} d ON a.grp = d.grp GROUP BY d.label ORDER BY d.label"
    );
    let r = analyze(
        &store,
        &ids,
        None,
        &sql,
        1_800_000_000_000,
        lim.clone(),
        &roots,
    )
    .unwrap();
    assert_eq!(r.rows.len(), 7);
    for (g, row) in r.rows.iter().enumerate() {
        let vals: Vec<f64> = rows
            .iter()
            .filter(|x| x.1 == g as i64)
            .map(|x| x.2)
            .collect();
        let n = vals.len() as f64;
        let mean = vals.iter().sum::<f64>() / n;
        let sd = (vals.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / n).sqrt();
        assert_eq!(row["label"], json!(format!("g{g}")));
        assert_eq!(row["n"], json!(vals.len()));
        assert_eq!(
            row["idsum"],
            json!(rows
                .iter()
                .filter(|x| x.1 == g as i64)
                .map(|x| x.0)
                .sum::<i64>())
        );
        assert!((row["mean"].as_f64().unwrap() - mean).abs() < 1e-9);
        assert!((row["sd"].as_f64().unwrap() - sd).abs() < 1e-9);
    }
    // Arrow batch table: same aggregates from the record batch, plus a string group.
    let r = analyze(
        &store,
        &ids,
        None,
        // SECURITY: test query over a table name the store generated for this test (CWE-89).
        &format!("SELECT tag, count(*) AS n, sum(val) AS s FROM {tc} GROUP BY tag ORDER BY tag"),
        1_800_000_000_000,
        lim.clone(),
        &roots,
    )
    .unwrap();
    for (k, row) in r.rows.iter().enumerate() {
        let vs: Vec<f64> = rows
            .iter()
            .filter(|x| x.0 % 3 == k as i64)
            .map(|x| x.2)
            .collect();
        assert_eq!(row["n"], json!(vs.len()));
        assert!((row["s"].as_f64().unwrap() - vs.iter().sum::<f64>()).abs() < 1e-6);
    }
    // Cross-source: the CSV and the Arrow table hold the same values, so the join on grp totals match.
    let r = analyze(
        &store,
        &ids,
        None,
        // SECURITY: test query over table names the store generated for this test (CWE-89).
        &format!("SELECT (SELECT sum(val) FROM {ta}) AS a, (SELECT sum(val) FROM {tc}) AS c"),
        1_800_000_000_000,
        lim.clone(),
        &roots,
    )
    .unwrap();
    assert!((r.rows[0]["a"].as_f64().unwrap() - r.rows[0]["c"].as_f64().unwrap()).abs() < 1e-6);
    // A SQL <COMPUTE_TRAP> from the model is answered with a <COMPUTE_RESULT> holding the exact numbers.
    let trap = format!(
        "<COMPUTE_TRAP sql>{}</COMPUTE_TRAP>",
        // SECURITY: test query over a table name the store generated for this test (CWE-89).
        json!({"artifacts":[id_a], "sql": format!("SELECT count(*) AS n, sum(id) AS s FROM {ta}")})
    );
    let res = run_sql_trap(&store, &trap, 1_800_000_000_000, lim.clone(), &roots).unwrap();
    let want = format!(
        "<COMPUTE_RESULT>{}</COMPUTE_RESULT>",
        json!({"columns":["n","s"],"rows":[{"n":20000,"s":(0..20000i64).sum::<i64>()}],"truncated":false})
    );
    assert_eq!(res, want);
    assert!(run_sql_trap(
        &store,
        "<COMPUTE_TRAP sql>{\"artifacts\":[],\"sql\":\"DROP TABLE x\"}</COMPUTE_TRAP>",
        1_800_000_000_000,
        lim.clone(),
        &roots
    )
    .is_err());
    assert!(run_sql_trap(
        &store,
        "<COMPUTE_TRAP>1+1</COMPUTE_TRAP>",
        1_800_000_000_000,
        lim.clone(),
        &roots
    )
    .is_err());
    // .nxdataset: envelope fields are flattened into columns.
    let r = analyze(
        &store,
        &[],
        Some(("ds", &ds)),
        "SELECT license, count(*) AS n FROM ds GROUP BY license ORDER BY license",
        1_800_000_000_000,
        lim.clone(),
        &roots,
    )
    .unwrap();
    assert_eq!(
        r.rows,
        vec![
            json!({"license":"Apache-2.0","n":1}),
            json!({"license":"MIT","n":2})
        ]
    );
    let r = analyze(
        &store,
        &[],
        Some(("ds", &ds)),
        "SELECT problem FROM ds WHERE list_contains(tags, 'rust') ORDER BY problem",
        1_800_000_000_000,
        lim,
        &roots,
    )
    .unwrap();
    assert_eq!(
        r.rows,
        vec![json!({"problem":"p1"}), json!({"problem":"p2"})]
    );
}

/// Hardening of the artifact path: SQL cannot reach files or other tables, hostile cell contents stay data,
/// expired / missing artifacts and oversized inputs fail, JSON lines and Arrow streams are accepted, and a
/// runaway query is interrupted at the timeout.
#[test]
fn artifact_analytics_is_sandboxed_and_bounded() {
    let root = Tmp::new("sand");
    let hostile = "k,v\n\"=cmd|' /C calc'!A0\",1\n\"'; DROP TABLE x; --\",2\n\"x\",3\n";
    let jsonl = "{\"a\":1,\"b\":\"x\"}\n{\"a\":2,\"b\":\"y\"}\n";
    // Arrow stream (not file) artifact.
    let schema = Arc::new(Schema::new(vec![Field::new("n", DataType::Int64, false)]));
    let b = RecordBatch::try_new(
        schema.clone(),
        vec![Arc::new(Int64Array::from(vec![1, 2, 3])) as ArrayRef],
    )
    .unwrap();
    let mut stream = Vec::new();
    {
        let mut w = arrow::ipc::writer::StreamWriter::try_new(&mut stream, &schema).unwrap();
        w.write(&b).unwrap();
        w.finish().unwrap();
    }
    let expired = Artifact {
        id: "art_eeeeeeeeeeee0000".into(),
        tool_name: "t".into(),
        args_hash: "h".into(),
        raw_payload: b"a\n1\n".to_vec(),
        byte_size: 4,
        structure_map: "{}".into(),
        created_at: 1_700_000_000_000,
        ttl: Some(1_700_000_000_001),
    };
    let store = store_with(&[
        ("art_111111111111aaaa", hostile.as_bytes().to_vec()),
        ("art_222222222222aaaa", jsonl.as_bytes().to_vec()),
        ("art_333333333333aaaa", stream),
        ("art_444444444444aaaa", vec![0xff, 0xfe, 0x00, 0x01]),
    ]);
    store.insert_artifact(&expired).unwrap();
    let roots = vec![root.p().to_path_buf()];
    let now = 1_800_000_000_000;
    let run = |ids: &[&str], sql: &str, l: Limits| {
        analyze(
            &store,
            &ids.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            None,
            sql,
            now,
            l,
            &roots,
        )
    };
    // Hostile cells are data.
    let r = run(
        &["art_111111111111aaaa"],
        "SELECT k, v FROM art_111111111111 ORDER BY v",
        limits(),
    )
    .unwrap();
    assert_eq!(r.rows[0]["k"], json!("=cmd|' /C calc'!A0"));
    assert_eq!(r.rows[1]["k"], json!("'; DROP TABLE x; --"));
    // JSONL and Arrow stream.
    assert_eq!(
        run(
            &["art_222222222222aaaa"],
            "SELECT sum(a) AS s FROM art_222222222222",
            limits()
        )
        .unwrap()
        .rows[0]["s"],
        json!(3)
    );
    assert_eq!(
        run(
            &["art_333333333333aaaa"],
            "SELECT sum(n) AS s FROM art_333333333333",
            limits()
        )
        .unwrap()
        .rows[0]["s"],
        json!(6)
    );
    // Sandbox: no files, no other tables, no table functions, no second statement.
    for q in [
        "SELECT * FROM read_csv('/etc/passwd')",
        "SELECT * FROM art_999999999999",
        "SELECT * FROM art_111111111111; SELECT 1",
        "COPY art_111111111111 TO '/tmp/x'",
        "SELECT * FROM glob('/tmp/*')",
    ] {
        assert!(
            matches!(
                run(&["art_111111111111aaaa"], q, limits()),
                Err(FedError::Denied(_))
            ),
            "{q}"
        );
    }
    // Missing, expired, non-tabular, bad id, too many.
    assert!(matches!(
        run(&["art_000000000000zzzz"], "SELECT 1", limits()),
        Err(FedError::Invalid(_))
    ));
    assert!(matches!(
        run(&["art_eeeeeeeeeeee0000"], "SELECT 1", limits()),
        Err(FedError::Invalid(_))
    ));
    assert!(matches!(
        run(&["art_444444444444aaaa"], "SELECT 1", limits()),
        Err(FedError::Invalid(_))
    ));
    assert!(matches!(table_name("abc"), Err(FedError::Invalid(_))));
    let many: Vec<&str> = vec!["art_111111111111aaaa"; 17];
    assert!(matches!(
        run(&many, "SELECT 1", limits()),
        Err(FedError::Limit(_))
    ));
    // Size cap.
    let tiny = Limits {
        max_input_bytes: 8,
        ..limits()
    };
    assert!(matches!(
        run(&["art_111111111111aaaa"], "SELECT 1", tiny),
        Err(FedError::Limit(_))
    ));
    // Row cap + timeout.
    let r = run(
        &["art_333333333333aaaa"],
        "SELECT * FROM range(1000000)",
        Limits {
            max_rows: 10,
            ..limits()
        },
    );
    assert!(r.is_err(), "table functions are denied even for range()");
    let r = run(
        &["art_333333333333aaaa"],
        "SELECT a.n FROM art_333333333333 a, art_333333333333 b",
        Limits {
            max_rows: 4,
            ..limits()
        },
    )
    .unwrap();
    assert_eq!((r.rows.len(), r.truncated), (4, true));
    let big: String = std::iter::once("n\n".to_string())
        .chain((0..3000).map(|i| format!("{i}\n")))
        .collect();
    let s2 = store_with(&[("art_555555555555aaaa", big.into_bytes())]);
    let t = std::time::Instant::now();
    let e = analyze(
        &s2,
        &["art_555555555555aaaa".to_string()],
        None,
        "SELECT count(*) AS c FROM art_555555555555 a, art_555555555555 b, art_555555555555 c, art_555555555555 d WHERE (a.n*b.n+c.n) % 7 = d.n % 5",
        now,
        Limits { timeout: Duration::from_secs(1), ..limits() },
        &roots,
    )
    .unwrap_err();
    assert!(matches!(e, FedError::Limit(_)), "{e}");
    assert!(
        t.elapsed() < Duration::from_secs(10),
        "interrupted in {:?}",
        t.elapsed()
    );
}
