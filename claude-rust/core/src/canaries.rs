//! File: claude-rust/core/src/canaries.rs (tests only)
//!
//! Purpose: made-up secrets and harmless engineering sentences for the tests of everything that must keep secrets out
//! of a store, a prompt, an export or a log (FQK-13): the coordinator, the hand-off folder, and through `#[path]` the
//! lessons and agent memory of nexus-catdb.
//! Inputs: a fixed seed, so a failure can be repeated. Outputs: strings in memory; no files, no network.
//! Trust boundary: none. The secrets are random text in the published format of each kind; none was ever valid.
//! Security: they are put together while the test runs, so no secret scanner finds one in the source (CWE-798). They
//! test the controls against secrets in stores and logs (CWE-312, CWE-532, NIST SI-10).
//! Dependencies: std only, so that another crate can include the file.

/// SplitMix64: a small seeded generator. Repeatable on purpose, so never for real keys (CWE-338).
pub(crate) struct Rng(pub(crate) u64);

const DIGITS: &str = "0123456789";
const HEX: &str = "0123456789abcdef";
const BASE32: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const ALNUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const URL_SAFE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BASE64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

impl Rng {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number from `lo` to `hi`, both included.
    pub(crate) fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + (self.next() % (hi - lo + 1) as u64) as usize
    }

    pub(crate) fn pick<'a>(&mut self, list: &[&'a str]) -> &'a str {
        list[self.range(0, list.len() - 1)]
    }

    fn text(&mut self, alphabet: &str, len: usize) -> String {
        let a = alphabet.as_bytes();
        (0..len)
            .map(|_| a[self.range(0, a.len() - 1)] as char)
            .collect()
    }

    /// A password as a password manager makes it: 10 to 24 characters with at least one digit.
    fn password(&mut self) -> String {
        let len = self.range(10, 24);
        let mut p = self.text(ALNUM, len);
        let digit = self.text(DIGITS, 1);
        let at = self.range(1, len - 1);
        p.replace_range(at..=at, &digit);
        p
    }
}

/// One made-up secret.
pub(crate) struct Canary {
    /// The kind of secret, for the message of a failed test.
    pub(crate) family: &'static str,
    /// The text a person or an agent would paste.
    pub(crate) text: String,
    /// The part that must never show up anywhere.
    pub(crate) secret: String,
}

/// How many canaries [`secrets`] makes of each family.
const EACH: usize = 25;

/// Makes [`EACH`] canaries of every family, each in a sentence, a setting or a snippet around it.
pub(crate) fn secrets(seed: u64) -> Vec<Canary> {
    type Make = fn(&mut Rng) -> (String, String);
    // Formats: the prefixes and lengths the providers publish.
    let families: [(&'static str, Make); 15] = [
        ("AI provider key", |r| {
            let (p, n) = (
                r.pick(&["sk-proj-", "sk-ant-api03-", "sk-or-v1-"]),
                r.range(48, 95),
            );
            token(p, r.text(URL_SAFE, n))
        }),
        ("GitHub token", |r| {
            token(
                r.pick(&["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]),
                r.text(ALNUM, 36),
            )
        }),
        ("GitHub fine-grained token", |r| {
            let body = format!("{}_{}", r.text(ALNUM, 22), r.text(ALNUM, 59));
            token("github_pat_", body)
        }),
        ("GitLab token", |r| token("glpat-", r.text(URL_SAFE, 20))),
        ("Google API key", |r| token("AIza", r.text(URL_SAFE, 35))),
        ("AWS key", |r| {
            let (id, key) = (r.text(BASE32, 16), r.text(BASE64, 40));
            let kind = r.pick(&["AKIA", "ASIA"]);
            (
                format!("aws_access_key_id = {kind}{id}\naws_secret_access_key = {key}"),
                key,
            )
        }),
        ("AWS key id", |r| {
            token(r.pick(&["AKIA", "ASIA"]), r.text(BASE32, 16))
        }),
        ("Slack token", |r| {
            let body = format!(
                "{}-{}-{}",
                r.text(DIGITS, 12),
                r.text(DIGITS, 13),
                r.text(ALNUM, 24)
            );
            token(r.pick(&["xoxb-", "xoxp-"]), body)
        }),
        ("Stripe key", |r| {
            let n = r.range(24, 99);
            token(r.pick(&["sk_live_", "rk_live_"]), r.text(ALNUM, n))
        }),
        ("package registry token", |r| match r.range(0, 2) {
            0 => token("npm_", r.text(ALNUM, 36)),
            1 => token("pypi-AgEIcHlwaS5vcmc", r.text(URL_SAFE, 140)),
            _ => token("dckr_pat_", r.text(URL_SAFE, 27)),
        }),
        ("Hugging Face token", |r| token("hf_", r.text(ALNUM, 34))),
        ("JSON Web Token", |r| {
            let n = r.range(60, 300);
            let (body, sign) = (r.text(URL_SAFE, n), r.text(URL_SAFE, 43));
            (
                format!("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ{body}.{sign}"),
                sign,
            )
        }),
        ("private key", |r| {
            let kind = r.pick(&["", "RSA ", "EC ", "OPENSSH ", "ENCRYPTED "]);
            let n = r.range(3, 12);
            let lines: Vec<String> = (0..n).map(|_| r.text(BASE64, 64)).collect();
            // Every second one was cut off before its END line.
            let end = if r.range(0, 1) == 0 {
                String::new()
            } else {
                format!("\n-----END {kind}PRIVATE KEY-----")
            };
            (
                format!(
                    "-----BEGIN {kind}PRIVATE KEY-----\n{}{end}",
                    lines.join("\n")
                ),
                lines[n - 1].clone(),
            )
        }),
        ("password or key with a name", |r| {
            let p = r.password();
            let line = r.pick(&[
                "DB_PASSWORD=%",
                "password: %",
                "\"client_secret\": \"%\"",
                "apiKey: '%'",
                "The password is %",
                "mysql -u app --password %",
                "secret_key = \"%\"",
                "Passwort: %",
                "Authorization: Bearer %",
                "Authorization: token %",
                "**Password:** %",
                "| password | % |",
                "DB_PASS=%",
                "Das Passwort ist %",
                r#"{"name":"DB_PASSWORD","value":"%"}"#,
                "curl -u admin:% https://example.org/api",
            ]);
            (line.replace('%', &p), p)
        }),
        ("password in a link", |r| {
            let p = r.password();
            let line = r.pick(&[
                "postgres://app:%@db.example.org:5432/main",
                "https://deploy:%@git.example.org/team/repo.git",
                "redis://:%@cache:6379/0",
                "amqp://worker:%@queue/jobs",
            ]);
            (line.replace('%', &p), p)
        }),
    ];
    let around = [
        "§",
        "Deploy with § on Friday.",
        "Use this one:\n§\nand rotate it later.",
        "| staging | § | rotated |",
        "Der Schlüssel ist § und gilt bis Mai.",
        "鍵は「§」です。",
        "- [ ] move `§` out of the config",
        // Pasted logs and links: no word boundary in front.
        r#"{"log": "started\n§\n"}"#,
        r#"{"log": "{\"out\": \"started\\n§\"}"}"#,
        "GET https://example.org/cb?next=%2Fa%3Fkey%3D§",
        "MY_§",
    ];
    let mut r = Rng(seed);
    let mut out = Vec::new();
    for (family, make) in families {
        for _ in 0..EACH {
            let (text, secret) = make(&mut r);
            let text = r.pick(&around).replace('§', &text);
            out.push(Canary {
                family,
                text,
                secret,
            });
        }
    }
    out
}

/// A token and its random part.
fn token(prefix: &str, body: String) -> (String, String) {
    (format!("{prefix}{body}"), body)
}

/// `n` harmless sentences of the kind agents write down: commit ids, links, code, paths, hashes, settings without a
/// value, sample values, several languages. Each has random parts, so no two are alike.
pub(crate) fn harmless(seed: u64, n: usize) -> Vec<String> {
    let lines = [
        "Commit {hex40} fixed the race in {file}; revert it if {test} fails again.",
        "The release is tag v{num}.{num}.{num} at {hex7}, built from {branch}.",
        "The crash report has id {uuid}; the log is in {path}.",
        "Pull nginx@sha256:{hex64} and nothing newer.",
        "\"integrity\": \"sha512-{b64_86}==\" is the lockfile entry of react {num}.{num}.{num}.",
        "The icon is data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAA{b64_long} in {file}.",
        "The checksum of model-{num}.gguf is {hex64}.",
        "Open https://localhost:{port}/x@y and https://example.org:{port}/@scope/pkg?tab={num}#L{num}.",
        "git remote add origin ssh://git@example.org:{port}/team/repo{num}.git",
        "Clone git@github.com:team/repo{num}.git into {path}.",
        "postgres://user:password@localhost:{port}/app is the sample line in the manual.",
        "Set DATABASE_URL=postgres://$DB_USER:$DB_PASS@db:{port}/app{num} in CI.",
        "curl -H 'Authorization: Bearer <token>' http://127.0.0.1:{port}/v1/models",
        "curl -H \"Authorization: Bearer $API_TOKEN_{num}\" https://example.org/v{num}/items",
        "password: ******** (masked in the {file} log)",
        "The login form in {file} says password: required, 8-64 characters, rule {num}.",
        "api_key = os.environ[\"SERVICE_KEY_{num}\"]  # {file}",
        "let token = self.next_token{num}()?; // {file}:{num}",
        "const apiKey = process.env.API_KEY_{num};",
        "token: Option<String>, secret: Vec<u8>, // {file} line {num}",
        "password = getpass.getpass(\"Password {num}: \")",
        "API_KEY=${API_KEY_{num}} docker compose up web{num}",
        "client_secret: ${{ secrets.CLIENT_SECRET_{num} }} in {file}",
        concat!("The secret scan of {file} found the documented sample AKIA", "IOSFODNN7EXAMPLE, {num} times."),
        "Passwords are stored with argon2id, m={num}, t=3; the pepper is not in {file}.",
        concat!("Look for \"-----BEGIN ", "PRIVATE KEY-----\" in {file} before you pack it (test {num})."),
        "max_tokens: {num}, temperature: 0.{num}, model: qwen3-{num}b-instruct-q4_K_M",
        "Token count went from {num} to {num} after {hex7}.",
        "{test} takes {num} ms on 4 cores and {num} ms on the PC; keep the limit at {num} ms.",
        "The access token expires after {num} minutes; refresh it in {file}.",
        "Thread th_{hex16} waits for resource rs_{hex16}; project pj_{hex16}.",
        "Mail ann{num}@example.org about 192.168.1.{num}, the build PC.",
        "cargo test -p core --locked -- --test-threads={num} {test}",
        "Windows: C:\\Users\\ann\\src\\app{num}\\{file} is locked by {test}.exe.",
        "regex: ^(?:sk|pk)-[A-Za-z0-9_-]{{num},}$ in {file}",
        "scikit-learn: from sklearn import svm  # sk-learn-compatible-estimators, {num} of them",
        "Der Build braucht {num} Minuten; das Token-Limit in {file} ist {num}.",
        "Le mot de passe n'est jamais écrit dans {file} (règle {num}).",
        "El token caduca a los {num} minutos; véase {file}.",
        "パスワードは {file} に保存しない（規則 {num}）。",
        "ключ кэша: {hex16}, размер {num} КБ, файл {file}",
        "密钥长度是 {num} 位，见 {file}。",
        // The words token, secret and password in front of ordinary words, ids, versions and counts.
        "Token: th_{hex16} is waiting in {file}.",
        "commit token: {hex7}, tag v{num}",
        "The access token is {num}-bit long.",
        "The token is base64url-encoded in v{num}.",
        "token: cl100k_base, limit {num}",
        "eos_token: im_end_{num} in {file}",
        "secret: my-app-secret-v{num}",
        "credentials: db-credentials-v{num}",
        "secret: vault:kv/data/app{num}",
        "The password is {num}-character minimum in {file}.",
        "The admin password is 2-factor protected since v{num}.",
        "The secret is KMS-wrapped{num}.",
        "secretName: web-tls-{num}, secret: web-tls-{num}",
        "PASS: {test} ({num} ms)",
        "| token | string{num} | set by {file} |",
        "token: SessionToken{num}, see {file}",
        "docker run --user app:app{num} web{num}",
        "The file starts like this:\n-----BEGIN PRIVATE KEY-----\n... {num} lines ...\n-----END PRIVATE KEY-----",
    ];
    let mut r = Rng(seed);
    (0..n)
        .map(|i| fill(lines[i % lines.len()], &mut r))
        .collect()
}

/// Replaces the `{slots}` of one line of [`harmless`] with random values.
fn fill(line: &str, r: &mut Rng) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some(at) = rest.find('{') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let len = rest.find('}').map_or(rest.len(), |e| e + 1);
        let value = match &rest[..len] {
            "{hex7}" => r.text(HEX, 7),
            "{hex16}" => r.text(HEX, 16),
            "{hex40}" => r.text(HEX, 40),
            "{hex64}" => r.text(HEX, 64),
            "{uuid}" => {
                let mut part = |n| r.text(HEX, n);
                format!(
                    "{}-{}-4{}-a{}-{}",
                    part(8),
                    part(4),
                    part(3),
                    part(3),
                    part(12)
                )
            }
            "{b64_86}" => r.text(BASE64, 86),
            "{b64_long}" => {
                let n = r.range(80, 600);
                r.text(BASE64, n)
            }
            "{num}" => r.range(1, 9_999).to_string(),
            "{port}" => r.range(1_024, 65_535).to_string(),
            "{file}" => format!(
                "{}/{}{}.{}",
                r.pick(&["src", "core/src", "docs", "scripts", "tests/unit"]),
                r.pick(&[
                    "token_store",
                    "password_form",
                    "api-keys",
                    "session",
                    "main",
                    "redact"
                ]),
                r.range(1, 99),
                r.pick(&["rs", "py", "tsx", "md", "yml"])
            ),
            "{path}" => format!(
                "/var/log/app{}/{}",
                r.range(1, 99),
                r.pick(&["run.log", "tokens", "2026-12-26"])
            ),
            "{branch}" => format!(
                "{}-{}",
                r.pick(&["main", "fix/token-cache", "feat/api-key-form"]),
                r.range(1, 999)
            ),
            "{test}" => format!(
                "{}_{}",
                r.pick(&["login_works", "secret_scan", "token_refresh"]),
                r.range(1, 99)
            ),
            // Not a slot, such as the braces of a regex or a shell variable.
            _ => {
                out.push('{');
                rest = &rest[1..];
                continue;
            }
        };
        out.push_str(&value);
        rest = &rest[len..];
    }
    out.push_str(rest);
    out
}
