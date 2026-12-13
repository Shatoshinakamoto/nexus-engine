//! File: crates/nexus-embodb/tests/codegraph.rs
//!
//! Purpose: EMB-3 code graph tests: symbol scanning for Rust, Python, JS/TS and Go (strings and comments
//! do not confuse braces), outline/find/read/refs, hash-checked replace, atomic write, undo, stale-read
//! refresh, and root confinement.
//!
//! Security tests: CWE-22 (`..`, absolute paths refused), CWE-59 (symlinked files/folders not indexed or
//! edited), CWE-367 (replace refused after a concurrent change; undo refused after a later change),
//! CWE-400 (oversized replacement refused).

use std::path::{Path, PathBuf};

use nexus_embodb::codegraph::{safe_rel, scan, CodeGraph, Lang};

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("embodb-code-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write(root: &Path, rel: &str, text: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

const RUST: &str = r##"//! module doc { not a brace
use std::fmt;

/// A thing.
pub struct Thing {
    pub name: String,
}

impl Thing {
    pub fn new(name: &str) -> Self {
        let s = "a } brace in a string { ";
        let r = r#"raw } "quote" {"#;
        let c = '}';
        Thing { name: format!("{name}{s}{r}{c}") }
    }

    fn helper<'a>(&'a self) -> &'a str {
        /* block } comment */ &self.name
    }
}

impl fmt::Display for Thing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name)
    }
}

pub(crate) async fn run(t: Thing) -> [u8; 4] {
    let _ = Thing::new("x");
    [0; 4]
}

const LIMIT: usize = 4;
"##;

const PY: &str = r#"import os

class Greeter:
    """Docstring with def fake(): inside."""

    def __init__(self, name):
        self.name = name

    def greet(self,
              loud=False):
        msg = "def not_a_function():"
        return msg.upper() if loud else msg

def top():
    g = Greeter("x")
    return g.greet()
"#;

const TS: &str = r#"// comment with function fake() {
export interface Shape { area(): number }
export class Circle implements Shape {
  constructor(private r: number) {}
  area(): number {
    const s = "}";
    return Math.PI * this.r * this.r;
  }
}
export const double = (x: number) => {
  return x * 2;
};
export function main() {
  return new Circle(double(1)).area();
}
"#;

const GO: &str = r#"package main

type Point struct {
	X, Y int
}

func (p *Point) Norm() int {
	s := "}"
	_ = s
	return p.X + p.Y
}

func main() {
	p := Point{1, 2}
	_ = p.Norm()
}
"#;

#[test]
fn scans_rust() {
    let syms = scan("a.rs", RUST.as_bytes(), Lang::Rust);
    let h: Vec<(&str, &str)> = syms
        .iter()
        .map(|s| (s.handle.as_str(), s.kind.as_str()))
        .collect();
    assert!(h.contains(&("a.rs:Thing", "struct")), "{h:?}");
    assert!(h.contains(&("a.rs:Thing::new", "method")), "{h:?}");
    assert!(h.contains(&("a.rs:Thing::helper", "method")), "{h:?}");
    assert!(h.contains(&("a.rs:Thing::fmt", "method")), "{h:?}");
    assert!(h.contains(&("a.rs:run", "fn")), "{h:?}");
    assert!(h.contains(&("a.rs:LIMIT", "const")), "{h:?}");
    let new = syms.iter().find(|s| s.handle == "a.rs:Thing::new").unwrap();
    let text = &RUST[new.start_byte..new.end_byte];
    assert!(
        text.trim_start().starts_with("pub fn new") && text.ends_with('}'),
        "{text}"
    );
    assert!(
        text.contains("Thing { name"),
        "brace in string/raw/char must not end the fn early: {text}"
    );
    let run = syms.iter().find(|s| s.name == "run").unwrap();
    assert!(RUST[run.start_byte..run.end_byte].ends_with("[0; 4]\n}"));
}

#[test]
fn scans_python_ts_go() {
    let py = scan("g.py", PY.as_bytes(), Lang::Python);
    let names: Vec<&str> = py.iter().map(|s| s.handle.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "g.py:Greeter",
            "g.py:Greeter::__init__",
            "g.py:Greeter::greet",
            "g.py:top"
        ]
    );
    let greet = &py[2];
    assert!(PY[greet.start_byte..greet.end_byte].ends_with("else msg"));
    assert_eq!(py[0].end_line, 12);

    let ts = scan("c.ts", TS.as_bytes(), Lang::Js);
    let names: Vec<(&str, &str)> = ts
        .iter()
        .map(|s| (s.handle.as_str(), s.kind.as_str()))
        .collect();
    for want in [
        ("c.ts:Shape", "interface"),
        ("c.ts:Circle", "class"),
        ("c.ts:Circle::area", "method"),
        ("c.ts:double", "function"),
        ("c.ts:main", "function"),
    ] {
        assert!(names.contains(&want), "{want:?} missing in {names:?}");
    }
    assert!(!names.iter().any(|n| n.0.contains("fake")));

    let go = scan("m.go", GO.as_bytes(), Lang::Go);
    let names: Vec<(&str, &str)> = go
        .iter()
        .map(|s| (s.handle.as_str(), s.kind.as_str()))
        .collect();
    assert_eq!(
        names,
        vec![
            ("m.go:Point", "type"),
            ("m.go:Point::Norm", "method"),
            ("m.go:main", "func")
        ]
    );
    assert!(GO[go[1].start_byte..go[1].end_byte].ends_with("p.X + p.Y\n}"));
}

/// EMB-16 study fixes (docs/research/emb16-treesitter-study.md): regex literals and nested template
/// literals hide braces; only a value that IS a function counts as one; object-literal method shorthand is
/// found outside classes while block-opening calls are not.
const JS_FIXES: &str = r##"const re = /[{]+/g;
const tpl = `a ${`b ${ {x: 1}.x }`} c {`;
const lazyView = lazy(() => import("./v"));
const pick = (m) => {
  return m;
};
export const api = {
  async start(id: string): Promise<void> {
    return run(id);
  },
  stop() {
    return 1;
  },
};
describe("suite", () => {
  it("case", async () => {
    expect(f(1)).toBe(2);
  });
});
useEffect(() => {
  tick();
}, []);
function after() {
  return re.test("{") ? 1 : 2;
}
class Panel extends Base {
  constructor(private readonly s: number = 1) {}
  override render() {
    return this.s;
  }
  pause() { this.on = false; }
  handler = () => {
    return 0;
  };
}
"##;

#[test]
fn js_study_fixes() {
    let syms = scan("f.ts", JS_FIXES.as_bytes(), Lang::Js);
    let names: Vec<(&str, &str)> = syms
        .iter()
        .map(|s| (s.handle.as_str(), s.kind.as_str()))
        .collect();
    for want in [
        ("f.ts:pick", "function"),
        ("f.ts:start", "method"),
        ("f.ts:stop", "method"),
        ("f.ts:after", "function"),
        ("f.ts:Panel::constructor", "method"),
        ("f.ts:Panel::render", "method"),
        ("f.ts:Panel::pause", "method"),
    ] {
        assert!(names.contains(&want), "{want:?} missing in {names:?}");
    }
    for not in [
        "lazyView",
        "describe",
        "it",
        "useEffect",
        "expect",
        "re",
        "tpl",
    ] {
        assert!(
            !names.iter().any(|n| n.0 == format!("f.ts:{not}")),
            "{not} wrongly found in {names:?}"
        );
    }
    // The regex `[{]` and the template's `{` must not shift brace matching: `after` ends at its own `}`.
    let after = syms.iter().find(|s| s.handle == "f.ts:after").unwrap();
    assert!(JS_FIXES[after.start_byte..after.end_byte]
        .trim_end()
        .ends_with("2;\n}"));
}

/// EMB-PC-3 (Windows PC, 2026-12-09): replace keeps a CRLF file CRLF and an LF file LF; handles and paths with
/// backslashes work; outline of a missing file is an error; undo restores the exact bytes.
#[test]
fn line_endings_backslashes_and_missing_files() {
    let root = tmp("crlf");
    let crlf = "pub fn double(x: i32) -> i32 {\r\n    x * 2\r\n}\r\n\r\npub fn keep() {}\r\n";
    write(&root, "src/util.rs", crlf);
    write(&root, "src/lf.rs", "fn one() -> i32 {\n    1\n}\n");
    let g = CodeGraph::open(&root, None).unwrap();
    g.index().unwrap();
    // Backslash handle and path are accepted.
    let r = g.read("src\\util.rs:double").unwrap();
    assert!(r.text.contains("\r\n"));
    assert_eq!(g.outline("src\\util.rs").unwrap().len(), 2);
    // LF text into a CRLF file: the file stays all CRLF.
    let e = g
        .replace(
            "src\\util.rs:double",
            &r.symbol.sha256,
            "pub fn double(x: i32) -> i32 {\n    x + x\n}",
        )
        .unwrap();
    let after = std::fs::read(root.join("src/util.rs")).unwrap();
    let n_crlf = after.windows(2).filter(|w| w == b"\r\n").count();
    let n_lf = after.iter().filter(|&&b| b == b'\n').count();
    assert_eq!(n_crlf, n_lf, "no bare LF in a CRLF file");
    assert!(String::from_utf8_lossy(&after).contains("x + x"));
    g.undo(e.edit).unwrap();
    assert_eq!(
        std::fs::read(root.join("src/util.rs")).unwrap(),
        crlf.as_bytes()
    );
    // CRLF text into an LF file: the file stays LF.
    let r = g.read("src/lf.rs:one").unwrap();
    g.replace(
        "src/lf.rs:one",
        &r.symbol.sha256,
        "fn one() -> i32 {\r\n    2\r\n}",
    )
    .unwrap();
    let after = std::fs::read(root.join("src/lf.rs")).unwrap();
    assert!(!after.contains(&b'\r'));
    // A missing file is an error, not an empty outline.
    assert!(g.outline("src/nope.rs").is_err());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn outline_find_read_refs_replace_undo() {
    let root = tmp("edit");
    write(&root, "src/a.rs", RUST);
    write(&root, "py/g.py", PY);
    write(&root, "target/skip.rs", "fn skipped() {}");
    write(&root, ".hidden/skip.rs", "fn hidden() {}");
    let g = CodeGraph::open(&root, None).unwrap();
    let st = g.index().unwrap();
    assert_eq!(st.files, 2);
    assert!(g.find("skipped", 10).unwrap().is_empty() && g.find("hidden", 10).unwrap().is_empty());
    assert_eq!(
        g.outline("src/a.rs").unwrap().len(),
        8,
        "struct, 2 impls, 3 methods, fn, const"
    );
    let f = g.find("new", 10).unwrap();
    assert_eq!(f.len(), 1);
    // refs: Thing is used in many lines, its definition line excluded.
    let refs = g.refs("Thing", 100).unwrap();
    assert!(
        refs.iter().any(|(p, l)| p == "src/a.rs" && *l == 29),
        "{refs:?}"
    );
    assert!(
        !refs.iter().any(|(_, l)| *l == 5),
        "definition line is not a reference"
    );
    // NTI-6: every caller row matches a refs row and names a containing symbol when the use is inside one.
    let callers = g.callers("Thing", 100).unwrap();
    assert_eq!(callers.len(), refs.len());
    let at29 = callers.iter().find(|c| c.line == 29).unwrap();
    assert!(at29.in_symbol.is_some(), "{at29:?}");
    assert!(at29.text.contains("Thing"), "{at29:?}");
    assert_eq!(g.callers("", 10).unwrap_err().0, "bad_name");

    let r = g.read("src/a.rs:Thing::helper").unwrap();
    assert!(r.text.contains("fn helper"));
    let new_text = "fn helper<'a>(&'a self) -> &'a str {\n        self.name.as_str()\n    }";
    // Wrong hash refused.
    assert_eq!(
        g.replace("src/a.rs:Thing::helper", &"0".repeat(64), new_text)
            .err()
            .unwrap()
            .0,
        "changed_since"
    );
    let e = g
        .replace("src/a.rs:Thing::helper", &r.symbol.sha256, new_text)
        .unwrap();
    let on_disk = std::fs::read_to_string(root.join("src/a.rs")).unwrap();
    assert!(on_disk.contains("self.name.as_str()") && !on_disk.contains("block } comment"));
    assert!(
        on_disk.contains("pub fn new") && on_disk.contains("impl fmt::Display"),
        "rest of file untouched"
    );
    assert_eq!(e.symbol.unwrap().handle, "src/a.rs:Thing::helper");
    // No temp files left behind.
    assert!(std::fs::read_dir(root.join("src")).unwrap().all(|d| !d
        .unwrap()
        .file_name()
        .to_string_lossy()
        .contains(".tmp")));
    // Undo restores exactly.
    g.undo(e.edit).unwrap();
    assert_eq!(
        std::fs::read_to_string(root.join("src/a.rs")).unwrap(),
        RUST
    );
    assert_eq!(g.undo(e.edit).err().unwrap().0, "already_undone");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn concurrent_change_refused_and_stale_read_refreshed() {
    let root = tmp("race");
    write(&root, "m.go", GO);
    let g = CodeGraph::open(&root, None).unwrap();
    g.index().unwrap();
    let r = g.read("m.go:main").unwrap();
    // The person edits the same function in their editor.
    let changed = GO.replace("_ = p.Norm()", "println(p.Norm())");
    std::fs::write(root.join("m.go"), &changed).unwrap();
    assert_eq!(
        g.replace("m.go:main", &r.symbol.sha256, "func main() {}")
            .err()
            .unwrap()
            .0,
        "changed_since"
    );
    // A fresh read sees the person's change (index refreshed automatically).
    let r2 = g.read("m.go:main").unwrap();
    assert!(r2.text.contains("println"));
    // Edit, then the person changes the file again: undo is refused.
    let e = g
        .replace(
            "m.go:main",
            &r2.symbol.sha256,
            "func main() {\n\tprintln(1)\n}",
        )
        .unwrap();
    std::fs::write(root.join("m.go"), "package main\n").unwrap();
    assert_eq!(g.undo(e.edit).err().unwrap().0, "changed_since");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn root_confinement() {
    for bad in [
        "../x.rs",
        "/etc/passwd",
        "a/../../x.rs",
        "",
        "./a.rs",
        "..\\x.rs",
        "src\\..\\..\\x.rs",
        "C:\\Windows\\win.ini",
        "C:/Windows/win.ini",
        "\\\\?\\C:\\x.rs",
        "a.rs:stream",
    ] {
        assert!(safe_rel(bad).is_err(), "{bad} must be refused");
    }
    assert!(safe_rel("src/a.rs").is_ok());
    // Windows separators are read as `/` (EMB-PC-3).
    assert_eq!(
        safe_rel("src\\a.rs").unwrap(),
        safe_rel("src/a.rs").unwrap()
    );
    let root = tmp("confine");
    write(&root, "ok.rs", "fn ok() {}\n");
    #[cfg(unix)]
    {
        let outside = tmp("outside");
        write(&outside, "secret.rs", "fn secret() {}\n");
        std::os::unix::fs::symlink(outside.join("secret.rs"), root.join("link.rs")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("linkdir")).unwrap();
        let g = CodeGraph::open(&root, None).unwrap();
        let s = g.index().unwrap();
        assert_eq!(s.files, 1, "symlinked files and folders are not indexed");
        assert!(g.find("secret", 10).unwrap().is_empty());
        assert!(g.outline("../outside/secret.rs").is_err());
        let _ = std::fs::remove_dir_all(&outside);
    }
    let g = CodeGraph::open(&root, None).unwrap();
    g.index().unwrap();
    let r = g.read("ok.rs:ok").unwrap();
    assert_eq!(
        g.replace("ok.rs:ok", &r.symbol.sha256, &"x".repeat((1 << 20) + 1))
            .err()
            .unwrap()
            .0,
        "bad_text"
    );
    assert_eq!(
        g.replace("ok.rs:ok", &r.symbol.sha256, "").err().unwrap().0,
        "bad_text"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// EMB-3 measurement on this repository's own crates (real code, not a fixture).
#[test]
fn bench_on_own_crates() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let g = CodeGraph::open(crates, None).unwrap();
    let s = g.index().unwrap();
    let b = g.bench().unwrap();
    println!("EMB-3 bench over crates/: files {} symbols {} refs {} median file/symbol ratio {:.1}x total ratio {:.1}x mean outline {:.0} B vs mean file {:.0} B",
        s.files, s.symbols, s.refs, b.median_ratio, b.total_ratio, b.mean_outline_bytes, b.mean_file_bytes);
    assert!(s.files > 100 && s.symbols > 1000);
    assert!(
        b.median_ratio > 5.0,
        "symbol reads should be much smaller than file reads"
    );
}
