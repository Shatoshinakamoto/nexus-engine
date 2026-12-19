//! # nexus-weightpack CLI — pack / unpack / verify / range / bench for the opt-in NXWP codec
//!
//! Purpose: command-line front end of `nexus_weightpack` for operators and for the measured benchmark that
//! decides whether exact compression is worth it on a host (arena ch.37 cost gate `C/B + U/D < U/B`).
//! Full reference: `docs/commands/nexus-weightpack.md`.
//!
//! Synopsis:
//! ```text
//! nexus-weightpack pack   <src> <dst.nxwp> [--base FILE] [--tile BYTES] [--threads N] [--min-gain PCT] [--no-self-check]
//! nexus-weightpack unpack <src.nxwp> <dst> [--base FILE] [--max-output BYTES] [--threads N]
//! nexus-weightpack verify <src.nxwp> [--base FILE] [--expect-sha256 HEX] [--max-output BYTES] [--threads N]
//! nexus-weightpack range  <src.nxwp> <offset> <length> <dst> [--base FILE]
//! nexus-weightpack bench  <src> [--threads N] [--tile BYTES] [--min-gain PCT] [--repeat N]
//! ```
//! Output: one JSON object on stdout (no file contents, no absolute paths, CWE-200). Exit 0 ok, 1 failure,
//! 2 usage error.
//!
//! `--base FILE` (AR-C6): pack a fine-tune as a delta against its base model; restoring needs the same base,
//! checked by length and SHA-256 recorded in the container.
//!
//! Security controls: inputs are paths the operator typed; outputs are created with `create_new` into a
//! `.partial` sibling and renamed only after every hash check passes, and never over an existing file (CWE-73,
//! CWE-367 best effort); decoded size capped by `--max-output` (default 1 TiB, CWE-400); no shell, no network.

use nexus_weightpack::{
    pack, pack_delta, unpack, unpack_with_base, Codec, PackOptions, ReadSeek, Reader, Stats,
    DEFAULT_TILE,
};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

const DEFAULT_MAX_OUTPUT: u64 = 1 << 40;

fn usage() -> ! {
    eprintln!(
        "usage: nexus-weightpack pack|unpack|verify|range|bench ... (see docs/commands/nexus-weightpack.md)"
    );
    std::process::exit(2)
}

struct Flags {
    tile: usize,
    threads: usize,
    self_check: bool,
    max_output: u64,
    expect: Option<String>,
    repeat: usize,
    min_gain: u32,
    base: Option<PathBuf>,
    pos: Vec<String>,
}

/// Opens the `--base` file, if one was given (buffered).
fn open_base(f: &Flags) -> Result<Option<Box<dyn ReadSeek>>, String> {
    match &f.base {
        Some(p) => {
            let file = File::open(p).map_err(|e| format!("base: {e}"))?;
            Ok(Some(Box::new(BufReader::with_capacity(4 << 20, file))))
        }
        None => Ok(None),
    }
}

fn parse(args: &[String]) -> Flags {
    let mut f = Flags {
        tile: DEFAULT_TILE,
        threads: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1),
        self_check: true,
        max_output: DEFAULT_MAX_OUTPUT,
        expect: None,
        repeat: 3,
        min_gain: nexus_weightpack::rans::MIN_GAIN_PCT,
        base: None,
        pos: Vec::new(),
    };
    let mut i = 0;
    let num = |v: Option<&String>| -> u64 {
        v.and_then(|s| s.parse::<u64>().ok())
            .unwrap_or_else(|| usage())
    };
    while i < args.len() {
        match args[i].as_str() {
            "--tile" => {
                i += 1;
                f.tile = num(args.get(i)) as usize;
            }
            "--threads" => {
                i += 1;
                f.threads = (num(args.get(i)) as usize).clamp(1, 64);
            }
            "--max-output" => {
                i += 1;
                f.max_output = num(args.get(i));
            }
            "--repeat" => {
                i += 1;
                f.repeat = (num(args.get(i)) as usize).clamp(1, 20);
            }
            "--expect-sha256" => {
                i += 1;
                let v = args.get(i).cloned().unwrap_or_else(|| usage());
                // SECURITY: allow-list validation of the hex digest (CWE-20).
                if v.len() != 64 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
                    usage();
                }
                f.expect = Some(v.to_ascii_lowercase());
            }
            "--min-gain" => {
                i += 1;
                // SECURITY: range-checked (CWE-20); above 50% rANS would almost never be used.
                f.min_gain = (num(args.get(i)) as u32).min(50);
            }
            "--base" => {
                i += 1;
                f.base = Some(PathBuf::from(
                    args.get(i).cloned().unwrap_or_else(|| usage()),
                ));
            }
            "--no-self-check" => f.self_check = false,
            s if s.starts_with("--") => usage(),
            s => f.pos.push(s.to_string()),
        }
        i += 1;
    }
    f
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn file_name(p: &Path) -> String {
    // SECURITY: reports carry the file name only, never the absolute path (CWE-200).
    p.file_name()
        .map(|s| s.to_string_lossy().replace(['"', '\\'], "_"))
        .unwrap_or_default()
}

fn partial(dst: &Path) -> PathBuf {
    let mut s = dst.as_os_str().to_owned();
    s.push(".partial");
    PathBuf::from(s)
}

fn create_new(p: &Path) -> std::io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(p)
}

/// Publishes `tmp` as `dst` only if `dst` does not exist yet (no-overwrite).
fn publish(tmp: &Path, dst: &Path) -> Result<(), String> {
    if dst.exists() {
        let _ = std::fs::remove_file(tmp);
        return Err("destination already exists".into());
    }
    std::fs::rename(tmp, dst).map_err(|e| format!("publish: {e}"))
}

fn codecs_json(s: &Stats) -> String {
    let names = [
        Codec::Bytes,
        Codec::Deflate,
        Codec::Bf16,
        Codec::F16,
        Codec::F32,
        Codec::Q8_0,
        Codec::Q4_0,
        Codec::Q4K,
        Codec::Q5K,
        Codec::Q6K,
        Codec::Q4_1,
        Codec::Q5_0,
        Codec::Q5_1,
        Codec::Bf16C,
        Codec::Ref,
    ];
    let mut parts = Vec::new();
    for c in names {
        let (o, p, n) = s.per_codec[c as usize];
        if n > 0 {
            parts.push(format!(
                "\"{}\":{{\"tiles\":{n},\"original\":{o},\"packed\":{p},\"ratio\":{:.4}}}",
                c.name(),
                p as f64 / o.max(1) as f64
            ));
        }
    }
    format!("{{{}}}", parts.join(","))
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().cloned().unwrap_or_else(|| usage());
    let f = parse(&args[1..]);
    match cmd.as_str() {
        "pack" => {
            let [src, dst] = f.pos.as_slice() else {
                usage()
            };
            let (src, dst) = (Path::new(src), Path::new(dst));
            if dst.exists() {
                return Err("destination already exists".into());
            }
            let len = std::fs::metadata(src)
                .map_err(|e| format!("source: {e}"))?
                .len();
            let tmp = partial(dst);
            let out = create_new(&tmp).map_err(|e| format!("create: {e}"))?;
            let t = Instant::now();
            let opts = PackOptions {
                tile: f.tile,
                threads: f.threads,
                self_check: f.self_check,
                min_gain_pct: f.min_gain,
            };
            let input =
                BufReader::with_capacity(4 << 20, File::open(src).map_err(|e| e.to_string())?);
            let output = BufWriter::with_capacity(4 << 20, out);
            let r = match open_base(&f) {
                Ok(Some(mut b)) => pack_delta(input, len, b.as_mut(), output, &opts),
                Ok(None) => pack(input, len, output, &opts),
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
            };
            let st = match r {
                Ok(s) => s,
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e.to_string());
                }
            };
            publish(&tmp, dst)?;
            let secs = t.elapsed().as_secs_f64();
            println!(
                "{{\"op\":\"pack\",\"source\":\"{}\",\"original_bytes\":{},\"packed_bytes\":{},\"ratio\":{:.4},\"tiles\":{},\"typed_regions\":{},\"threads\":{},\"seconds\":{:.3},\"mb_per_s\":{:.1},\"codecs\":{}}}",
                file_name(src), st.original_bytes, st.packed_bytes,
                st.packed_bytes as f64 / st.original_bytes.max(1) as f64, st.tiles, st.typed_regions, f.threads,
                secs, st.original_bytes as f64 / 1e6 / secs.max(1e-9), codecs_json(&st)
            );
        }
        "unpack" | "verify" => {
            let src = Path::new(f.pos.first().unwrap_or_else(|| usage()));
            let t = Instant::now();
            let input =
                BufReader::with_capacity(4 << 20, File::open(src).map_err(|e| e.to_string())?);
            let (st, digest) = if cmd == "unpack" {
                let [_, dst] = f.pos.as_slice() else { usage() };
                let dst = Path::new(dst);
                if dst.exists() {
                    return Err("destination already exists".into());
                }
                let tmp = partial(dst);
                let out =
                    BufWriter::with_capacity(4 << 20, create_new(&tmp).map_err(|e| e.to_string())?);
                match unpack_with_base(input, out, f.max_output, f.threads, open_base(&f)?) {
                    Ok(s) => {
                        publish(&tmp, dst)?;
                        (s, None)
                    }
                    Err(e) => {
                        let _ = std::fs::remove_file(&tmp);
                        return Err(e.to_string());
                    }
                }
            } else {
                let mut sink = Sha256::new();
                struct H<'a>(&'a mut Sha256);
                impl Write for H<'_> {
                    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                        self.0.update(b);
                        Ok(b.len())
                    }
                    fn flush(&mut self) -> std::io::Result<()> {
                        Ok(())
                    }
                }
                let s =
                    unpack_with_base(input, H(&mut sink), f.max_output, f.threads, open_base(&f)?)
                        .map_err(|e| e.to_string())?;
                (s, Some(hex(&sink.finalize())))
            };
            if let (Some(want), Some(got)) = (&f.expect, &digest) {
                if want != got {
                    return Err("restored SHA-256 differs from --expect-sha256".into());
                }
            }
            let secs = t.elapsed().as_secs_f64();
            println!(
                "{{\"op\":\"{cmd}\",\"source\":\"{}\",\"original_bytes\":{},\"packed_bytes\":{},\"tiles\":{},\"all_tile_hashes_ok\":true,\"whole_sha256_ok\":true,\"restored_sha256\":{},\"threads\":{},\"seconds\":{:.3},\"mb_per_s\":{:.1}}}",
                file_name(src), st.original_bytes, st.packed_bytes, st.tiles,
                digest.map(|d| format!("\"{d}\"")).unwrap_or_else(|| "null".into()), f.threads, secs,
                st.original_bytes as f64 / 1e6 / secs.max(1e-9)
            );
        }
        "range" => {
            let [src, off, len, dst] = f.pos.as_slice() else {
                usage()
            };
            let off: u64 = off.parse().map_err(|_| "offset must be a number")?;
            let len: usize = len.parse().map_err(|_| "length must be a number")?;
            let dst = Path::new(dst);
            let mut r = Reader::open(File::open(src).map_err(|e| e.to_string())?, f.max_output)
                .map_err(|e| e.to_string())?;
            if let Some(b) = open_base(&f)? {
                r.attach_base(b).map_err(|e| e.to_string())?;
            }
            let t = Instant::now();
            let bytes = r.read_range(off, len).map_err(|e| e.to_string())?;
            let mut o = create_new(dst).map_err(|e| format!("create: {e}"))?;
            o.write_all(&bytes).map_err(|e| e.to_string())?;
            println!(
                "{{\"op\":\"range\",\"offset\":{off},\"length\":{len},\"sha256\":\"{}\",\"seconds\":{:.4}}}",
                hex(&Sha256::digest(&bytes)),
                t.elapsed().as_secs_f64()
            );
        }
        "bench" => {
            // In-memory pack + unpack timing so disk speed does not enter D (decode throughput), plus a
            // byte-exact comparison. The source is read once into RAM (operator-chosen file; capped at 32 GiB).
            let src = Path::new(f.pos.first().unwrap_or_else(|| usage()));
            let data = {
                let len = std::fs::metadata(src).map_err(|e| e.to_string())?.len();
                if len > 32 << 30 {
                    return Err("bench reads the file into memory; 32 GiB maximum".into());
                }
                std::fs::read(src).map_err(|e| e.to_string())?
            };
            let src_sha = hex(&Sha256::digest(&data));
            let opts = PackOptions {
                tile: f.tile,
                threads: f.threads,
                self_check: false,
                min_gain_pct: f.min_gain,
            };
            let (mut enc_s, mut dec_s) = (Vec::new(), Vec::new());
            let mut packed = Vec::new();
            let mut st = Stats::default();
            for _ in 0..f.repeat {
                packed.clear();
                let t = Instant::now();
                st = pack(
                    std::io::Cursor::new(&data),
                    data.len() as u64,
                    &mut packed,
                    &opts,
                )
                .map_err(|e| e.to_string())?;
                enc_s.push(t.elapsed().as_secs_f64());
                let mut back = Vec::with_capacity(data.len());
                let t = Instant::now();
                unpack(
                    std::io::Cursor::new(&packed),
                    &mut back,
                    u64::MAX,
                    f.threads,
                )
                .map_err(|e| e.to_string())?;
                dec_s.push(t.elapsed().as_secs_f64());
                if back != data {
                    return Err("bench: restored bytes differ".into());
                }
            }
            let med = |v: &mut Vec<f64>| {
                v.sort_by(|a, b| a.total_cmp(b));
                v[v.len() / 2]
            };
            let (e, d) = (med(&mut enc_s), med(&mut dec_s));
            let mb = data.len() as f64 / 1e6;
            println!(
                "{{\"op\":\"bench\",\"min_gain_pct\":{},\"source\":\"{}\",\"source_sha256\":\"{src_sha}\",\"original_bytes\":{},\"packed_bytes\":{},\"ratio\":{:.4},\"saved_pct\":{:.2},\"tiles\":{},\"typed_regions\":{},\"threads\":{},\"repeat\":{},\"byte_exact\":true,\"encode_median_s\":{:.3},\"decode_median_s\":{:.3},\"encode_mb_s\":{:.1},\"decode_mb_s\":{:.1},\"codecs\":{}}}",
                f.min_gain, file_name(src), data.len(), packed.len(), packed.len() as f64 / data.len() as f64,
                100.0 * (1.0 - packed.len() as f64 / data.len() as f64), st.tiles, st.typed_regions,
                f.threads, f.repeat, e, d, mb / e, mb / d, codecs_json(&st)
            );
        }
        _ => usage(),
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("nexus-weightpack: {e}");
        std::process::exit(1);
    }
}
