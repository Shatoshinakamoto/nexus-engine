// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_world_dwarf.rs
// @security NIST SP 800-53 SI-10, NIST SSDF PW.5, CWE-20 / CWE-125 / CWE-190 / CWE-400 / CWE-409
// Purpose: Fourth Model Mode Domain XII topic 6 ("2D virtual ANSI PTY grid & ELF / DWARF / PCAP
//          binary dissector", thread "Build fourth-mode world state and software agents",
//          2026-12-08). OPT-IN. Reads ELF64 little-endian section headers, function symbols and
//          the DWARF `.debug_line` program (versions 2-5, including the v5 entry formats and
//          `.debug_line_str` / `.debug_str` strings, and zlib-compressed debug sections), so an
//          agent can map a crash address to file:line without running external tools.
//          Also a tiny deterministic writer (ELF64 + DWARF v4 line program) used as a fixture.
// Inputs:  untrusted binary bytes.
// Outputs: sections, symbols, line rows, address -> (file, line) lookups.
// Security controls:
//   - CWE-125: every read goes through a bounds-checked cursor; offsets are checked before use.
//   - CWE-190: arithmetic on offsets uses checked / saturating forms.
//   - CWE-400 / CWE-409: inputs <= 512 MiB, <= 65,536 sections, <= 1,000,000 line rows,
//     <= 4,096 files per unit; compressed sections inflate to at most 256 MiB.
// Dependencies: miniz_oxide (zlib, already in nexus-runtime). No new crates.
// =============================================================================

use crate::error::{Result, RuntimeError};
use serde::{Deserialize, Serialize};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

const MAX_ROWS: usize = 1_000_000;

/// Bounds-checked little-endian reader.
struct Cur<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Cur<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, p: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let e = self
            .p
            .checked_add(n)
            .filter(|e| *e <= self.b.len())
            .ok_or_else(|| bad("dwarf: read past end"))?;
        let s = &self.b[self.p..e];
        self.p = e;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Result<u32> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn u64(&mut self) -> Result<u64> {
        let s = self.take(8)?;
        Ok(u64::from_le_bytes(
            s.try_into().map_err(|_| bad("dwarf: u64"))?,
        ))
    }
    fn uleb(&mut self) -> Result<u64> {
        let mut v = 0u64;
        for shift in (0..70).step_by(7) {
            let b = self.u8()?;
            if shift < 64 {
                v |= ((b & 0x7f) as u64) << shift;
            }
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(bad("dwarf: LEB128 too long"))
    }
    fn sleb(&mut self) -> Result<i64> {
        let mut v = 0i64;
        let mut shift = 0;
        loop {
            let b = self.u8()?;
            if shift < 64 {
                v |= ((b & 0x7f) as i64) << shift;
            }
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && b & 0x40 != 0 {
                    v |= -1i64 << shift;
                }
                return Ok(v);
            }
            if shift > 70 {
                return Err(bad("dwarf: LEB128 too long"));
            }
        }
    }
    fn cstr(&mut self) -> Result<String> {
        let rest = &self.b[self.p.min(self.b.len())..];
        let n = rest
            .iter()
            .position(|c| *c == 0)
            .ok_or_else(|| bad("dwarf: unterminated string"))?;
        let s = String::from_utf8_lossy(&rest[..n])
            .chars()
            .take(4096)
            .collect();
        self.p += n + 1;
        Ok(s)
    }
}

fn cstr_at(b: &[u8], off: usize) -> Result<String> {
    let rest = b
        .get(off..)
        .ok_or_else(|| bad("dwarf: string offset out of range"))?;
    let n = rest
        .iter()
        .position(|c| *c == 0)
        .ok_or_else(|| bad("dwarf: unterminated string"))?;
    Ok(String::from_utf8_lossy(&rest[..n])
        .chars()
        .take(4096)
        .collect())
}

/// One ELF section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfSection {
    pub name: String,
    pub kind: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
}

/// A function symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfFunc {
    pub name: String,
    pub addr: u64,
    pub size: u64,
}

/// One row of the DWARF line table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineRow {
    pub addr: u64,
    pub file: String,
    pub line: u64,
    pub column: u64,
    pub is_stmt: bool,
    pub end_sequence: bool,
}

/// What the dissector found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfDwarf {
    pub machine: u16,
    pub sections: Vec<ElfSection>,
    pub functions: Vec<ElfFunc>,
    pub lines: Vec<LineRow>,
}

impl ElfDwarf {
    /// file:line for an address: the last non-end row at or below `addr` inside its sequence.
    pub fn addr_to_line(&self, addr: u64) -> Option<(String, u64)> {
        let mut best: Option<&LineRow> = None;
        for w in self.lines.windows(2) {
            let (a, b) = (&w[0], &w[1]);
            if !a.end_sequence
                && a.addr <= addr
                && addr < b.addr
                && best.map(|x| a.addr >= x.addr).unwrap_or(true)
            {
                best = Some(a);
            }
        }
        best.map(|r| (r.file.clone(), r.line))
    }
    /// The function symbol covering an address.
    pub fn addr_to_function(&self, addr: u64) -> Option<&str> {
        self.functions
            .iter()
            .find(|f| f.addr <= addr && addr < f.addr.saturating_add(f.size.max(1)))
            .map(|f| f.name.as_str())
    }
}

fn section_data(elf: &[u8], s: &ElfSection) -> Result<Vec<u8>> {
    if s.kind == 8 {
        return Ok(Vec::new()); // SHT_NOBITS
    }
    let start = usize::try_from(s.offset).map_err(|_| bad("elf: offset"))?;
    let len = usize::try_from(s.size).map_err(|_| bad("elf: size"))?;
    let raw = elf
        .get(start..start.checked_add(len).ok_or_else(|| bad("elf: overflow"))?)
        .ok_or_else(|| bad("elf: section outside the file"))?;
    if s.flags & 0x800 != 0 {
        // SHF_COMPRESSED: Elf64_Chdr { ch_type u32, reserved u32, ch_size u64, ch_addralign u64 }
        let mut c = Cur::new(raw);
        let (ty, _, size) = (c.u32()?, c.u32()?, c.u64()?);
        let _align = c.u64()?;
        if ty != 1 {
            return Err(bad("elf: unsupported section compression"));
        }
        let cap = (size as usize).min(256 * 1024 * 1024);
        let out = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&raw[24..], cap)
            .map_err(|_| bad("elf: compressed section inflate failed or too large"))?;
        return Ok(out);
    }
    Ok(raw.to_vec())
}

/// Parses an ELF64 little-endian file: sections, function symbols and the DWARF line table.
///
/// # Errors
/// Not ELF64-LE, malformed headers, or a malformed `.debug_line`.
pub fn dissect_elf_dwarf(elf: &[u8]) -> Result<ElfDwarf> {
    if elf.len() > 512 * 1024 * 1024 {
        return Err(bad("elf: larger than 512 MiB"));
    }
    if elf.len() < 64 || &elf[..4] != b"\x7fELF" || elf[4] != 2 || elf[5] != 1 {
        return Err(bad("elf: only ELF64 little-endian is read"));
    }
    let mut h = Cur::new(elf);
    h.p = 0x12;
    let machine = h.u16()?;
    h.p = 0x28;
    let shoff = h.u64()? as usize;
    h.p = 0x3A;
    let (shentsize, shnum, shstrndx) = (h.u16()? as usize, h.u16()? as usize, h.u16()? as usize);
    if shentsize != 64 || shnum > 65_536 || shstrndx >= shnum.max(1) {
        return Err(bad("elf: section header table"));
    }
    let mut raw = Vec::with_capacity(shnum);
    for i in 0..shnum {
        let off = shoff
            .checked_add(i * 64)
            .ok_or_else(|| bad("elf: overflow"))?;
        let mut c = Cur::new(
            elf.get(off..off + 64)
                .ok_or_else(|| bad("elf: section header outside the file"))?,
        );
        let name = c.u32()?;
        let kind = c.u32()?;
        let flags = c.u64()?;
        let addr = c.u64()?;
        let offset = c.u64()?;
        let size = c.u64()?;
        raw.push((
            name,
            ElfSection {
                name: String::new(),
                kind,
                flags,
                addr,
                offset,
                size,
            },
        ));
    }
    let shstr = section_data(elf, &raw[shstrndx].1)?;
    let mut sections = Vec::with_capacity(shnum);
    for (n, mut s) in raw {
        s.name = cstr_at(&shstr, n as usize).unwrap_or_default();
        sections.push(s);
    }
    let find = |n: &str| sections.iter().find(|s| s.name == n);
    let get = |n: &str| -> Result<Vec<u8>> {
        find(n)
            .map(|s| section_data(elf, s))
            .unwrap_or(Ok(Vec::new()))
    };
    // Function symbols from .symtab (falls back to .dynsym).
    let mut functions = Vec::new();
    for (tab, strs) in [(".symtab", ".strtab"), (".dynsym", ".dynstr")] {
        let (st, ss) = (get(tab)?, get(strs)?);
        for ent in st.as_chunks::<24>().0.iter().take(1_000_000) {
            let mut c = Cur::new(ent);
            let name = c.u32()? as usize;
            let info = c.u8()?;
            let _other = c.u8()?;
            let _shndx = c.u16()?;
            let value = c.u64()?;
            let size = c.u64()?;
            if info & 0xf == 2 && value != 0 {
                functions.push(ElfFunc {
                    name: cstr_at(&ss, name).unwrap_or_default(),
                    addr: value,
                    size,
                });
            }
        }
        if !functions.is_empty() {
            break;
        }
    }
    functions.sort_by_key(|f| f.addr);
    let line = get(".debug_line")?;
    let line_str = get(".debug_line_str")?;
    let dstr = get(".debug_str")?;
    let lines = if line.is_empty() {
        Vec::new()
    } else {
        parse_debug_line(&line, &line_str, &dstr)?
    };
    Ok(ElfDwarf {
        machine,
        sections,
        functions,
        lines,
    })
}

fn read_form(
    c: &mut Cur,
    form: u64,
    off64: bool,
    line_str: &[u8],
    dstr: &[u8],
) -> Result<(Option<String>, Option<u64>)> {
    Ok(match form {
        0x08 => (Some(c.cstr()?), None),
        0x1f => {
            let o = if off64 { c.u64()? } else { c.u32()? as u64 };
            (Some(cstr_at(line_str, o as usize)?), None)
        }
        0x0e => {
            let o = if off64 { c.u64()? } else { c.u32()? as u64 };
            (Some(cstr_at(dstr, o as usize)?), None)
        }
        0x0f => (None, Some(c.uleb()?)),
        0x0b => (None, Some(c.u8()? as u64)),
        0x05 => (None, Some(c.u16()? as u64)),
        0x06 => (None, Some(c.u32()? as u64)),
        0x07 => (None, Some(c.u64()?)),
        0x1e => {
            c.take(16)?;
            (None, None)
        }
        0x09 => {
            let n = c.uleb()? as usize;
            c.take(n)?;
            (None, None)
        }
        _ => return Err(bad("dwarf: unsupported form in line header")),
    })
}

/// Parses every line-number program unit in `.debug_line`.
pub fn parse_debug_line(sec: &[u8], line_str: &[u8], dstr: &[u8]) -> Result<Vec<LineRow>> {
    let mut rows = Vec::new();
    let mut c = Cur::new(sec);
    while c.p < sec.len() {
        let mut len = c.u32()? as u64;
        let off64 = len == 0xffff_ffff;
        if off64 {
            len = c.u64()?;
        }
        let unit_start = c.p;
        let unit_end = unit_start
            .checked_add(usize::try_from(len).map_err(|_| bad("dwarf: unit length"))?)
            .filter(|e| *e <= sec.len())
            .ok_or_else(|| bad("dwarf: unit past the section"))?;
        let version = c.u16()?;
        if !(2..=5).contains(&version) {
            return Err(bad("dwarf: unsupported line table version"));
        }
        let mut addr_size = 8u8;
        if version >= 5 {
            addr_size = c.u8()?;
            let _seg = c.u8()?;
        }
        let hlen = if off64 { c.u64()? } else { c.u32()? as u64 };
        let prog_start =
            c.p.checked_add(hlen as usize)
                .filter(|p| *p <= unit_end)
                .ok_or_else(|| bad("dwarf: header length"))?;
        let min_inst = c.u8()? as u64;
        if version >= 4 {
            let _max_ops = c.u8()?;
        }
        let default_is_stmt = c.u8()? != 0;
        let line_base = c.u8()? as i8 as i64;
        let line_range = c.u8()? as u64;
        let opcode_base = c.u8()?;
        if line_range == 0 || opcode_base == 0 {
            return Err(bad("dwarf: bad line_range / opcode_base"));
        }
        let std_lens: Vec<u8> = c.take(opcode_base as usize - 1)?.to_vec();
        let mut dirs: Vec<String> = Vec::new();
        let mut files: Vec<(String, u64)> = Vec::new();
        if version >= 5 {
            let fmt_count = c.u8()?;
            let fmts: Vec<(u64, u64)> = (0..fmt_count)
                .map(|_| Ok((c.uleb()?, c.uleb()?)))
                .collect::<Result<_>>()?;
            let n = c.uleb()?;
            if n > 4096 {
                return Err(bad("dwarf: too many directories"));
            }
            for _ in 0..n {
                let mut path = String::new();
                for (ct, form) in &fmts {
                    let (s, _) = read_form(&mut c, *form, off64, line_str, dstr)?;
                    if *ct == 1 {
                        path = s.unwrap_or_default();
                    }
                }
                dirs.push(path);
            }
            let fmt_count = c.u8()?;
            let fmts: Vec<(u64, u64)> = (0..fmt_count)
                .map(|_| Ok((c.uleb()?, c.uleb()?)))
                .collect::<Result<_>>()?;
            let n = c.uleb()?;
            if n > 4096 {
                return Err(bad("dwarf: too many files"));
            }
            for _ in 0..n {
                let (mut path, mut dir) = (String::new(), 0u64);
                for (ct, form) in &fmts {
                    let (s, v) = read_form(&mut c, *form, off64, line_str, dstr)?;
                    match ct {
                        1 => path = s.unwrap_or_default(),
                        2 => dir = v.unwrap_or(0),
                        _ => {}
                    }
                }
                files.push((path, dir));
            }
        } else {
            dirs.push(String::new()); // index 0 = compilation directory
            loop {
                let d = c.cstr()?;
                if d.is_empty() {
                    break;
                }
                dirs.push(d);
                if dirs.len() > 4096 {
                    return Err(bad("dwarf: too many directories"));
                }
            }
            files.push((String::new(), 0)); // v2-4 file numbers are 1-based
            loop {
                let f = c.cstr()?;
                if f.is_empty() {
                    break;
                }
                let dir = c.uleb()?;
                let _mtime = c.uleb()?;
                let _len = c.uleb()?;
                files.push((f, dir));
                if files.len() > 4096 {
                    return Err(bad("dwarf: too many files"));
                }
            }
        }
        let name_of = |i: u64| -> String {
            files
                .get(i as usize)
                .map(|(f, d)| {
                    if f.starts_with('/')
                        || dirs.get(*d as usize).map(|x| x.is_empty()).unwrap_or(true)
                    {
                        f.clone()
                    } else {
                        format!("{}/{}", dirs[*d as usize], f)
                    }
                })
                .unwrap_or_else(|| format!("<file {i}>"))
        };
        c.p = prog_start;
        let fresh = || {
            (
                0u64,
                if version >= 5 { 0u64 } else { 1u64 },
                1u64,
                0u64,
                default_is_stmt,
            )
        };
        let (mut addr, mut file, mut line, mut col, mut is_stmt) = fresh();
        while c.p < unit_end {
            let op = c.u8()?;
            let mut emit = false;
            let mut end = false;
            if op >= opcode_base {
                let adj = (op - opcode_base) as u64;
                addr = addr.wrapping_add((adj / line_range) * min_inst);
                line = (line as i64 + line_base + (adj % line_range) as i64).max(0) as u64;
                emit = true;
            } else if op == 0 {
                let n = c.uleb()? as usize;
                let body = c.take(n)?;
                let mut e = Cur::new(body);
                match e.u8().unwrap_or(0) {
                    1 => {
                        emit = true;
                        end = true;
                    }
                    2 => {
                        addr = match addr_size {
                            4 => e.u32()? as u64,
                            _ => e.u64()?,
                        }
                    }
                    _ => {}
                }
            } else {
                match op {
                    1 => emit = true,
                    2 => addr = addr.wrapping_add(c.uleb()?.wrapping_mul(min_inst)),
                    3 => line = (line as i64).saturating_add(c.sleb()?).max(0) as u64,
                    4 => file = c.uleb()?,
                    5 => col = c.uleb()?,
                    6 => is_stmt = !is_stmt,
                    7 | 10 | 11 => {}
                    8 => {
                        addr =
                            addr.wrapping_add(((255 - opcode_base) as u64 / line_range) * min_inst)
                    }
                    9 => addr = addr.wrapping_add(c.u16()? as u64),
                    _ => {
                        for _ in 0..std_lens.get(op as usize - 1).copied().unwrap_or(0) {
                            c.uleb()?;
                        }
                    }
                }
            }
            if emit {
                rows.push(LineRow {
                    addr,
                    file: name_of(file),
                    line,
                    column: col,
                    is_stmt,
                    end_sequence: end,
                });
                if rows.len() > MAX_ROWS {
                    return Err(bad("dwarf: too many line rows"));
                }
            }
            if end {
                (addr, file, line, col, is_stmt) = fresh();
            }
        }
        c.p = unit_end;
    }
    Ok(rows)
}

/// Writes a minimal ELF64 (x86-64, no program headers) holding one DWARF v4 `.debug_line`
/// unit for `file` with rows `(addr, line)` and a `.symtab` with one function covering them.
/// Deterministic; used as a fixture.
pub fn write_elf_with_lines(file: &str, func: &str, rows: &[(u64, u64)]) -> Result<Vec<u8>> {
    if rows.is_empty()
        || rows.len() > 10_000
        || file.is_empty()
        || file.len() > 255
        || func.len() > 255
        || rows.windows(2).any(|w| w[1].0 <= w[0].0)
    {
        return Err(bad(
            "elf writer: rows must be 1..10000 increasing addresses",
        ));
    }
    // Line program.
    let mut prog = Vec::new();
    prog.extend_from_slice(&[0, 9, 2]);
    prog.extend_from_slice(&rows[0].0.to_le_bytes());
    let mut line = 1i64;
    let mut addr = rows[0].0;
    for (a, l) in rows {
        if *a > addr {
            prog.push(2);
            uleb(&mut prog, a - addr);
            addr = *a;
        }
        let dl = *l as i64 - line;
        if dl != 0 {
            prog.push(3);
            sleb(&mut prog, dl);
            line = *l as i64;
        }
        prog.push(1);
    }
    prog.push(2);
    uleb(&mut prog, 4);
    prog.extend_from_slice(&[0, 1, 1]);
    let mut hdr = vec![1u8, 1, 1, (-5i8) as u8, 14, 13];
    hdr.extend_from_slice(&[0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1]);
    hdr.push(0); // no include dirs
    hdr.extend_from_slice(file.as_bytes());
    hdr.extend_from_slice(&[0, 0, 0, 0, 0]);
    let mut unit = Vec::new();
    unit.extend_from_slice(&4u16.to_le_bytes());
    unit.extend_from_slice(&(hdr.len() as u32).to_le_bytes());
    unit.extend_from_slice(&hdr);
    unit.extend_from_slice(&prog);
    let mut dl = (unit.len() as u32).to_le_bytes().to_vec();
    dl.extend_from_slice(&unit);
    // .strtab + .symtab (null symbol + one FUNC).
    let mut strtab = vec![0u8];
    strtab.extend_from_slice(func.as_bytes());
    strtab.push(0);
    let mut symtab = vec![0u8; 24];
    symtab.extend_from_slice(&1u32.to_le_bytes());
    symtab.push(0x12); // GLOBAL FUNC
    symtab.push(0);
    symtab.extend_from_slice(&1u16.to_le_bytes());
    symtab.extend_from_slice(&rows[0].0.to_le_bytes());
    symtab.extend_from_slice(&(addr + 4 - rows[0].0).to_le_bytes());
    let names = b"\0.debug_line\0.shstrtab\0.symtab\0.strtab\0";
    let (n_dl, n_sh, n_sym, n_str) = (1u32, 13u32, 23u32, 31u32);
    let mut out = vec![0u8; 64];
    let place = |data: &[u8], out: &mut Vec<u8>| -> u64 {
        while !out.len().is_multiple_of(8) {
            out.push(0);
        }
        let o = out.len() as u64;
        out.extend_from_slice(data);
        o
    };
    let o_dl = place(&dl, &mut out);
    let o_sh = place(names, &mut out);
    let o_sym = place(&symtab, &mut out);
    let o_str = place(&strtab, &mut out);
    while !out.len().is_multiple_of(8) {
        out.push(0);
    }
    let shoff = out.len() as u64;
    let sh =
        |name: u32, kind: u32, off: u64, size: u64, link: u32, entsize: u64, out: &mut Vec<u8>| {
            out.extend_from_slice(&name.to_le_bytes());
            out.extend_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
            out.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&link.to_le_bytes());
            out.extend_from_slice(&if kind == 2 { 1u32 } else { 0 }.to_le_bytes());
            out.extend_from_slice(&1u64.to_le_bytes());
            out.extend_from_slice(&entsize.to_le_bytes());
        };
    sh(0, 0, 0, 0, 0, 0, &mut out);
    sh(n_dl, 1, o_dl, dl.len() as u64, 0, 0, &mut out);
    sh(n_sh, 3, o_sh, names.len() as u64, 0, 0, &mut out);
    sh(n_sym, 2, o_sym, symtab.len() as u64, 4, 24, &mut out);
    sh(n_str, 3, o_str, strtab.len() as u64, 0, 0, &mut out);
    // ELF header.
    out[..16].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    out[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86-64
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[0x28..0x30].copy_from_slice(&shoff.to_le_bytes());
    out[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
    out[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes());
    out[0x3C..0x3E].copy_from_slice(&5u16.to_le_bytes());
    out[0x3E..0x40].copy_from_slice(&2u16.to_le_bytes());
    Ok(out)
}

fn uleb(v: &mut Vec<u8>, mut x: u64) {
    loop {
        let b = (x & 0x7f) as u8;
        x >>= 7;
        if x == 0 {
            v.push(b);
            return;
        }
        v.push(b | 0x80);
    }
}

fn sleb(v: &mut Vec<u8>, mut x: i64) {
    loop {
        let b = (x & 0x7f) as u8;
        x >>= 7;
        let done = (x == 0 && b & 0x40 == 0) || (x == -1 && b & 0x40 != 0);
        v.push(if done { b } else { b | 0x80 });
        if done {
            return;
        }
    }
}
