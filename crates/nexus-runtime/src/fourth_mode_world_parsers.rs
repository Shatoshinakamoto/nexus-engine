// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_world_parsers.rs
// @security NIST SP 800-53 SI-10 / SI-7 / SC-4 / AU-10, NIST SSDF PW.5, OWASP ASVS L2 V5.1 / V5.5,
//           CWE-20 / CWE-125 / CWE-190 / CWE-400 / CWE-611 / CWE-674 / CWE-776
// Purpose: Fourth Model Mode Domain XII structured "concept mappers" for non-text artifacts
//          (thread "Build fourth-mode world state and software agents", 2026-12-07). OPT-IN:
//          nothing in the default runtime path calls this module. Unit-scale builds of:
//            CAP-453 typed media-generator broker (validated specs, registered workers,
//                    SHA-256 content-addressed provenance artifacts)
//            CAP-454 cross-modal entity binding (UI element -> source file line)
//            CAP-458 PCAP dissector (pcap LE/BE, Ethernet, IPv4/IPv6, TCP/UDP, flows, TLS SNI)
//            CAP-459 folded-stack flamegraph summarizer (self / inclusive, top-k hot paths)
//            CAP-464 3D mesh mapper (OBJ, ASCII + binary STL, glTF JSON, URDF joints, octree)
//            CAP-474 geospatial co-processor (haversine, bbox, point-in-polygon, STR R-tree)
//            CAP-475 spreadsheet formula DAG (parser, cycle detection, evaluation, perturbation)
//            CAP-476 FASTA / SMILES byte codec (validated records, lossless 2-bit packing,
//                    entropy-driven patch boundaries, SMILES ring/branch balance)
// Inputs:  raw artifact bytes and text (UNTRUSTED).
// Outputs: typed summaries ("concept maps") and computed values.
// Security controls:
//   - CWE-125 / CWE-190: every binary read goes through bounds-checked readers; lengths use
//     checked arithmetic; record counts and sizes are capped.
//   - CWE-611 / CWE-776: URDF parsing refuses DOCTYPE and ENTITY declarations (no XXE, no
//     billion-laughs) and never resolves external references.
//   - CWE-674: formula parsing is recursive descent with a depth cap of 64.
//   - CWE-400: all collections are capped; no input can allocate unbounded memory.
// Dependencies: sha2/hex, serde/serde_json (glTF is JSON). No new crates.
// =============================================================================

use crate::error::{Result, RuntimeError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

/// Bounds-checked little/big-endian reader over untrusted bytes (CWE-125).
struct Rd<'a> {
    b: &'a [u8],
    be: bool,
}

impl<'a> Rd<'a> {
    fn slice(&self, at: usize, n: usize) -> Result<&'a [u8]> {
        let end = at.checked_add(n).ok_or_else(|| bad("read: overflow"))?;
        self.b
            .get(at..end)
            .ok_or_else(|| bad("read: truncated input"))
    }
    fn u16(&self, at: usize) -> Result<u16> {
        let s = self.slice(at, 2)?;
        Ok(if self.be {
            u16::from_be_bytes([s[0], s[1]])
        } else {
            u16::from_le_bytes([s[0], s[1]])
        })
    }
    fn u32(&self, at: usize) -> Result<u32> {
        let s = self.slice(at, 4)?;
        let a = [s[0], s[1], s[2], s[3]];
        Ok(if self.be {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        })
    }
}

// =============================================================================
// CAP-458 PCAP dissector
// =============================================================================

/// One decoded packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketSummary {
    pub index: usize,
    pub ts_ns: u64,
    pub src: String,
    pub dst: String,
    /// "tcp", "udp", "icmp", or "ip-<n>".
    pub proto: String,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub payload_len: usize,
    /// Byte range of the transport payload inside the capture (zero-copy pointer).
    pub payload_offset: usize,
    pub tls_sni: Option<String>,
}

/// A 5-tuple flow, direction-normalized (lower endpoint first).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FlowKey {
    pub a: String,
    pub b: String,
    pub proto: String,
}

/// The concept map of a capture.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PcapMap {
    pub link_type: u32,
    pub packets: Vec<PacketSummary>,
    pub flows: BTreeMap<String, (usize, usize)>,
    pub sni_hosts: BTreeSet<String>,
    pub skipped: usize,
}

fn ip_text(b: &[u8]) -> String {
    if b.len() == 4 {
        format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
    } else {
        let mut a = [0u8; 16];
        a.copy_from_slice(&b[..16]);
        std::net::Ipv6Addr::from(a).to_string()
    }
}

/// Extracts the SNI host name from a TLS ClientHello record, if this payload starts one.
/// Every length field is bounds-checked (CWE-125); host names are limited to 253 bytes of
/// `[A-Za-z0-9.-]` (anything else is ignored).
pub fn tls_client_hello_sni(p: &[u8]) -> Option<String> {
    let r = Rd { b: p, be: true };
    if *p.first()? != 0x16 || *p.get(5)? != 0x01 {
        return None; // not handshake / not ClientHello
    }
    let mut at = 5 + 4 + 2 + 32; // record hdr, hs hdr, version, random
    let sid = *p.get(at)? as usize;
    at += 1 + sid;
    let cs = r.u16(at).ok()? as usize;
    at += 2 + cs;
    let cm = *p.get(at)? as usize;
    at += 1 + cm;
    let ext_len = r.u16(at).ok()? as usize;
    at += 2;
    let end = at.checked_add(ext_len)?.min(p.len());
    while at + 4 <= end {
        let ty = r.u16(at).ok()?;
        let len = r.u16(at + 2).ok()? as usize;
        let body = r.slice(at + 4, len).ok()?;
        if ty == 0 {
            // server_name: list len u16, type u8 (0 = host), name len u16, name
            let br = Rd { b: body, be: true };
            let nlen = br.u16(3).ok()? as usize;
            let name = br.slice(5, nlen).ok()?;
            if nlen <= 253
                && name
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || *c == b'.' || *c == b'-')
            {
                return Some(String::from_utf8_lossy(name).into_owned());
            }
            return None;
        }
        at += 4 + len;
    }
    None
}

/// Dissects a classic libpcap capture (magic a1b2c3d4 / a1b23c4d, either byte order) with
/// Ethernet (link type 1) frames carrying IPv4 or IPv6 and TCP / UDP.
///
/// # Errors
/// Bad magic or a truncated global header. Truncated or malformed packets are counted in
/// `skipped`, never read past.
///
/// # Security
/// Capture files are UNTRUSTED: 256 MiB and 1,000,000-packet caps (CWE-400), every field
/// read through a bounds-checked reader (CWE-125), `incl_len` capped at 262,144 bytes.
pub fn dissect_pcap(bytes: &[u8]) -> Result<PcapMap> {
    if bytes.len() > 256 * 1024 * 1024 {
        return Err(bad("pcap: capture larger than 256 MiB"));
    }
    let magic = bytes.get(0..4).ok_or_else(|| bad("pcap: too short"))?;
    let (be, nanos) = match magic {
        [0xd4, 0xc3, 0xb2, 0xa1] => (false, false),
        [0xa1, 0xb2, 0xc3, 0xd4] => (true, false),
        [0x4d, 0x3c, 0xb2, 0xa1] => (false, true),
        [0xa1, 0xb2, 0x3c, 0x4d] => (true, true),
        _ => return Err(bad("pcap: unknown magic")),
    };
    let r = Rd { b: bytes, be };
    let link_type = r.u32(20)?;
    let mut map = PcapMap {
        link_type,
        packets: Vec::new(),
        flows: BTreeMap::new(),
        sni_hosts: BTreeSet::new(),
        skipped: 0,
    };
    let mut at = 24usize;
    while at + 16 <= bytes.len() {
        if map.packets.len() + map.skipped >= 1_000_000 {
            return Err(bad("pcap: too many packets"));
        }
        let sec = r.u32(at)? as u64;
        let frac = r.u32(at + 4)? as u64;
        let incl = r.u32(at + 8)? as usize;
        if incl > 262_144 {
            return Err(bad("pcap: record larger than snaplen cap"));
        }
        let data_at = at + 16;
        let Ok(data) = r.slice(data_at, incl) else {
            map.skipped += 1;
            break;
        };
        at = data_at + incl;
        let ts_ns = sec * 1_000_000_000 + if nanos { frac } else { frac * 1000 };
        let idx = map.packets.len() + map.skipped;
        match (link_type, decode_ethernet(data, data_at)) {
            (1, Some(mut p)) => {
                p.index = idx;
                p.ts_ns = ts_ns;
                if let Some(h) = &p.tls_sni {
                    map.sni_hosts.insert(h.clone());
                }
                let ea = format!("{}:{}", p.src, p.src_port.unwrap_or(0));
                let eb = format!("{}:{}", p.dst, p.dst_port.unwrap_or(0));
                let (a, b) = if ea <= eb { (ea, eb) } else { (eb, ea) };
                let e = map
                    .flows
                    .entry(format!("{} {} <-> {}", p.proto, a, b))
                    .or_insert((0, 0));
                e.0 += 1;
                e.1 += p.payload_len;
                map.packets.push(p);
            }
            _ => map.skipped += 1,
        }
    }
    Ok(map)
}

fn decode_ethernet(f: &[u8], base: usize) -> Option<PacketSummary> {
    let r = Rd { b: f, be: true };
    let mut ethertype = r.u16(12).ok()?;
    let mut l3 = 14usize;
    if ethertype == 0x8100 {
        ethertype = r.u16(16).ok()?; // one 802.1Q tag
        l3 = 18;
    }
    let (src, dst, proto, l4) = match ethertype {
        0x0800 => {
            let vihl = *f.get(l3)?;
            if vihl >> 4 != 4 {
                return None;
            }
            let ihl = (vihl & 0x0f) as usize * 4;
            if ihl < 20 {
                return None;
            }
            (
                ip_text(r.slice(l3 + 12, 4).ok()?),
                ip_text(r.slice(l3 + 16, 4).ok()?),
                *f.get(l3 + 9)?,
                l3 + ihl,
            )
        }
        0x86DD => (
            ip_text(r.slice(l3 + 8, 16).ok()?),
            ip_text(r.slice(l3 + 24, 16).ok()?),
            *f.get(l3 + 6)?,
            l3 + 40,
        ),
        _ => return None,
    };
    let (proto_s, sp, dp, payload_at) = match proto {
        6 => {
            let off = (*f.get(l4 + 12)? >> 4) as usize * 4;
            if off < 20 {
                return None;
            }
            (
                "tcp".to_string(),
                r.u16(l4).ok(),
                r.u16(l4 + 2).ok(),
                l4 + off,
            )
        }
        17 => (
            "udp".to_string(),
            r.u16(l4).ok(),
            r.u16(l4 + 2).ok(),
            l4 + 8,
        ),
        1 | 58 => ("icmp".to_string(), None, None, l4),
        n => (format!("ip-{n}"), None, None, l4),
    };
    let payload = f.get(payload_at..).unwrap_or(&[]);
    Some(PacketSummary {
        index: 0,
        ts_ns: 0,
        src,
        dst,
        tls_sni: if proto == 6 {
            tls_client_hello_sni(payload)
        } else {
            None
        },
        proto: proto_s,
        src_port: sp,
        dst_port: dp,
        payload_len: payload.len(),
        payload_offset: base + payload_at,
    })
}

// =============================================================================
// CAP-459 Flamegraph (folded stacks) summarizer
// =============================================================================

/// Hot-path summary of a profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlameSummary {
    pub total_samples: u64,
    /// function -> samples where it is the leaf.
    pub self_samples: BTreeMap<String, u64>,
    /// function -> samples where it is anywhere on the stack (counted once per stack).
    pub inclusive_samples: BTreeMap<String, u64>,
    /// Top-k full stacks by samples, highest first.
    pub hot_paths: Vec<(String, u64)>,
}

/// Parses folded stacks (`main;parse;lex 120`, the format `perf script | stackcollapse`
/// and `cargo flamegraph` emit) and summarizes the top-k hot paths.
///
/// # Security
/// 64 MiB, 1,000,000 lines and 512 frames per stack caps (CWE-400); sample counts are added
/// with `checked_add` (CWE-190).
pub fn summarize_folded_stacks(text: &str, k: usize) -> Result<FlameSummary> {
    if text.len() > 64 * 1024 * 1024 {
        return Err(bad("flame: input too large"));
    }
    let mut stacks: BTreeMap<String, u64> = BTreeMap::new();
    let mut total = 0u64;
    for (i, line) in text.lines().enumerate() {
        if i >= 1_000_000 {
            return Err(bad("flame: too many lines"));
        }
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (stack, n) = line
            .rsplit_once(' ')
            .ok_or_else(|| bad("flame: line without a count"))?;
        let n: u64 = n.parse().map_err(|_| bad("flame: bad count"))?;
        if stack.split(';').count() > 512 {
            return Err(bad("flame: stack too deep"));
        }
        total = total
            .checked_add(n)
            .ok_or_else(|| bad("flame: sample overflow"))?;
        let e = stacks.entry(stack.to_string()).or_insert(0);
        *e = e
            .checked_add(n)
            .ok_or_else(|| bad("flame: sample overflow"))?;
    }
    let mut self_s: BTreeMap<String, u64> = BTreeMap::new();
    let mut incl: BTreeMap<String, u64> = BTreeMap::new();
    for (stack, n) in &stacks {
        let frames: Vec<&str> = stack.split(';').collect();
        if let Some(leaf) = frames.last() {
            *self_s.entry(leaf.to_string()).or_insert(0) += n;
        }
        let uniq: BTreeSet<&str> = frames.into_iter().collect();
        for f in uniq {
            *incl.entry(f.to_string()).or_insert(0) += n;
        }
    }
    let mut hot: Vec<(String, u64)> = stacks.into_iter().collect();
    hot.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    hot.truncate(k);
    Ok(FlameSummary {
        total_samples: total,
        self_samples: self_s,
        inclusive_samples: incl,
        hot_paths: hot,
    })
}

// =============================================================================
// CAP-464 3D scene / mesh concept mapper
// =============================================================================

/// The ~30-token concept map of a mesh.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeshMap {
    pub format: String,
    pub vertices: usize,
    pub triangles: usize,
    pub aabb_min: [f32; 3],
    pub aabb_max: [f32; 3],
}

impl MeshMap {
    /// The short text form given to the model.
    pub fn concept_line(&self) -> String {
        format!(
            "mesh:{} v={} tri={} aabb=[{:.3},{:.3},{:.3}]..[{:.3},{:.3},{:.3}]",
            self.format,
            self.vertices,
            self.triangles,
            self.aabb_min[0],
            self.aabb_min[1],
            self.aabb_min[2],
            self.aabb_max[0],
            self.aabb_max[1],
            self.aabb_max[2]
        )
    }
}

fn aabb(points: &[[f32; 3]]) -> ([f32; 3], [f32; 3]) {
    let mut lo = [f32::INFINITY; 3];
    let mut hi = [f32::NEG_INFINITY; 3];
    for p in points {
        for i in 0..3 {
            lo[i] = lo[i].min(p[i]);
            hi[i] = hi[i].max(p[i]);
        }
    }
    if points.is_empty() {
        ([0.0; 3], [0.0; 3])
    } else {
        (lo, hi)
    }
}

const MESH_MAX_VERTS: usize = 5_000_000;

/// Parses Wavefront OBJ `v` and `f` lines (polygons fan-triangulated; 1-based and negative
/// indices). Returns the concept map and the vertices.
pub fn parse_obj(text: &str) -> Result<(MeshMap, Vec<[f32; 3]>)> {
    let mut v: Vec<[f32; 3]> = Vec::new();
    let mut tris = 0usize;
    for line in text.lines() {
        let mut it = line.split_whitespace();
        match it.next() {
            Some("v") => {
                let c: Vec<f32> = it
                    .take(3)
                    .map(|s| s.parse::<f32>().map_err(|_| bad("obj: bad vertex")))
                    .collect::<Result<_>>()?;
                if c.len() != 3 || c.iter().any(|x| !x.is_finite()) {
                    return Err(bad("obj: vertex needs 3 finite numbers"));
                }
                if v.len() >= MESH_MAX_VERTS {
                    return Err(bad("obj: too many vertices"));
                }
                v.push([c[0], c[1], c[2]]);
            }
            Some("f") => {
                let idx: Vec<i64> = it
                    .map(|s| {
                        s.split('/')
                            .next()
                            .unwrap_or("")
                            .parse::<i64>()
                            .map_err(|_| bad("obj: bad face"))
                    })
                    .collect::<Result<_>>()?;
                if idx.len() < 3 {
                    return Err(bad("obj: face needs 3 vertices"));
                }
                for i in &idx {
                    let real = if *i < 0 { v.len() as i64 + i } else { i - 1 };
                    if real < 0 || real as usize >= v.len() {
                        return Err(bad("obj: face index out of range"));
                    }
                }
                tris += idx.len() - 2;
            }
            _ => {}
        }
    }
    let (lo, hi) = aabb(&v);
    Ok((
        MeshMap {
            format: "obj".into(),
            vertices: v.len(),
            triangles: tris,
            aabb_min: lo,
            aabb_max: hi,
        },
        v,
    ))
}

/// Parses STL, binary (80-byte header + u32 count + 50-byte facets) or ASCII (`solid`).
pub fn parse_stl(bytes: &[u8]) -> Result<(MeshMap, Vec<[f32; 3]>)> {
    let r = Rd {
        b: bytes,
        be: false,
    };
    // Binary when the declared facet count matches the file size exactly.
    if let Ok(n) = r.u32(80) {
        let n = n as usize;
        if n.checked_mul(50).and_then(|x| x.checked_add(84)) == Some(bytes.len()) {
            if n > MESH_MAX_VERTS / 3 {
                return Err(bad("stl: too many facets"));
            }
            let mut v = Vec::with_capacity(n * 3);
            for f in 0..n {
                let base = 84 + f * 50 + 12;
                for k in 0..3 {
                    let mut p = [0f32; 3];
                    for (c, slot) in p.iter_mut().enumerate() {
                        *slot = f32::from_bits(r.u32(base + k * 12 + c * 4)?);
                    }
                    v.push(p);
                }
            }
            let (lo, hi) = aabb(&v);
            return Ok((
                MeshMap {
                    format: "stl-binary".into(),
                    vertices: v.len(),
                    triangles: n,
                    aabb_min: lo,
                    aabb_max: hi,
                },
                v,
            ));
        }
    }
    let text = std::str::from_utf8(bytes).map_err(|_| bad("stl: neither binary nor ASCII"))?;
    if !text.trim_start().starts_with("solid") {
        return Err(bad("stl: neither binary nor ASCII"));
    }
    let mut v = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        if it.next() == Some("vertex") {
            let c: Vec<f32> = it
                .take(3)
                .map(|s| s.parse::<f32>().map_err(|_| bad("stl: bad vertex")))
                .collect::<Result<_>>()?;
            if c.len() != 3 || v.len() >= MESH_MAX_VERTS {
                return Err(bad("stl: bad or too many vertices"));
            }
            v.push([c[0], c[1], c[2]]);
        }
    }
    if v.len() % 3 != 0 {
        return Err(bad("stl: vertex count not a multiple of 3"));
    }
    let (lo, hi) = aabb(&v);
    Ok((
        MeshMap {
            format: "stl-ascii".into(),
            vertices: v.len(),
            triangles: v.len() / 3,
            aabb_min: lo,
            aabb_max: hi,
        },
        v,
    ))
}

/// Summary of a glTF 2.0 JSON document's scene graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GltfMap {
    pub nodes: usize,
    pub meshes: usize,
    pub primitives: usize,
    pub max_depth: usize,
    pub roots: Vec<usize>,
}

/// Reads a glTF JSON scene graph: node count, mesh / primitive count and hierarchy depth.
/// Child indices are validated and cycles are refused (CWE-674, CWE-835).
pub fn parse_gltf_json(text: &str) -> Result<GltfMap> {
    if text.len() > 32 * 1024 * 1024 {
        return Err(bad("gltf: too large"));
    }
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| bad("gltf: not JSON"))?;
    let nodes = v
        .get("nodes")
        .and_then(|n| n.as_array())
        .cloned()
        .unwrap_or_default();
    let meshes = v
        .get("meshes")
        .and_then(|n| n.as_array())
        .cloned()
        .unwrap_or_default();
    let primitives = meshes
        .iter()
        .map(|m| {
            m.get("primitives")
                .and_then(|p| p.as_array())
                .map(|p| p.len())
                .unwrap_or(0)
        })
        .sum();
    let mut children: Vec<Vec<usize>> = Vec::with_capacity(nodes.len());
    let mut has_parent = vec![false; nodes.len()];
    for n in &nodes {
        let c: Vec<usize> = n
            .get("children")
            .and_then(|c| c.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_u64())
                    .map(|x| x as usize)
                    .collect()
            })
            .unwrap_or_default();
        for &ch in &c {
            if ch >= nodes.len() {
                return Err(bad("gltf: child index out of range"));
            }
            if has_parent[ch] {
                return Err(bad("gltf: node has two parents"));
            }
            has_parent[ch] = true;
        }
        children.push(c);
    }
    let roots: Vec<usize> = (0..nodes.len()).filter(|i| !has_parent[*i]).collect();
    let mut max_depth = 0;
    let mut seen = 0usize;
    let mut q: VecDeque<(usize, usize)> = roots.iter().map(|r| (*r, 1)).collect();
    while let Some((n, d)) = q.pop_front() {
        seen += 1;
        max_depth = max_depth.max(d);
        q.extend(children[n].iter().map(|c| (*c, d + 1)));
    }
    if seen != nodes.len() {
        return Err(bad("gltf: node hierarchy has a cycle"));
    }
    Ok(GltfMap {
        nodes: nodes.len(),
        meshes: meshes.len(),
        primitives,
        max_depth,
        roots,
    })
}

/// One URDF joint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UrdfJoint {
    pub name: String,
    pub kind: String,
    pub parent: String,
    pub child: String,
    pub limits: Option<(f64, f64)>,
}

/// Extracts robot joints (`<joint name type>` with `<parent link>`, `<child link>`,
/// `<limit lower upper>`) and checks the kinematic tree (one root, no link with two parents).
///
/// # Security
/// Refuses DOCTYPE / ENTITY (XXE CWE-611, billion laughs CWE-776); 8 MiB and 10,000-joint caps.
pub fn parse_urdf_joints(xml: &str) -> Result<(Vec<UrdfJoint>, String)> {
    if xml.len() > 8 * 1024 * 1024 {
        return Err(bad("urdf: too large"));
    }
    let lower = xml.to_ascii_lowercase();
    if lower.contains("<!doctype") || lower.contains("<!entity") {
        return Err(bad("urdf: DOCTYPE / ENTITY refused"));
    }
    let attr = |tag: &str, n: &str| -> Option<String> {
        let key = format!("{n}=\"");
        let s = tag.find(&key)? + key.len();
        Some(tag[s..s + tag[s..].find('"')?].to_string())
    };
    let mut joints = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find("<joint ") {
        let body_end = rest[i..]
            .find("</joint>")
            .ok_or_else(|| bad("urdf: unterminated joint"))?
            + i;
        let body = &rest[i..body_end];
        let head = &body[..body.find('>').ok_or_else(|| bad("urdf: bad joint"))?];
        let sub = |el: &str, a: &str| -> Option<String> {
            let s = body.find(&format!("<{el} "))?;
            let e = body[s..].find('>')? + s;
            attr(&body[s..e], a)
        };
        let limits = match (sub("limit", "lower"), sub("limit", "upper")) {
            (Some(l), Some(u)) => Some((
                l.parse().map_err(|_| bad("urdf: bad limit"))?,
                u.parse().map_err(|_| bad("urdf: bad limit"))?,
            )),
            _ => None,
        };
        joints.push(UrdfJoint {
            name: attr(head, "name").ok_or_else(|| bad("urdf: joint without name"))?,
            kind: attr(head, "type").ok_or_else(|| bad("urdf: joint without type"))?,
            parent: sub("parent", "link").ok_or_else(|| bad("urdf: joint without parent"))?,
            child: sub("child", "link").ok_or_else(|| bad("urdf: joint without child"))?,
            limits,
        });
        if joints.len() > 10_000 {
            return Err(bad("urdf: too many joints"));
        }
        rest = &rest[body_end + 8..];
    }
    let mut parent_of: BTreeMap<&str, &str> = BTreeMap::new();
    for j in &joints {
        if parent_of.insert(&j.child, &j.parent).is_some() {
            return Err(bad("urdf: link has two parents"));
        }
    }
    let roots: BTreeSet<&str> = joints
        .iter()
        .map(|j| j.parent.as_str())
        .filter(|p| !parent_of.contains_key(p))
        .collect();
    if roots.len() != 1 {
        return Err(bad("urdf: kinematic tree must have exactly one root"));
    }
    let root = roots.into_iter().next().unwrap_or_default().to_string();
    Ok((joints, root))
}

/// Points inside an octant path such as `octant:0/7/3` (each digit picks x|y|z halves:
/// bit 0 = x upper, bit 1 = y upper, bit 2 = z upper), starting from the points' AABB.
pub fn octree_query(points: &[[f32; 3]], path: &str) -> Result<Vec<usize>> {
    let steps = path
        .strip_prefix("octant:")
        .ok_or_else(|| bad("octree: path must start with octant:"))?;
    let (mut lo, mut hi) = aabb(points);
    for s in steps.split('/').filter(|s| !s.is_empty()) {
        let o: u8 = s
            .parse()
            .ok()
            .filter(|o| *o < 8)
            .ok_or_else(|| bad("octree: octant must be 0..7"))?;
        if steps.len() > 64 {
            return Err(bad("octree: path too deep"));
        }
        for (axis, bit) in [(0usize, 1u8), (1, 2), (2, 4)] {
            let mid = (lo[axis] + hi[axis]) / 2.0;
            if o & bit != 0 {
                lo[axis] = mid;
            } else {
                hi[axis] = mid;
            }
        }
    }
    Ok(points
        .iter()
        .enumerate()
        .filter(|(_, p)| (0..3).all(|a| p[a] >= lo[a] && p[a] <= hi[a]))
        .map(|(i, _)| i)
        .collect())
}

// =============================================================================
// CAP-474 Geospatial co-processor
// =============================================================================

/// Mean Earth radius (IUGG) in metres.
pub const EARTH_RADIUS_M: f64 = 6_371_008.8;

/// Great-circle distance in metres between two WGS84 (lon, lat) points (haversine).
pub fn haversine_m(lon1: f64, lat1: f64, lon2: f64, lat2: f64) -> f64 {
    let (p1, p2) = (lat1.to_radians(), lat2.to_radians());
    let dp = p2 - p1;
    let dl = (lon2 - lon1).to_radians();
    let a = (dp / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dl / 2.0).sin().powi(2);
    2.0 * EARTH_RADIUS_M * a.sqrt().min(1.0).asin()
}

/// A lon/lat bounding box.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct GeoBox {
    pub min_lon: f64,
    pub min_lat: f64,
    pub max_lon: f64,
    pub max_lat: f64,
}

impl GeoBox {
    pub fn intersects(&self, o: &GeoBox) -> bool {
        self.min_lon <= o.max_lon
            && o.min_lon <= self.max_lon
            && self.min_lat <= o.max_lat
            && o.min_lat <= self.max_lat
    }
    pub fn contains(&self, lon: f64, lat: f64) -> bool {
        lon >= self.min_lon && lon <= self.max_lon && lat >= self.min_lat && lat <= self.max_lat
    }
}

/// Even-odd ray casting point-in-polygon over a GeoJSON Polygon's rings (holes excluded).
pub fn point_in_polygon(lon: f64, lat: f64, rings: &[Vec<[f64; 2]>]) -> bool {
    let mut inside = false;
    for ring in rings {
        let n = ring.len();
        let mut j = n.wrapping_sub(1);
        for i in 0..n {
            let (xi, yi) = (ring[i][0], ring[i][1]);
            let (xj, yj) = (ring[j][0], ring[j][1]);
            if (yi > lat) != (yj > lat) && lon < (xj - xi) * (lat - yi) / (yj - yi) + xi {
                inside = !inside;
            }
            j = i;
        }
    }
    inside
}

/// Reads the rings of a GeoJSON `Polygon` geometry (validated, capped at 1,000,000 points).
pub fn geojson_polygon_rings(geom: &serde_json::Value) -> Result<Vec<Vec<[f64; 2]>>> {
    if geom.get("type").and_then(|t| t.as_str()) != Some("Polygon") {
        return Err(bad("geojson: not a Polygon"));
    }
    let rings = geom
        .get("coordinates")
        .and_then(|c| c.as_array())
        .ok_or_else(|| bad("geojson: no coordinates"))?;
    let mut out = Vec::new();
    let mut total = 0usize;
    for r in rings {
        let pts = r.as_array().ok_or_else(|| bad("geojson: bad ring"))?;
        let mut ring = Vec::with_capacity(pts.len().min(4096));
        for p in pts {
            let a = p
                .as_array()
                .filter(|a| a.len() >= 2)
                .ok_or_else(|| bad("geojson: bad position"))?;
            let (lon, lat) = (
                a[0].as_f64().unwrap_or(f64::NAN),
                a[1].as_f64().unwrap_or(f64::NAN),
            );
            if !(-180.0..=180.0).contains(&lon) || !(-90.0..=90.0).contains(&lat) {
                return Err(bad("geojson: position outside WGS84 range"));
            }
            ring.push([lon, lat]);
            total += 1;
        }
        if ring.len() < 4 || ring.first() != ring.last() {
            return Err(bad("geojson: ring must be closed with >= 4 positions"));
        }
        out.push(ring);
    }
    if total > 1_000_000 {
        return Err(bad("geojson: too many positions"));
    }
    Ok(out)
}

/// A static Sort-Tile-Recursive packed R-tree over boxes (fan-out 16).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StrRTree {
    /// levels[0] = leaves (item boxes with item ids); higher levels hold child ranges.
    levels: Vec<Vec<(GeoBox, usize, usize)>>,
}

fn union_box(bs: &[(GeoBox, usize, usize)]) -> GeoBox {
    let mut g = GeoBox {
        min_lon: f64::INFINITY,
        min_lat: f64::INFINITY,
        max_lon: f64::NEG_INFINITY,
        max_lat: f64::NEG_INFINITY,
    };
    for (b, _, _) in bs {
        g.min_lon = g.min_lon.min(b.min_lon);
        g.min_lat = g.min_lat.min(b.min_lat);
        g.max_lon = g.max_lon.max(b.max_lon);
        g.max_lat = g.max_lat.max(b.max_lat);
    }
    g
}

impl StrRTree {
    const FAN: usize = 16;

    /// Builds the tree (items sorted by x into vertical slices, each slice sorted by y).
    pub fn build(boxes: &[GeoBox]) -> Result<Self> {
        if boxes.len() > 5_000_000 {
            return Err(bad("rtree: too many items"));
        }
        let mut leaves: Vec<(GeoBox, usize, usize)> =
            boxes.iter().enumerate().map(|(i, b)| (*b, i, i)).collect();
        let cx = |b: &GeoBox| (b.min_lon + b.max_lon) / 2.0;
        let cy = |b: &GeoBox| (b.min_lat + b.max_lat) / 2.0;
        leaves.sort_by(|a, b| cx(&a.0).total_cmp(&cx(&b.0)));
        let pages = leaves.len().div_ceil(Self::FAN).max(1);
        let slices = (pages as f64).sqrt().ceil() as usize;
        let per_slice = (slices * Self::FAN).max(1);
        for chunk in leaves.chunks_mut(per_slice) {
            chunk.sort_by(|a, b| cy(&a.0).total_cmp(&cy(&b.0)));
        }
        let mut levels = vec![leaves];
        while levels.last().map(|l| l.len()).unwrap_or(0) > Self::FAN {
            let prev = levels.last().cloned().unwrap_or_default();
            let next = prev
                .chunks(Self::FAN)
                .enumerate()
                .map(|(i, c)| (union_box(c), i * Self::FAN, i * Self::FAN + c.len()))
                .collect();
            levels.push(next);
        }
        Ok(Self { levels })
    }

    /// Ids of items whose box intersects `q`; also returns nodes visited (for pruning checks).
    pub fn query(&self, q: &GeoBox) -> (Vec<usize>, usize) {
        let mut out = Vec::new();
        let mut visited = 0;
        let top = self.levels.len() - 1;
        let mut stack: Vec<(usize, usize, usize)> = vec![(top, 0, self.levels[top].len())];
        while let Some((lvl, a, b)) = stack.pop() {
            for (bx, s, e) in &self.levels[lvl][a..b] {
                visited += 1;
                if !bx.intersects(q) {
                    continue;
                }
                if lvl == 0 {
                    out.push(*s);
                } else {
                    stack.push((lvl - 1, *s, *e));
                }
            }
        }
        out.sort_unstable();
        (out, visited)
    }
}

// =============================================================================
// CAP-475 Spreadsheet formula DAG
// =============================================================================

/// A parsed formula expression.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Expr {
    Num(f64),
    Ref(String),
    Bin(Box<Expr>, char, Box<Expr>),
    Neg(Box<Expr>),
    Func(String, Vec<(String, String)>),
}

fn cell_name_ok(s: &str) -> bool {
    let letters = s.bytes().take_while(|b| b.is_ascii_uppercase()).count();
    (1..=3).contains(&letters)
        && s.len() > letters
        && s.len() <= letters + 7
        && s[letters..].bytes().all(|b| b.is_ascii_digit())
        && !s[letters..].starts_with('0')
}

/// Column letters -> 1-based column number and row number.
pub fn cell_coords(s: &str) -> Result<(u32, u32)> {
    if !cell_name_ok(s) {
        return Err(bad(format!("sheet: bad cell name {s:?}")));
    }
    let letters = s.bytes().take_while(|b| b.is_ascii_uppercase()).count();
    let col = s[..letters]
        .bytes()
        .fold(0u32, |a, b| a * 26 + (b - b'A' + 1) as u32);
    Ok((
        col,
        s[letters..].parse().map_err(|_| bad("sheet: bad row"))?,
    ))
}

fn col_name(mut c: u32) -> String {
    let mut s = Vec::new();
    while c > 0 {
        let r = (c - 1) % 26;
        s.push(b'A' + r as u8);
        c = (c - 1) / 26;
    }
    s.reverse();
    String::from_utf8(s).unwrap_or_default()
}

struct FormulaParser<'a> {
    s: &'a [u8],
    i: usize,
    depth: u32,
}

impl FormulaParser<'_> {
    fn ws(&mut self) {
        while self.s.get(self.i) == Some(&b' ') {
            self.i += 1;
        }
    }
    fn expr(&mut self) -> Result<Expr> {
        self.depth += 1;
        // SECURITY: recursion depth cap (CWE-674).
        if self.depth > 64 {
            return Err(bad("formula: nesting too deep"));
        }
        let mut l = self.term()?;
        loop {
            self.ws();
            match self.s.get(self.i) {
                Some(&c) if c == b'+' || c == b'-' => {
                    self.i += 1;
                    let r = self.term()?;
                    l = Expr::Bin(Box::new(l), c as char, Box::new(r));
                }
                _ => break,
            }
        }
        self.depth -= 1;
        Ok(l)
    }
    fn term(&mut self) -> Result<Expr> {
        let mut l = self.factor()?;
        loop {
            self.ws();
            match self.s.get(self.i) {
                Some(&c) if c == b'*' || c == b'/' => {
                    self.i += 1;
                    let r = self.factor()?;
                    l = Expr::Bin(Box::new(l), c as char, Box::new(r));
                }
                _ => break,
            }
        }
        Ok(l)
    }
    fn word(&mut self) -> String {
        let st = self.i;
        while self
            .s
            .get(self.i)
            .map(|c| c.is_ascii_alphanumeric())
            .unwrap_or(false)
        {
            self.i += 1;
        }
        String::from_utf8_lossy(&self.s[st..self.i]).into_owned()
    }
    fn factor(&mut self) -> Result<Expr> {
        self.ws();
        match self.s.get(self.i) {
            Some(b'-') => {
                self.i += 1;
                Ok(Expr::Neg(Box::new(self.factor()?)))
            }
            Some(b'(') => {
                self.i += 1;
                let e = self.expr()?;
                self.ws();
                if self.s.get(self.i) != Some(&b')') {
                    return Err(bad("formula: missing )"));
                }
                self.i += 1;
                Ok(e)
            }
            Some(c) if c.is_ascii_digit() || *c == b'.' => {
                let st = self.i;
                while self
                    .s
                    .get(self.i)
                    .map(|c| c.is_ascii_digit() || *c == b'.')
                    .unwrap_or(false)
                {
                    self.i += 1;
                }
                let t = std::str::from_utf8(&self.s[st..self.i]).unwrap_or("");
                Ok(Expr::Num(
                    t.parse().map_err(|_| bad("formula: bad number"))?,
                ))
            }
            Some(c) if c.is_ascii_uppercase() => {
                let w = self.word();
                self.ws();
                if self.s.get(self.i) == Some(&b'(') {
                    if !matches!(w.as_str(), "SUM" | "MIN" | "MAX" | "AVERAGE" | "COUNT") {
                        return Err(bad("formula: unknown function"));
                    }
                    self.i += 1;
                    let mut ranges = Vec::new();
                    loop {
                        self.ws();
                        let a = self.word();
                        cell_coords(&a)?;
                        let b = if self.s.get(self.i) == Some(&b':') {
                            self.i += 1;
                            let b = self.word();
                            cell_coords(&b)?;
                            b
                        } else {
                            a.clone()
                        };
                        ranges.push((a, b));
                        self.ws();
                        match self.s.get(self.i) {
                            Some(b',') => self.i += 1,
                            Some(b')') => {
                                self.i += 1;
                                break;
                            }
                            _ => return Err(bad("formula: bad argument list")),
                        }
                    }
                    Ok(Expr::Func(w, ranges))
                } else {
                    cell_coords(&w)?;
                    Ok(Expr::Ref(w))
                }
            }
            _ => Err(bad("formula: unexpected character")),
        }
    }
}

/// Parses a formula body (after `=`): + - * /, parentheses, numbers, cell references and
/// SUM / MIN / MAX / AVERAGE / COUNT over ranges.
pub fn parse_formula(src: &str) -> Result<Expr> {
    if src.len() > 4096 {
        return Err(bad("formula: too long"));
    }
    let mut p = FormulaParser {
        s: src.as_bytes(),
        i: 0,
        depth: 0,
    };
    let e = p.expr()?;
    p.ws();
    if p.i != src.len() {
        return Err(bad("formula: trailing text"));
    }
    Ok(e)
}

/// Expands a range like `A1:B3` into cell names (capped at 100,000 cells, CWE-400).
pub fn expand_range(a: &str, b: &str) -> Result<Vec<String>> {
    let (c1, r1) = cell_coords(a)?;
    let (c2, r2) = cell_coords(b)?;
    let (cl, ch, rl, rh) = (c1.min(c2), c1.max(c2), r1.min(r2), r1.max(r2));
    let n = (ch - cl + 1) as u64 * (rh - rl + 1) as u64;
    if n > 100_000 {
        return Err(bad("sheet: range too large"));
    }
    let mut out = Vec::with_capacity(n as usize);
    for r in rl..=rh {
        for c in cl..=ch {
            out.push(format!("{}{}", col_name(c), r));
        }
    }
    Ok(out)
}

fn refs(e: &Expr, out: &mut BTreeSet<String>) -> Result<()> {
    match e {
        Expr::Num(_) => {}
        Expr::Ref(r) => {
            out.insert(r.clone());
        }
        Expr::Neg(x) => refs(x, out)?,
        Expr::Bin(a, _, b) => {
            refs(a, out)?;
            refs(b, out)?;
        }
        Expr::Func(_, rs) => {
            for (a, b) in rs {
                out.extend(expand_range(a, b)?);
            }
        }
    }
    Ok(())
}

/// A sheet: constants and formulas, with its dependency DAG.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sheet {
    pub constants: BTreeMap<String, f64>,
    pub formulas: BTreeMap<String, Expr>,
    /// cell -> cells its formula reads.
    pub deps: BTreeMap<String, BTreeSet<String>>,
    /// Evaluation order (topological).
    pub order: Vec<String>,
    pub values: BTreeMap<String, f64>,
}

impl Sheet {
    /// Parses a CSV grid (row 1 is spreadsheet row 1, column 1 is A). Cells starting with `=`
    /// are formulas; numbers are constants; empty cells are skipped; text is refused.
    ///
    /// # Errors
    /// Bad cells, a dependency cycle (`CycleDetected`-style message naming a cell on it).
    pub fn from_csv(csv: &str) -> Result<Self> {
        if csv.len() > 8 * 1024 * 1024 {
            return Err(bad("sheet: CSV too large"));
        }
        let mut constants = BTreeMap::new();
        let mut formulas = BTreeMap::new();
        for (r, line) in csv.lines().enumerate() {
            for (c, cell) in line.split(',').enumerate() {
                let cell = cell.trim();
                if cell.is_empty() {
                    continue;
                }
                let name = format!("{}{}", col_name(c as u32 + 1), r + 1);
                if let Some(f) = cell.strip_prefix('=') {
                    formulas.insert(name, parse_formula(f)?);
                } else {
                    constants.insert(
                        name,
                        cell.parse::<f64>()
                            .map_err(|_| bad("sheet: only numbers and formulas are supported"))?,
                    );
                }
            }
        }
        let mut s = Self {
            constants,
            formulas,
            deps: BTreeMap::new(),
            order: Vec::new(),
            values: BTreeMap::new(),
        };
        s.rebuild()?;
        Ok(s)
    }

    fn rebuild(&mut self) -> Result<()> {
        self.deps.clear();
        for (k, e) in &self.formulas {
            let mut d = BTreeSet::new();
            refs(e, &mut d)?;
            self.deps.insert(k.clone(), d);
        }
        // Kahn's algorithm over formula cells only.
        let mut indeg: BTreeMap<&str, usize> =
            self.formulas.keys().map(|k| (k.as_str(), 0)).collect();
        let mut users: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (k, d) in &self.deps {
            for x in d {
                if self.formulas.contains_key(x) {
                    if let Some(d) = indeg.get_mut(k.as_str()) {
                        *d += 1;
                    }
                    users.entry(x.as_str()).or_default().push(k.as_str());
                }
            }
        }
        let mut q: VecDeque<&str> = indeg
            .iter()
            .filter(|(_, n)| **n == 0)
            .map(|(k, _)| *k)
            .collect();
        let mut order = Vec::new();
        while let Some(n) = q.pop_front() {
            order.push(n.to_string());
            for u in users.get(n).cloned().unwrap_or_default() {
                if let Some(d) = indeg.get_mut(u) {
                    *d -= 1;
                    if *d == 0 {
                        q.push_back(u);
                    }
                }
            }
        }
        if order.len() != self.formulas.len() {
            let stuck = indeg
                .iter()
                .find(|(_, n)| **n > 0)
                .map(|(k, _)| k.to_string())
                .unwrap_or_default();
            return Err(bad(format!("sheet: circular reference involving {stuck}")));
        }
        self.order = order;
        self.recompute_all()
    }

    fn eval(&self, e: &Expr) -> f64 {
        let get = |c: &str| {
            self.values
                .get(c)
                .or_else(|| self.constants.get(c))
                .copied()
                .unwrap_or(0.0)
        };
        match e {
            Expr::Num(n) => *n,
            Expr::Ref(r) => get(r),
            Expr::Neg(x) => -self.eval(x),
            Expr::Bin(a, op, b) => {
                let (a, b) = (self.eval(a), self.eval(b));
                match op {
                    '+' => a + b,
                    '-' => a - b,
                    '*' => a * b,
                    _ => {
                        if b == 0.0 {
                            f64::NAN // #DIV/0!
                        } else {
                            a / b
                        }
                    }
                }
            }
            Expr::Func(f, rs) => {
                let vals: Vec<f64> = rs
                    .iter()
                    .flat_map(|(a, b)| expand_range(a, b).unwrap_or_default())
                    .filter(|c| self.values.contains_key(c) || self.constants.contains_key(c))
                    .map(|c| get(&c))
                    .collect();
                match f.as_str() {
                    "SUM" => vals.iter().sum(),
                    "MIN" => vals.iter().cloned().fold(f64::INFINITY, f64::min),
                    "MAX" => vals.iter().cloned().fold(f64::NEG_INFINITY, f64::max),
                    "COUNT" => vals.len() as f64,
                    _ => vals.iter().sum::<f64>() / vals.len().max(1) as f64,
                }
            }
        }
    }

    fn recompute_all(&mut self) -> Result<()> {
        self.values.clear();
        for k in self.order.clone() {
            let v = self.eval(&self.formulas[&k]);
            self.values.insert(k, v);
        }
        Ok(())
    }

    pub fn value(&self, cell: &str) -> Option<f64> {
        self.values
            .get(cell)
            .or_else(|| self.constants.get(cell))
            .copied()
    }

    /// Changes one constant and recomputes only the formulas downstream of it. Returns the
    /// recomputed cells in order (the perturbation's blast radius).
    pub fn perturb(&mut self, cell: &str, value: f64) -> Result<Vec<String>> {
        if !self.constants.contains_key(cell) {
            return Err(bad("sheet: perturb only constants"));
        }
        self.constants.insert(cell.into(), value);
        let mut dirty: BTreeSet<String> = [cell.to_string()].into_iter().collect();
        let mut touched = Vec::new();
        for k in self.order.clone() {
            if self.deps[&k].iter().any(|d| dirty.contains(d)) {
                let v = self.eval(&self.formulas[&k]);
                self.values.insert(k.clone(), v);
                dirty.insert(k.clone());
                touched.push(k);
            }
        }
        Ok(touched)
    }
}

// =============================================================================
// CAP-476 FASTA / SMILES byte codec
// =============================================================================

/// One FASTA record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FastaRecord {
    pub header: String,
    pub seq: Vec<u8>,
    pub alphabet: String,
}

/// Parses FASTA (`>` headers, wrapped sequence lines). Sequences must be IUPAC nucleotide
/// (ACGTUN + ambiguity codes) or amino-acid letters; anything else is refused.
pub fn parse_fasta(text: &str) -> Result<Vec<FastaRecord>> {
    if text.len() > 256 * 1024 * 1024 {
        return Err(bad("fasta: too large"));
    }
    const NUC: &[u8] = b"ACGTUNRYKMSWBDHV-";
    const AA: &[u8] = b"ACDEFGHIKLMNPQRSTVWYBXZJUO*-";
    let mut out: Vec<FastaRecord> = Vec::new();
    for line in text.lines() {
        if let Some(h) = line.strip_prefix('>') {
            if out.len() >= 1_000_000 {
                return Err(bad("fasta: too many records"));
            }
            out.push(FastaRecord {
                header: h.trim().chars().take(512).collect(),
                seq: Vec::new(),
                alphabet: String::new(),
            });
        } else if !line.trim().is_empty() {
            let r = out
                .last_mut()
                .ok_or_else(|| bad("fasta: sequence before header"))?;
            r.seq
                .extend(line.trim().bytes().map(|b| b.to_ascii_uppercase()));
        }
    }
    for r in &mut out {
        r.alphabet = if r.seq.iter().all(|b| NUC.contains(b)) {
            "nucleotide".into()
        } else if r.seq.iter().all(|b| AA.contains(b)) {
            "protein".into()
        } else {
            return Err(bad("fasta: sequence has non-IUPAC characters"));
        };
    }
    Ok(out)
}

/// Lossless 2-bit packing of a nucleotide sequence: ACGT packed 4 per byte; every other
/// symbol (N, ambiguity codes, U, -) kept as an exception `(position, byte)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Packed2Bit {
    pub len: usize,
    pub bits: Vec<u8>,
    pub exceptions: Vec<(u32, u8)>,
}

pub fn pack_2bit(seq: &[u8]) -> Result<Packed2Bit> {
    if seq.len() > u32::MAX as usize {
        return Err(bad("2bit: sequence too long"));
    }
    let mut bits = vec![0u8; seq.len().div_ceil(4)];
    let mut exceptions = Vec::new();
    for (i, b) in seq.iter().enumerate() {
        let code = match b {
            b'A' => 0,
            b'C' => 1,
            b'G' => 2,
            b'T' => 3,
            other => {
                exceptions.push((i as u32, *other));
                0
            }
        };
        bits[i / 4] |= code << ((i % 4) * 2);
    }
    Ok(Packed2Bit {
        len: seq.len(),
        bits,
        exceptions,
    })
}

pub fn unpack_2bit(p: &Packed2Bit) -> Result<Vec<u8>> {
    if p.bits.len() != p.len.div_ceil(4) {
        return Err(bad("2bit: length mismatch"));
    }
    let mut out: Vec<u8> = (0..p.len)
        .map(|i| b"ACGT"[((p.bits[i / 4] >> ((i % 4) * 2)) & 3) as usize])
        .collect();
    for (pos, b) in &p.exceptions {
        *out.get_mut(*pos as usize)
            .ok_or_else(|| bad("2bit: exception out of range"))? = *b;
    }
    Ok(out)
}

/// Entropy-driven byte patching (BLT style): an order-`k` context model counts next-byte
/// frequencies over the sequence; a new patch starts where the next byte's surprisal
/// (bits) exceeds `threshold_bits`, or the patch reaches `max_patch`. Returns patch starts.
pub fn entropy_patch_boundaries(
    seq: &[u8],
    k: usize,
    threshold_bits: f64,
    max_patch: usize,
) -> Vec<usize> {
    let k = k.clamp(1, 8);
    let max_patch = max_patch.max(1);
    let mut ctx: BTreeMap<&[u8], BTreeMap<u8, u32>> = BTreeMap::new();
    for i in k..seq.len() {
        *ctx.entry(&seq[i - k..i])
            .or_default()
            .entry(seq[i])
            .or_insert(0) += 1;
    }
    let mut starts = vec![0];
    let mut last = 0;
    for i in 1..seq.len() {
        let surprisal = if i >= k {
            let m = &ctx[&seq[i - k..i]];
            let total: u32 = m.values().sum();
            -((m.get(&seq[i]).copied().unwrap_or(1) as f64) / total.max(1) as f64).log2()
        } else {
            f64::INFINITY
        };
        if surprisal > threshold_bits || i - last >= max_patch {
            starts.push(i);
            last = i;
        }
    }
    if seq.is_empty() {
        starts.clear();
    }
    starts
}

/// SMILES token-level validation: balanced branches, every ring-closure digit paired,
/// only organic-subset / bracket atoms and bond symbols. Returns (atoms, rings).
pub fn validate_smiles(s: &str) -> Result<(usize, usize)> {
    if s.is_empty() || s.len() > 4096 {
        return Err(bad("smiles: empty or too long"));
    }
    let b = s.as_bytes();
    let (mut i, mut depth, mut atoms, mut rings) = (0usize, 0i32, 0usize, 0usize);
    let mut open: BTreeSet<u32> = BTreeSet::new();
    while i < b.len() {
        match b[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth < 0 {
                    return Err(bad("smiles: unbalanced )"));
                }
            }
            b'[' => {
                let e = s[i..]
                    .find(']')
                    .ok_or_else(|| bad("smiles: unterminated ["))?
                    + i;
                atoms += 1;
                i = e;
            }
            b'B' | b'C' | b'N' | b'O' | b'P' | b'S' | b'F' | b'I' | b'b' | b'c' | b'n' | b'o'
            | b'p' | b's' => {
                atoms += 1;
                if (b[i] == b'C' && b.get(i + 1) == Some(&b'l'))
                    || (b[i] == b'B' && b.get(i + 1) == Some(&b'r'))
                {
                    i += 1;
                }
            }
            b'0'..=b'9' | b'%' => {
                let n = if b[i] == b'%' {
                    let d = s.get(i + 1..i + 3).ok_or_else(|| bad("smiles: bad %nn"))?;
                    i += 2;
                    d.parse::<u32>().map_err(|_| bad("smiles: bad %nn"))?
                } else {
                    (b[i] - b'0') as u32
                };
                if !open.remove(&n) {
                    open.insert(n);
                    rings += 1;
                }
            }
            b'-' | b'=' | b'#' | b'$' | b':' | b'/' | b'\\' | b'.' => {}
            _ => return Err(bad("smiles: unsupported character")),
        }
        i += 1;
    }
    if depth != 0 || !open.is_empty() {
        return Err(bad("smiles: unbalanced branches or unclosed ring"));
    }
    Ok((atoms, rings))
}

// =============================================================================
// CAP-453 Typed media-generator broker
// =============================================================================

/// A typed generation request from the action head.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MediaSpec {
    #[serde(rename = "diagram.render")]
    DiagramRender { mermaid: String },
    #[serde(rename = "audio.synthesize")]
    AudioSynthesize {
        tone_hz: u32,
        duration_ms: u32,
        sample_rate: u32,
    },
    #[serde(rename = "image.generate")]
    ImageGenerate {
        prompt: String,
        width: u32,
        height: u32,
    },
}

impl MediaSpec {
    pub fn kind(&self) -> &'static str {
        match self {
            MediaSpec::DiagramRender { .. } => "diagram.render",
            MediaSpec::AudioSynthesize { .. } => "audio.synthesize",
            MediaSpec::ImageGenerate { .. } => "image.generate",
        }
    }
    /// Contract checks before any worker runs (fail closed, CWE-20 / CWE-400).
    pub fn validate(&self) -> Result<()> {
        match self {
            MediaSpec::DiagramRender { mermaid }
                if mermaid.len() <= 16_384 && !mermaid.trim().is_empty() =>
            {
                Ok(())
            }
            MediaSpec::AudioSynthesize {
                tone_hz,
                duration_ms,
                sample_rate,
            } if (20..=20_000).contains(tone_hz)
                && (1..=60_000).contains(duration_ms)
                && (8_000..=48_000).contains(sample_rate) =>
            {
                Ok(())
            }
            MediaSpec::ImageGenerate {
                prompt,
                width,
                height,
            } if prompt.len() <= 4096
                && (64..=2048).contains(width)
                && (64..=2048).contains(height) =>
            {
                Ok(())
            }
            _ => Err(bad("media: spec out of contract")),
        }
    }
}

/// A content-addressed, provenance-tagged generated artifact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MediaArtifact {
    /// SHA-256 of `bytes` (hex).
    pub sha256: String,
    pub kind: String,
    pub mime: String,
    pub worker: String,
    /// SHA-256 of the canonical spec JSON: links the output to the exact request.
    pub spec_sha256: String,
    pub bytes: Vec<u8>,
}

/// A local generation worker.
pub trait MediaWorker: Send + Sync {
    fn name(&self) -> &str;
    fn kind(&self) -> &'static str;
    fn mime(&self) -> &'static str;
    fn generate(&self, spec: &MediaSpec) -> Result<Vec<u8>>;
}

/// Renders `graph TD` / `graph LR` Mermaid edge lists (`A-->B`) to a deterministic SVG.
pub struct MermaidSvgWorker;

/// Parses `A-->B` edges from a Mermaid flowchart (node ids `[A-Za-z0-9_]{1,32}`).
pub fn mermaid_edges(src: &str) -> Result<Vec<(String, String)>> {
    let mut lines = src.lines().map(str::trim).filter(|l| !l.is_empty());
    let head = lines.next().unwrap_or("");
    if !(head.starts_with("graph TD")
        || head.starts_with("graph LR")
        || head.starts_with("flowchart TD")
        || head.starts_with("flowchart LR"))
    {
        return Err(bad("mermaid: must start with graph/flowchart TD|LR"));
    }
    let id_ok = |s: &str| {
        !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    let mut edges = Vec::new();
    for l in lines {
        for part in l.split(';').map(str::trim).filter(|p| !p.is_empty()) {
            let (a, b) = part
                .split_once("-->")
                .ok_or_else(|| bad("mermaid: only A-->B edges are supported"))?;
            let (a, b) = (a.trim(), b.trim());
            if !id_ok(a) || !id_ok(b) {
                return Err(bad("mermaid: bad node id"));
            }
            edges.push((a.to_string(), b.to_string()));
            if edges.len() > 2000 {
                return Err(bad("mermaid: too many edges"));
            }
        }
    }
    Ok(edges)
}

impl MediaWorker for MermaidSvgWorker {
    fn name(&self) -> &str {
        "mermaid-svg-v1"
    }
    fn kind(&self) -> &'static str {
        "diagram.render"
    }
    fn mime(&self) -> &'static str {
        "image/svg+xml"
    }
    fn generate(&self, spec: &MediaSpec) -> Result<Vec<u8>> {
        let MediaSpec::DiagramRender { mermaid } = spec else {
            return Err(bad("worker: wrong spec"));
        };
        let edges = mermaid_edges(mermaid)?;
        // Layer nodes by longest path from a root (Kahn), lay them out on a grid.
        let mut nodes: Vec<String> = Vec::new();
        for (a, b) in &edges {
            for n in [a, b] {
                if !nodes.contains(n) {
                    nodes.push(n.clone());
                }
            }
        }
        let mut layer: BTreeMap<&str, usize> = nodes.iter().map(|n| (n.as_str(), 0)).collect();
        for _ in 0..nodes.len() {
            for (a, b) in &edges {
                let l = layer[a.as_str()] + 1;
                if layer[b.as_str()] < l && l <= nodes.len() {
                    layer.insert(b, l);
                }
            }
        }
        let mut col: BTreeMap<usize, usize> = BTreeMap::new();
        let mut pos: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
        for n in &nodes {
            let l = layer[n.as_str()];
            let c = col.entry(l).or_insert(0);
            pos.insert(n, (*c, l));
            *c += 1;
        }
        let w = col.values().max().copied().unwrap_or(1) * 140 + 20;
        let h = (layer.values().max().copied().unwrap_or(0) + 1) * 80 + 20;
        let mut svg =
            format!("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{w}\" height=\"{h}\">");
        for (a, b) in &edges {
            let (pa, pb) = (pos[a.as_str()], pos[b.as_str()]);
            svg.push_str(&format!(
                "<line x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\" stroke=\"#000\"/>",
                10 + pa.0 * 140 + 60,
                10 + pa.1 * 80 + 40,
                10 + pb.0 * 140 + 60,
                10 + pb.1 * 80
            ));
        }
        for n in &nodes {
            let p = pos[n.as_str()];
            // Node ids are [A-Za-z0-9_] only, so they need no XML escaping.
            svg.push_str(&format!("<rect id=\"{n}\" x=\"{}\" y=\"{}\" width=\"120\" height=\"40\" fill=\"#ffffff\" stroke=\"#000\"/><text x=\"{}\" y=\"{}\">{n}</text>", 10 + p.0 * 140, 10 + p.1 * 80, 20 + p.0 * 140, 35 + p.1 * 80));
        }
        svg.push_str("</svg>");
        Ok(svg.into_bytes())
    }
}

/// Renders a sine tone as 16-bit mono PCM WAV.
pub struct ToneWavWorker;

impl MediaWorker for ToneWavWorker {
    fn name(&self) -> &str {
        "tone-wav-v1"
    }
    fn kind(&self) -> &'static str {
        "audio.synthesize"
    }
    fn mime(&self) -> &'static str {
        "audio/wav"
    }
    fn generate(&self, spec: &MediaSpec) -> Result<Vec<u8>> {
        let MediaSpec::AudioSynthesize {
            tone_hz,
            duration_ms,
            sample_rate,
        } = spec
        else {
            return Err(bad("worker: wrong spec"));
        };
        let n = (*sample_rate as u64 * *duration_ms as u64 / 1000) as u32;
        let data_len = n * 2;
        let mut w = Vec::with_capacity(44 + data_len as usize);
        w.extend_from_slice(b"RIFF");
        w.extend_from_slice(&(36 + data_len).to_le_bytes());
        w.extend_from_slice(b"WAVEfmt ");
        w.extend_from_slice(&16u32.to_le_bytes());
        w.extend_from_slice(&1u16.to_le_bytes());
        w.extend_from_slice(&1u16.to_le_bytes());
        w.extend_from_slice(&sample_rate.to_le_bytes());
        w.extend_from_slice(&(sample_rate * 2).to_le_bytes());
        w.extend_from_slice(&2u16.to_le_bytes());
        w.extend_from_slice(&16u16.to_le_bytes());
        w.extend_from_slice(b"data");
        w.extend_from_slice(&data_len.to_le_bytes());
        for i in 0..n {
            let s = (2.0 * std::f64::consts::PI * *tone_hz as f64 * i as f64 / *sample_rate as f64)
                .sin()
                * 0.5;
            w.extend_from_slice(&((s * 32767.0) as i16).to_le_bytes());
        }
        Ok(w)
    }
}

/// Routes validated specs to registered workers and archives outputs by SHA-256.
#[derive(Default)]
pub struct MediaBroker {
    workers: BTreeMap<&'static str, Box<dyn MediaWorker>>,
    pub archive: BTreeMap<String, MediaArtifact>,
}

impl MediaBroker {
    pub fn register(&mut self, w: Box<dyn MediaWorker>) {
        self.workers.insert(w.kind(), w);
    }

    /// Validates the spec, runs the authorized worker for its kind, checks the output size,
    /// and archives a provenance-tagged artifact.
    ///
    /// # Errors
    /// Out-of-contract spec, no worker for the kind (default deny), oversize output (> 32 MiB).
    pub fn generate(&mut self, spec: &MediaSpec) -> Result<MediaArtifact> {
        spec.validate()?;
        let w = self
            .workers
            .get(spec.kind())
            .ok_or_else(|| bad("media: no authorized worker for this kind"))?;
        let bytes = w.generate(spec)?;
        if bytes.len() > 32 * 1024 * 1024 {
            return Err(bad("media: output too large"));
        }
        let spec_json = serde_json::to_vec(&serde_json::to_value(spec)?)?;
        let art = MediaArtifact {
            sha256: hex::encode(Sha256::digest(&bytes)),
            kind: spec.kind().into(),
            mime: w.mime().into(),
            worker: w.name().into(),
            spec_sha256: hex::encode(Sha256::digest(&spec_json)),
            bytes,
        };
        self.archive.insert(art.sha256.clone(), art.clone());
        Ok(art)
    }
}

// =============================================================================
// CAP-454 Cross-modal entity binding
// =============================================================================

/// A binding between a visual element and a source-code location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityBinding {
    pub roi_ref: String,
    pub element_id: String,
    pub file: String,
    pub line: usize,
    pub snippet: String,
    /// "id" (matched `id="x"` / `id='x'` / `id={"x"}`), or "text" (matched the visible label).
    pub matched_by: String,
}

/// Binds a grounded UI element (by DOM id, else by its visible name inside a tag) to the
/// source lines that declare it. Returns every match, id matches first.
pub fn bind_element_to_source(
    roi_ref: &str,
    element_id: &str,
    visible_name: &str,
    files: &BTreeMap<String, String>,
) -> Vec<EntityBinding> {
    let mut by_id = Vec::new();
    let mut by_text = Vec::new();
    let pats: Vec<String> = if element_id.is_empty() {
        Vec::new()
    } else {
        vec![
            format!("id=\"{element_id}\""),
            format!("id='{element_id}'"),
            format!("id={{\"{element_id}\"}}"),
        ]
    };
    for (path, text) in files.iter().take(10_000) {
        for (i, line) in text.lines().enumerate() {
            let mk = |m: &str| EntityBinding {
                roi_ref: roi_ref.into(),
                element_id: element_id.into(),
                file: path.clone(),
                line: i + 1,
                snippet: line.trim().chars().take(200).collect(),
                matched_by: m.into(),
            };
            if pats.iter().any(|p| line.contains(p.as_str())) {
                by_id.push(mk("id"));
            } else if !visible_name.trim().is_empty()
                && line.contains(&format!(">{}<", visible_name.trim()))
            {
                by_text.push(mk("text"));
            }
        }
    }
    by_id.extend(by_text);
    by_id
}
