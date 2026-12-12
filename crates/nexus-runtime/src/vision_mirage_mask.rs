// =============================================================================
// File: crates/nexus-runtime/src/vision_mirage_mask.rs
// Purpose: Geometry for the native Mirage instance-mask head (`vision_mirage.rs`): turns one object's 128 x 128
//          probability field into the published output formats - `largest` / `polygons` (marching squares at 0.5,
//          exterior outlines only, Douglas-Peucker simplified, 0..1000 axes) and `bitmap` (bilinear sample at the
//          original image size, threshold 0.5, clipped to the box, column-major RLE starting with a background run).
//          Written from Cactus Compute's published description of the head ("Instance masks", Mirage blog, 2026);
//          no Cactus code used.
// Inputs:  a probability field computed by the model (bounded 128 x 128), the letterbox scale and the image size.
// Outputs: serde_json values (flat [x0, y0, x1, y1, ...] polygons, or {size:[h,w], counts:[...]}).
// Security controls:
//   - CWE-400: field size fixed (128 x 128); contour count and points per contour capped (MAX_CONTOURS,
//     MAX_POINTS); bitmap work bounded by the image codec's pixel cap and the box size.
//   - CWE-129 / CWE-125: every grid index is clamped or range-checked; no unchecked indexing from model output.
//   - CWE-682: NaN probabilities count as background (fail closed).
// Dependencies: serde_json only.
// =============================================================================

use std::collections::HashMap;

/// Side of the mask probability grid (one cell per 4 canvas pixels).
pub const GRID: usize = 128;
/// Most outlines kept per object.
pub const MAX_CONTOURS: usize = 64;
/// Most points kept per outline after simplification.
pub const MAX_POINTS: usize = 2048;
/// Douglas-Peucker tolerance in grid cells.
const SIMPLIFY: f32 = 0.5;

/// Output geometry requested for masks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaskFormat {
    /// The largest exterior outline (the official default).
    Largest,
    /// Every exterior outline (disconnected pieces), largest first.
    Polygons,
    /// Column-major run-length bitmap at the original image size.
    Bitmap,
}

impl MaskFormat {
    /// Parses the API names; anything else is refused (allow-list, CWE-20).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "largest" => Some(Self::Largest),
            "polygons" => Some(Self::Polygons),
            "bitmap" => Some(Self::Bitmap),
            _ => None,
        }
    }
}

/// Where the 128 grid sits over the original picture.
#[derive(Debug, Clone, Copy)]
pub struct Placement {
    /// Letterbox scale (canvas px per original px).
    pub r: f64,
    /// Original image width and height in pixels.
    pub iw: usize,
    pub ih: usize,
}

impl Placement {
    /// Grid coordinate (cell centres at integer + 0.5... expressed as the cell-centre lattice index) to 0..1000.
    /// A lattice point (x, y) is the centre of cell (x, y), i.e. canvas px (x + 0.5) * 4.
    fn to_1000(self, x: f32, y: f32) -> (i32, i32) {
        let px = (x as f64 + 0.5) * 4.0 / self.r / self.iw as f64 * 1000.0;
        let py = (y as f64 + 0.5) * 4.0 / self.r / self.ih as f64 * 1000.0;
        (
            px.round().clamp(0.0, 1000.0) as i32,
            py.round().clamp(0.0, 1000.0) as i32,
        )
    }
}

/// Renders one object's probability field (`GRID * GRID`, row-major, zero outside the box support).
/// `bbox_px` is the object's box in original pixels (used to clip the bitmap).
pub fn render(
    prob: &[f32],
    fmt: MaskFormat,
    at: Placement,
    bbox_px: [f32; 4],
) -> serde_json::Value {
    debug_assert_eq!(prob.len(), GRID * GRID);
    match fmt {
        MaskFormat::Bitmap => bitmap(prob, at, bbox_px),
        MaskFormat::Largest | MaskFormat::Polygons => {
            let mut outs = exteriors(prob);
            if fmt == MaskFormat::Largest {
                outs.truncate(1);
            }
            let polys: Vec<serde_json::Value> = outs
                .into_iter()
                .map(|c| {
                    let flat: Vec<i32> = c
                        .iter()
                        .flat_map(|&(x, y)| {
                            let (a, b) = at.to_1000(x, y);
                            [a, b]
                        })
                        .collect();
                    serde_json::json!(flat)
                })
                .collect();
            serde_json::json!(polys)
        }
    }
}

/// Value of the field with a one-cell zero border (so every contour closes); NaN counts as background.
fn val(prob: &[f32], y: i32, x: i32) -> f32 {
    if y < 0 || x < 0 || y >= GRID as i32 || x >= GRID as i32 {
        return 0.0;
    }
    let v = prob[y as usize * GRID + x as usize];
    if v.is_nan() {
        0.0
    } else {
        v
    }
}

/// Edge key on the padded lattice: (y, x, 0) = edge (y,x)-(y,x+1); (y, x, 1) = edge (y,x)-(y+1,x).
type Key = (i32, i32, u8);

/// Marching squares at 0.5 -> closed loops in lattice coordinates, exterior loops only, simplified, largest first.
fn exteriors(prob: &[f32]) -> Vec<Vec<(f32, f32)>> {
    const T: f32 = 0.5;
    let n = GRID as i32;
    let mut pos: HashMap<Key, (f32, f32)> = HashMap::new();
    let mut adj: HashMap<Key, Vec<Key>> = HashMap::new();
    let point = |k: Key, pos: &mut HashMap<Key, (f32, f32)>| {
        pos.entry(k).or_insert_with(|| {
            let (y, x, d) = k;
            let a = val(prob, y, x);
            let b = if d == 0 {
                val(prob, y, x + 1)
            } else {
                val(prob, y + 1, x)
            };
            let t = if (b - a).abs() > 1e-12 {
                ((T - a) / (b - a)).clamp(0.0, 1.0)
            } else {
                0.5
            };
            if d == 0 {
                (x as f32 + t, y as f32)
            } else {
                (x as f32, y as f32 + t)
            }
        });
    };
    for y in -1..n {
        for x in -1..n {
            let (tl, tr, br, bl) = (
                val(prob, y, x),
                val(prob, y, x + 1),
                val(prob, y + 1, x + 1),
                val(prob, y + 1, x),
            );
            let idx = (tl >= T) as u8
                | ((tr >= T) as u8) << 1
                | ((br >= T) as u8) << 2
                | ((bl >= T) as u8) << 3;
            let (top, right, bottom, left): (Key, Key, Key, Key) =
                ((y, x, 0), (y, x + 1, 1), (y + 1, x, 0), (y, x, 1));
            let segs: &[(Key, Key)] = match idx {
                0 | 15 => &[],
                1 | 14 => &[(left, top)],
                2 | 13 => &[(top, right)],
                3 | 12 => &[(left, right)],
                4 | 11 => &[(right, bottom)],
                6 | 9 => &[(top, bottom)],
                7 | 8 => &[(left, bottom)],
                // Saddles: resolve with the centre average (inside -> corners joined).
                5 => {
                    if (tl + tr + br + bl) / 4.0 >= T {
                        &[(left, bottom), (top, right)]
                    } else {
                        &[(left, top), (right, bottom)]
                    }
                }
                10 => {
                    if (tl + tr + br + bl) / 4.0 >= T {
                        &[(left, top), (right, bottom)]
                    } else {
                        &[(top, right), (left, bottom)]
                    }
                }
                _ => &[],
            };
            for &(a, b) in segs {
                point(a, &mut pos);
                point(b, &mut pos);
                adj.entry(a).or_default().push(b);
                adj.entry(b).or_default().push(a);
            }
        }
    }
    // Walk loops (every edge point joins exactly two segments). Sorted start order keeps output deterministic.
    let mut keys: Vec<Key> = adj.keys().copied().collect();
    keys.sort_unstable();
    let mut seen: std::collections::HashSet<Key> = std::collections::HashSet::new();
    let mut loops: Vec<Vec<(f32, f32)>> = Vec::new();
    for start in keys {
        if seen.contains(&start) || loops.len() >= 4 * MAX_CONTOURS {
            continue;
        }
        let mut lp = Vec::new();
        let (mut prev, mut cur) = (start, start);
        loop {
            seen.insert(cur);
            lp.push(pos[&cur]);
            let next = adj[&cur]
                .iter()
                .copied()
                .find(|k| *k != prev && !seen.contains(k));
            match next {
                Some(k) => {
                    prev = cur;
                    cur = k;
                }
                None => break,
            }
            if lp.len() > 4 * GRID * GRID {
                break; // cannot happen on a 128 grid; hard stop (CWE-835)
            }
        }
        if lp.len() >= 3 {
            loops.push(lp);
        }
    }
    // Holes are loops inside an odd number of other loops; keep exteriors only.
    let mut ext: Vec<(f32, Vec<(f32, f32)>)> = Vec::new();
    for (i, lp) in loops.iter().enumerate() {
        let p = lp[0];
        let depth = loops
            .iter()
            .enumerate()
            .filter(|(j, o)| *j != i && inside(p, o))
            .count();
        if depth % 2 == 0 {
            ext.push((area(lp).abs(), simplify(lp)));
        }
    }
    ext.sort_by(|a, b| b.0.total_cmp(&a.0));
    ext.truncate(MAX_CONTOURS);
    ext.into_iter()
        .map(|(_, mut c)| {
            c.truncate(MAX_POINTS);
            c
        })
        .collect()
}

/// Even-odd point-in-polygon test.
fn inside(p: (f32, f32), poly: &[(f32, f32)]) -> bool {
    let mut c = false;
    let n = poly.len();
    for i in 0..n {
        let (a, b) = (poly[i], poly[(i + 1) % n]);
        if (a.1 > p.1) != (b.1 > p.1) && p.0 < (b.0 - a.0) * (p.1 - a.1) / (b.1 - a.1) + a.0 {
            c = !c;
        }
    }
    c
}

/// Shoelace area (signed).
fn area(poly: &[(f32, f32)]) -> f32 {
    let n = poly.len();
    (0..n)
        .map(|i| poly[i].0 * poly[(i + 1) % n].1 - poly[(i + 1) % n].0 * poly[i].1)
        .sum::<f32>()
        / 2.0
}

/// Douglas-Peucker on a closed loop (split at the first point and the point farthest from it).
fn simplify(lp: &[(f32, f32)]) -> Vec<(f32, f32)> {
    fn dp(pts: &[(f32, f32)], out: &mut Vec<(f32, f32)>) {
        let (a, b) = (pts[0], pts[pts.len() - 1]);
        let (dx, dy) = (b.0 - a.0, b.1 - a.1);
        let len = (dx * dx + dy * dy).sqrt().max(1e-9);
        let (mut best, mut bi) = (0f32, 0usize);
        for (i, p) in pts.iter().enumerate().take(pts.len() - 1).skip(1) {
            let d = ((p.0 - a.0) * dy - (p.1 - a.1) * dx).abs() / len;
            if d > best {
                best = d;
                bi = i;
            }
        }
        if best > SIMPLIFY && bi > 0 {
            dp(&pts[..=bi], out);
            out.pop();
            dp(&pts[bi..], out);
        } else {
            out.push(a);
            out.push(b);
        }
    }
    let far = (1..lp.len())
        .max_by(|&i, &j| {
            let d = |k: usize| (lp[k].0 - lp[0].0).powi(2) + (lp[k].1 - lp[0].1).powi(2);
            d(i).total_cmp(&d(j))
        })
        .unwrap_or(0);
    if far == 0 {
        return lp.to_vec();
    }
    let mut closed = lp.to_vec();
    closed.push(lp[0]);
    let mut out = Vec::new();
    dp(&closed[..=far], &mut out);
    out.pop();
    dp(&closed[far..], &mut out);
    out.pop(); // drop the repeated first point
    out
}

/// Bilinear sample of the field at original pixel centres, threshold 0.5, clipped to the box; column-major RLE
/// starting with a background run (COCO-style uncompressed RLE).
fn bitmap(prob: &[f32], at: Placement, bbox_px: [f32; 4]) -> serde_json::Value {
    let (iw, ih) = (at.iw, at.ih);
    let x0 = bbox_px[0].floor().max(0.0) as usize;
    let y0 = bbox_px[1].floor().max(0.0) as usize;
    let x1 = (bbox_px[2].ceil() as usize).min(iw);
    let y1 = (bbox_px[3].ceil() as usize).min(ih);
    let sample = |x: usize, y: usize| -> bool {
        // original pixel centre -> grid lattice coordinate (cell centres at integers)
        let gx = ((x as f64 + 0.5) * at.r / 4.0 - 0.5) as f32;
        let gy = ((y as f64 + 0.5) * at.r / 4.0 - 0.5) as f32;
        let (fx, fy) = (gx.floor(), gy.floor());
        let (tx, ty) = (gx - fx, gy - fy);
        let (xi, yi) = (fx as i32, fy as i32);
        let v = val(prob, yi, xi) * (1.0 - tx) * (1.0 - ty)
            + val(prob, yi, xi + 1) * tx * (1.0 - ty)
            + val(prob, yi + 1, xi) * (1.0 - tx) * ty
            + val(prob, yi + 1, xi + 1) * tx * ty;
        v >= 0.5
    };
    let mut counts: Vec<u64> = Vec::new();
    let (mut cur, mut run) = (false, 0u64);
    for x in 0..iw {
        for y in 0..ih {
            let on = x >= x0 && x < x1 && y >= y0 && y < y1 && sample(x, y);
            if on != cur {
                counts.push(run);
                cur = on;
                run = 0;
            }
            run += 1;
        }
    }
    counts.push(run);
    serde_json::json!({ "size": [ih, iw], "counts": counts })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn square(x0: usize, y0: usize, x1: usize, y1: usize) -> Vec<f32> {
        let mut p = vec![0f32; GRID * GRID];
        for y in y0..y1 {
            for x in x0..x1 {
                p[y * GRID + x] = 1.0;
            }
        }
        p
    }

    #[test]
    fn square_gives_one_simplified_outline() {
        let ext = exteriors(&square(10, 20, 30, 40));
        assert_eq!(ext.len(), 1);
        assert!(ext[0].len() <= 8, "{} points", ext[0].len());
        let a = area(&ext[0]).abs();
        assert!((a - 400.0).abs() < 25.0, "area {a}");
    }

    #[test]
    fn two_pieces_and_hole() {
        let mut p = square(5, 5, 25, 25);
        for y in 10..20 {
            for x in 10..20 {
                p[y * GRID + x] = 0.0; // hole
            }
        }
        for y in 60..70 {
            for x in 60..70 {
                p[y * GRID + x] = 1.0;
            }
        }
        let ext = exteriors(&p);
        assert_eq!(ext.len(), 2, "hole must not be reported as a piece");
        assert!(area(&ext[0]).abs() > area(&ext[1]).abs());
    }

    #[test]
    fn edges_and_nan_are_safe() {
        let mut p = square(0, 0, GRID, GRID);
        p[5] = f32::NAN;
        let ext = exteriors(&p);
        assert!(!ext.is_empty());
        assert!(exteriors(&vec![0f32; GRID * GRID]).is_empty());
    }

    #[test]
    fn bitmap_rle_counts_cover_image_and_clip_to_box() {
        let at = Placement {
            r: 1.0,
            iw: 64,
            ih: 32,
        };
        let v = bitmap(&square(0, 0, GRID, GRID), at, [8.0, 4.0, 16.0, 12.0]);
        let counts: Vec<u64> = v["counts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_u64().unwrap())
            .collect();
        assert_eq!(counts.iter().sum::<u64>(), 64 * 32);
        let on: u64 = counts.iter().skip(1).step_by(2).sum();
        assert_eq!(on, 8 * 8);
        assert_eq!(v["size"], serde_json::json!([32, 64]));
    }

    #[test]
    fn format_allow_list() {
        assert_eq!(MaskFormat::parse("polygons"), Some(MaskFormat::Polygons));
        assert!(MaskFormat::parse("merged").is_none());
        assert!(MaskFormat::parse("../x").is_none());
    }
}
