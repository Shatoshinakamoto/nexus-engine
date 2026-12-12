//! Reference port of Find-Duplicates (with Get-Levenshtein and Get-NormalizedName inside it):
//! what a good agent run produces. CI uses it to test the pipeline without an agent.
#![allow(non_snake_case)]

use crate::ps::Output;

/// PowerShell's ($name.Trim().ToLowerInvariant() -split '\s+' | Where-Object { $_ }) -join ' ',
/// as UTF-16 code units: that's what .Length and $s[$i] count.
fn normalize(name: &str) -> Vec<u16> {
    let mut out = Vec::with_capacity(name.len());
    for word in name.split(char::is_whitespace).filter(|w| !w.is_empty()) {
        if !out.is_empty() {
            out.push(u16::from(b' '));
        }
        for c in word.chars() {
            // ToLowerInvariant maps one character to one character
            let mut lower = c.to_lowercase();
            let c = match (lower.next(), lower.next()) {
                (Some(l), None) => l,
                _ => c,
            };
            out.extend_from_slice(c.encode_utf16(&mut [0; 2]));
        }
    }
    out
}

pub fn Find_Duplicates(names: Vec<String>, maxDistance: i64) -> Result<Output<[i64; 2]>, String> {
    if maxDistance < 0 {
        return Ok(Output(Vec::new()));
    }
    let clean: Vec<Vec<u16>> = names.iter().map(|n| normalize(n)).collect();
    Ok(Output(pairs(&clean, maxDistance as usize).into_iter().map(|(i, j)| [i as i64, j as i64]).collect()))
}

/// Edit distance, one row on the shorter side, common prefix and suffix skipped.
fn distance<T: PartialEq>(a: &[T], b: &[T], row: &mut Vec<usize>) -> usize {
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (a, b) = (&a[prefix..], &b[prefix..]);
    let suffix = a.iter().rev().zip(b.iter().rev()).take_while(|(x, y)| x == y).count();
    let (a, b) = (&a[..a.len() - suffix], &b[..b.len() - suffix]);
    let (long, short) = if a.len() >= b.len() { (a, b) } else { (b, a) };
    if short.is_empty() {
        return long.len();
    }
    row.clear();
    row.extend(0..=short.len());
    for (i, ca) in long.iter().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, cb) in short.iter().enumerate() {
            let above = row[j + 1];
            row[j + 1] = (above + 1).min(row[j] + 1).min(diagonal + usize::from(ca != cb));
            diagonal = above;
        }
    }
    row[short.len()]
}

/// All (i, j) with i < j and distance <= max, in the original loop order, spread over threads.
fn pairs<T: PartialEq + Sync>(clean: &[Vec<T>], max: usize) -> Vec<(usize, usize)> {
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get()).min(clean.len().max(1));
    let mut found: Vec<(usize, usize)> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..threads)
            .map(|t| {
                s.spawn(move || {
                    let mut row = Vec::new();
                    let mut out = Vec::new();
                    for i in (t..clean.len()).step_by(threads) {
                        for j in i + 1..clean.len() {
                            if clean[i].len().abs_diff(clean[j].len()) <= max && distance(&clean[i], &clean[j], &mut row) <= max {
                                out.push((i, j));
                            }
                        }
                    }
                    out
                })
            })
            .collect();
        workers.into_iter().flat_map(|w| w.join().expect("worker panicked")).collect()
    });
    found.sort_unstable();
    found
}
