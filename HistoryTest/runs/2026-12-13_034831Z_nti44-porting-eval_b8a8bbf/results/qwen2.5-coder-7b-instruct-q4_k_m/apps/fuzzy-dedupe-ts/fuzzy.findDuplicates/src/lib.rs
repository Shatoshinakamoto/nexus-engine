use napi::bindgen_prelude::*;
use napi_derive::napi;
use std::cmp;

#[napi(js_name = "findDuplicates", catch_unwind)]
#[allow(unused_variables)]
pub fn find_duplicates(names: Vec<String>, max_distance: Option<f64>) -> Result<Vec<Vec<f64>>> {
    let clean: Vec<String> = names.into_iter().map(normalize).collect();
    let mut pairs: Vec<Vec<f64>> = Vec::new();
    for i in 0..clean.len() {
        for j in i + 1..clean.len() {
            if levenshtein(&clean[i], &clean[j]) <= max_distance.unwrap_or(2.0) {
                pairs.push(vec![i as f64, j as f64]);
            }
        }
    }
    Ok(pairs)
}

fn normalize(s: String) -> String {
    s.to_lowercase()
}

fn levenshtein(a: &str, b: &str) -> f64 {
    if a.len() < b.len() {
        return levenshtein(b, a);
    }
    let a = a.encode_utf16().collect::<Vec<u16>>();
    let b = b.encode_utf16().collect::<Vec<u16>>();
    let mut previous = (0..=b.len()).collect::<Vec<f64>>();
    for i in 1..=a.len() {
        let mut current = vec![i as f64];
        for j in 1..=b.len() {
            current.push(cmp::min(
                previous[j] + 1.0,
                current[j - 1] + 1.0,
                previous[j - 1] + if a[i - 1] == b[j - 1] { 0.0 } else { 1.0 },
            ));
        }
        previous = current;
    }
    previous[b.len()]
}
