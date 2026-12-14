use napi::bindgen_prelude::*;
use napi_derive::napi;
use std::cmp::min;

#[napi(js_name = "findDuplicates", catch_unwind)]
#[allow(unused_variables)]
pub fn find_duplicates(names: Vec<String>, max_distance: Option<f64>) -> Result<Vec<Vec<f64>>> {
    let max_distance = max_distance.unwrap_or(2.0);
    let clean: Vec<String> = names.iter().map(|name| normalize(name)).collect();
    let mut pairs: Vec<Vec<f64>> = Vec::new();

    for i in 0..clean.len() {
        for j in i + 1..clean.len() {
            if levenshtein(&clean[i], &clean[j]) as f64 <= max_distance {
                pairs.push(vec![i as f64, j as f64]);
            }
        }
    }

    Ok(pairs)
}

fn normalize(s: &str) -> String {
    s.to_lowercase()
}

fn levenshtein(a: &str, b: &str) -> usize {
    if a.len() < b.len() {
        return levenshtein(b, a);
    }

    let a = a.as_bytes();
    let b = b.as_bytes();
    let len_a = a.len();
    let len_b = b.len();
    let mut previous = vec![0; len_b + 1];
    let mut current = vec![0; len_b + 1];

    for i in 0..=len_a {
        for j in 0..=len_b {
            if i == 0 {
                current[j] = j;
            } else if j == 0 {
                current[j] = i;
            } else {
                current[j] = min(
                    previous[j] + 1,
                    current[j - 1] + 1,
                    previous[j - 1] + if a[i - 1] == b[j - 1] { 0 } else { 1 },
                );
            }
        }
        previous = current.clone();
    }

    previous[len_b]
}
