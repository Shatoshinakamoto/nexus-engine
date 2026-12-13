use pyo3::prelude::*;
use std::collections::HashMap;

#[pyfunction]
#[pyo3(signature = (names, max_distance = 2))]
fn find_duplicates(names: Vec<String>, max_distance: i64) -> PyResult<Vec<(i64, i64)>> {
    let clean: Vec<String> = names.iter().map(|n| normalize(n)).collect();
    let mut pairs: Vec<(i64, i64)> = Vec::new();
    for i in 0..clean.len() {
        for j in i + 1..clean.len() {
            if levenshtein(&clean[i], &clean[j]) <= max_distance {
                pairs.push((i as i64, j as i64));
            }
        }
    }
    Ok(pairs)
}

fn levenshtein(a: &str, b: &str) -> i64 {
    if a.len() < b.len() {
        return levenshtein(b, a);
    }
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let mut previous = (0..=b_chars.len()).collect::<Vec<i64>>();
    for (i, ca) in a_chars.iter().enumerate().skip(1) {
        let mut current = vec![i as i64];
        for (j, cb) in b_chars.iter().enumerate().skip(1) {
            let cost = if ca == cb { 0 } else { 1 };
            current.push(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost));
        }
        previous = current;
    }
    previous[b_chars.len()]
}

fn normalize(name: &str) -> String {
    name.to_lowercase().split_whitespace().collect::<Vec<&str>>().join(" ")
}

fn min(a: i64, b: i64, c: i64) -> i64 {
    a.min(b).min(c)
}

#[pymodule]
fn fa_fuzzy_find_duplicates(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(find_duplicates, m)?)?;
    Ok(())
}
