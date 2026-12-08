//! `UNX-RUN-16`: the vision-encoder backend contract - image embeddings and
//! zero-shot labels.
//!
//! The decode half of the row (an actual image encoder producing
//! embeddings) stays behind the engine boundary (`UNX-D6`), like the
//! generation-heavy suites of `UNX-RUN-05`. What lands here is the
//! contract and the pure half, both testable today:
//!
//! - the **task contract** for `image-feature-extraction` (image to
//!   vector) and `zero-shot-image-classification` (image and labels to
//!   scores), the page-03 task ids the tagger already knows
//!   (`nexus_detect::tagger`), with the honest statement of when each can
//!   pass conformance;
//! - the **pure zero-shot scoring**: cosine similarities between one image
//!   embedding and the label embeddings, softmax-normalised so the labels
//!   sum to 1 - deterministic, bounded, mirror-checked. Vectors arrive as
//!   data from the caller's encoder (the index never computes one, the
//!   `UNX-RUN-14` rule);
//! - the **"cannot see" flip** (`DR-15`, handed over in redesign plan
//!   section 11.5): a model record grounds images exactly when its task
//!   list carries a vision task - the indicator the desktop renders is
//!   this pure function of the record, never a guess.
//!
//! Gates (`CWE-400`): at most 1024 labels, 4096 dimensions, finite values
//! only, non-zero vectors, display-safe label names of bounded length,
//! every refusal named.

use serde::Serialize;
use serde_json::json;

/// Most labels one zero-shot query may carry (`CWE-400`).
pub const MAX_ZERO_SHOT_LABELS: usize = 1024;
/// Largest vector dimension accepted (the `UNX-RUN-14` gate).
pub const MAX_VECTOR_DIMS: usize = 4096;
/// Longest label name kept (display-safe check applies).
pub const MAX_LABEL_CHARS: usize = 128;

/// One task of the vision-encoder contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VisionTask {
    /// The page-03 task id.
    pub task: &'static str,
    /// What the task maps, in plain words.
    pub meaning: &'static str,
    /// The honest statement of when the task's conformance can pass.
    pub when_it_passes: &'static str,
}

/// The declared vision tasks, in contract order.
pub fn vision_tasks() -> &'static [VisionTask] {
    static TASKS: &[VisionTask] = &[
        VisionTask {
            task: "image-feature-extraction",
            meaning: "an image becomes one embedding vector the index and the scorer consume",
            when_it_passes: "conformance passes when the vision encoder backend is wired (UNX-D6); the vector gates and the scoring below are testable today",
        },
        VisionTask {
            task: "zero-shot-image-classification",
            meaning: "an image embedding ranks candidate labels by softmax-normalised cosine, no task-specific training",
            when_it_passes: "conformance passes when a backend serves image embeddings; the scoring half runs today on supplied vectors",
        },
    ];
    TASKS
}

/// The `DR-15` "cannot see" flip: a model record grounds images exactly
/// when its task list carries a vision task. Pure, so the desktop
/// indicator is a function of the record, never a guess.
pub fn grounds_images(tasks: &[String]) -> bool {
    const VISION_TASKS: &[&str] = &[
        "image-text-to-text",
        "visual-question-answering",
        "image-feature-extraction",
        "zero-shot-image-classification",
        "image-to-text",
        "zero-shot-object-detection",
    ];
    tasks.iter().any(|t| VISION_TASKS.contains(&t.as_str()))
}

/// One scored label of a zero-shot answer.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LabeledScore {
    /// The label, as given (display-safe: control characters are refused
    /// upstream, the name is length-capped here).
    pub label: String,
    /// The cosine similarity, before the softmax.
    pub similarity: f32,
    /// The softmax-normalised score (labels sum to 1).
    pub score: f32,
    /// The rank, 1-based.
    pub rank: usize,
}

fn dot(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b.iter()).map(|(x, y)| x * y).sum()
}

fn norm(v: &[f32]) -> f32 {
    dot(v, v).sqrt()
}

fn sane_vector(v: &[f32]) -> Result<(), String> {
    if v.is_empty() || v.len() > MAX_VECTOR_DIMS {
        return Err(format!("vector-dims-refused:{}", v.len()));
    }
    if v.iter().any(|x| !x.is_finite()) {
        return Err("vector-not-finite".to_string());
    }
    if norm(v) == 0.0 {
        return Err("zero-vector".to_string());
    }
    Ok(())
}

fn sane_label(label: &str) -> Result<(), String> {
    if label.trim().is_empty() {
        return Err("empty-label".to_string());
    }
    if label.chars().count() > MAX_LABEL_CHARS {
        return Err(format!(
            "label-too-long:{}>{}",
            label.chars().count(),
            MAX_LABEL_CHARS
        ));
    }
    if label.chars().any(|c| c.is_control()) {
        return Err("label-not-display-safe".to_string());
    }
    Ok(())
}

/// Pure zero-shot classification over supplied embeddings: cosine
/// similarity between the image vector and each label vector, then a
/// softmax over the similarities (temperature 1.0) so the scores sum to 1.
/// Deterministic; ties break by label order.
pub fn zero_shot_classify(
    image_vector: &[f32],
    labels: &[(String, Vec<f32>)],
    k: usize,
) -> Result<Vec<LabeledScore>, String> {
    sane_vector(image_vector)?;
    if labels.is_empty() {
        return Err("labels-empty".to_string());
    }
    if labels.len() > MAX_ZERO_SHOT_LABELS {
        return Err(format!(
            "labels-cap-hit:{}>{}",
            labels.len(),
            MAX_ZERO_SHOT_LABELS
        ));
    }
    let mut sims: Vec<(String, f32)> = Vec::with_capacity(labels.len());
    for (label, vector) in labels {
        sane_label(label)?;
        sane_vector(vector)?;
        // All label vectors must share the image vector's dimension.
        if vector.len() != image_vector.len() {
            return Err(format!(
                "dimension-mismatch:{}!={}",
                vector.len(),
                image_vector.len()
            ));
        }
        let denom = norm(image_vector) * norm(vector);
        if denom == 0.0 {
            return Err("zero-vector".to_string());
        }
        sims.push((label.clone(), dot(vector, image_vector) / denom));
    }
    // Softmax over the similarities, in f32, max-subtracted for stability.
    let max_sim = sims
        .iter()
        .map(|(_, s)| *s)
        .fold(f32::NEG_INFINITY, f32::max);
    let exps: Vec<f32> = sims.iter().map(|(_, s)| (s - max_sim).exp()).collect();
    let total: f32 = exps.iter().sum();
    if total <= 0.0 || !total.is_finite() {
        return Err("scores-not-computable".to_string());
    }
    let mut scored: Vec<LabeledScore> = sims
        .into_iter()
        .zip(exps)
        .map(|((label, similarity), e)| LabeledScore {
            label,
            similarity,
            score: e / total,
            rank: 0,
        })
        .collect();
    scored.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(
                b.similarity
                    .partial_cmp(&a.similarity)
                    .unwrap_or(std::cmp::Ordering::Equal),
            )
    });
    let k = k.clamp(1, scored.len());
    for (i, s) in scored.iter_mut().enumerate() {
        s.rank = i + 1;
    }
    scored.truncate(k);
    Ok(scored)
}

/// The contract served on `GET /v1/nexus/vision/contract`.
pub fn contract_json() -> serde_json::Value {
    json!({
        "tasks": vision_tasks(),
        "grounds_images_rule": {
            "dr": "DR-15",
            "vision_tasks": [
                "image-text-to-text",
                "visual-question-answering",
                "image-feature-extraction",
                "zero-shot-image-classification",
                "image-to-text",
                "zero-shot-object-detection",
            ],
            "meaning": "a model record grounds images exactly when its tasks carry one of these; otherwise the desktop indicator reads that the model cannot see images",
        },
        "decode_status": "native CLIP backend (vision_clip.rs, UNX-RUN-16): POST /v1/nexus/vision/embed and zero-shot with a picture and text labels run in the runtime when a clip* folder is in the models directory; caller-supplied vectors still work (pure mode)",
        "caps": {
            "max_labels": MAX_ZERO_SHOT_LABELS,
            "max_vector_dims": MAX_VECTOR_DIMS,
            "max_label_chars": MAX_LABEL_CHARS,
        },
        "page03": "tasks image-feature-extraction and zero-shot-image-classification (docs/roadmap/universal-nxm/03-capability-and-tag-taxonomy.md)",
    })
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_shot_ranks_by_softmax_cosine_and_sums_to_one() {
        let image = vec![1.0, 0.0, 0.0];
        let labels = vec![
            ("river".to_string(), vec![0.9, 0.1, 0.0]),
            ("bedroom".to_string(), vec![0.0, 1.0, 0.0]),
            ("portrait".to_string(), vec![0.3, 0.0, 0.9]),
        ];
        let scores = zero_shot_classify(&image, &labels, 3).expect("scores");
        assert_eq!(scores.len(), 3);
        assert_eq!(scores[0].label, "river");
        assert_eq!(scores[0].rank, 1);
        assert!(scores[0].score > scores[1].score);
        assert!(scores[1].score > scores[2].score);
        let total: f32 = scores.iter().map(|s| s.score).sum();
        assert!((total - 1.0).abs() < 1e-5, "softmax sums to 1, got {total}");
        // The similarity equals the cosine (unit vectors here).
        assert!(
            (scores[0].similarity - 0.993_838_8f32).abs() < 1e-4,
            "{}",
            scores[0].similarity
        );
        // k caps the answer without changing the ranking.
        let top1 = zero_shot_classify(&image, &labels, 1).expect("scores");
        assert_eq!(top1.len(), 1);
        assert_eq!(top1[0].label, "river");
    }

    #[test]
    fn zero_shot_gates_refuse_by_name() {
        let image = vec![1.0, 0.0, 0.0];
        let labels = vec![("a".to_string(), vec![1.0, 0.0, 0.0])];
        assert!(zero_shot_classify(&image, &labels, 1).is_ok());
        // Dimension mismatch names both numbers.
        let odd = vec![("a".to_string(), vec![1.0, 2.0])];
        assert!(zero_shot_classify(&image, &odd, 1)
            .unwrap_err()
            .contains("dimension-mismatch:2!=3"));
        // Zero and non-finite vectors are refused.
        assert!(zero_shot_classify(&[0.0; 3], &labels, 1).unwrap_err() == "zero-vector");
        assert!(
            zero_shot_classify(&[f32::NAN, 1.0, 0.0], &labels, 1).unwrap_err()
                == "vector-not-finite"
        );
        // Empty labels refused; over the label cap refused.
        assert!(zero_shot_classify(&image, &[], 1).unwrap_err() == "labels-empty");
        let many: Vec<(String, Vec<f32>)> = (0..MAX_ZERO_SHOT_LABELS + 1)
            .map(|i| (format!("l{i}"), vec![1.0, 0.0, 0.0]))
            .collect();
        assert!(zero_shot_classify(&image, &many, 1)
            .unwrap_err()
            .starts_with("labels-cap-hit"));
        // Labels must be display-safe and bounded.
        assert!(
            zero_shot_classify(&image, &[("".to_string(), vec![1.0, 0.0, 0.0])], 1).unwrap_err()
                == "empty-label"
        );
        assert!(
            zero_shot_classify(&image, &[("bad\u{7}".to_string(), vec![1.0, 0.0, 0.0])], 1)
                .unwrap_err()
                .contains("label-not-display-safe")
        );
    }

    #[test]
    fn grounds_images_flips_only_on_vision_tasks() {
        assert!(grounds_images(&["image-text-to-text".to_string()]));
        assert!(grounds_images(&[
            "text-generation".to_string(),
            "image-feature-extraction".to_string()
        ]));
        assert!(!grounds_images(&["text-generation".to_string()]));
        assert!(!grounds_images(&[]));
        assert!(!grounds_images(&["text-to-image".to_string()]));
    }

    #[test]
    fn contract_names_the_tasks_and_the_flip_rule() {
        let contract = contract_json();
        let tasks = contract["tasks"].as_array().unwrap();
        assert_eq!(tasks.len(), 2);
        assert_eq!(tasks[0]["task"], "image-feature-extraction");
        assert_eq!(tasks[1]["task"], "zero-shot-image-classification");
        assert_eq!(contract["grounds_images_rule"]["dr"], "DR-15");
        assert!(contract["decode_status"]
            .as_str()
            .unwrap()
            .contains("native CLIP backend"));
        assert_eq!(contract["caps"]["max_labels"], 1024);
    }
}
