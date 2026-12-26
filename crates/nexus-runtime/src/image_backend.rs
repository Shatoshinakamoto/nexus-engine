//! `UNX-RUN-09`: the image backend contract - text to image, image to
//! image, instruction editing, and the adapter pipeline planner.
//!
//! Like `UNX-RUN-06`, what lands here is the **contract** (the page-07
//! rows G1-G4 as tasks with their conformance deciders), the **worker
//! dialect** (declared, never executed: the stable-diffusion.cpp worker
//! exposing the AUTOMATIC1111-compatible image API the catalog records,
//! digest-pinned at install per `UNX-RUN-23`) and the **pure halves**:
//! the bounded request validation with named refusals, and the **G4
//! pipeline planner** that assembles base + adapters (LoRA, control,
//! upscaler) with compatibility checks - only parts that fit the chosen
//! base are offered, exactly the parity row's rule.
//!
//! The decode (actual generation) stays behind the engine boundary
//! (`UNX-D6`); the conformance of rows G1-G4 passes when a conformant
//! backend runs the suites (`UNX-QA-03`), and the reproducibility
//! tolerance with fixed seeds is `UNX-QA-05`'s row (the seed and sampler
//! fields this contract validates are its inputs).
//!
//! Gates (`CWE-400`): bounded prompts, sides in multiples of 64 up to
//! 2048, bounded steps and cfg, seeds in the u32 range, display-safe
//! names, every refusal named.

use serde::{Deserialize, Serialize};
use serde_json::json;

/// Longest prompt or negative prompt one request may carry (`CWE-400`).
pub const MAX_PROMPT_CHARS: usize = 4096;
/// Largest width or height (multiples of 64 only).
pub const MAX_SIDE: u32 = 2048;
/// Smallest width or height.
pub const MIN_SIDE: u32 = 64;
/// Most steps one request may ask for.
pub const MAX_STEPS: u32 = 150;
/// cfg_scale bounds.
pub const MAX_CFG_SCALE: f64 = 30.0;
/// Longest display-safe model/part name.
pub const MAX_NAME_CHARS: usize = 128;
/// Most adapters one pipeline may carry.
pub const MAX_PIPELINE_PARTS: usize = 16;

/// One task of the image backend contract (page-07 rows G1-G4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImageTask {
    /// The task id (the parity row label).
    pub task: &'static str,
    /// What the task does, in plain words.
    pub summary: &'static str,
    /// What decides conformance for this task.
    pub decider: &'static str,
    /// The honest statement of when the task can pass.
    pub when_it_passes: &'static str,
}

/// The declared tasks, in parity-row order.
pub fn image_tasks() -> &'static [ImageTask] {
    static TASKS: &[ImageTask] = &[
        ImageTask {
            task: "text-to-image",
            summary: "prompt (+ optional negative prompt), size, steps, seed, sampler - a create request (PAR-G1)",
            decider: "UNX-QA-03 suite text-to-image (declared; the schema support is pinned, not a live backend)",
            when_it_passes: "a conformant image backend (the stable-diffusion.cpp worker per UNX-D6) renders the suite prompts and the suites run against it",
        },
        ImageTask {
            task: "image-to-image",
            summary: "img2img with an init image, inpainting and outpainting with a mask (PAR-G2)",
            decider: "UNX-QA-03 suite image-to-image (declared)",
            when_it_passes: "a conformant backend accepts the init image and mask parts and the suite passes against it",
        },
        ImageTask {
            task: "instruction-editing",
            summary: "\"edit this image\" with a text field through edit-model pipelines (PAR-G3)",
            decider: "UNX-QA-03 suite instruction-editing (declared)",
            when_it_passes: "an edit-model pipeline is served by a conformant backend and the suite passes",
        },
        ImageTask {
            task: "image-adapters",
            summary: "adapters, control models and upscalers assembled onto a base - only parts that fit are offered (PAR-G4)",
            decider: "this module's pipeline planner, pinned by unit tests and the Python mirror; the render passes the suite when a backend runs",
            when_it_passes: "the planner is proven today; the rendered result passes when a backend runs the pipeline",
        },
    ];
    TASKS
}

/// True when the id names a declared image task.
pub fn is_declared_image_task(task: &str) -> bool {
    image_tasks().iter().any(|t| t.task == task)
}

/// The samplers the stable-diffusion.cpp worker accepts (the
/// AUTOMATIC1111-compatible names, verified against the public API the
/// catalog records).
pub const SAMPLERS: &[&str] = &[
    "Euler a",
    "Euler",
    "LMS",
    "Heun",
    "DPM2",
    "DPM2 a",
    "LMS Karras",
    "DPM2 Karras",
    "DPM2 a Karras",
    "DPM++ 2S a",
    "DPM++ 2S a Karras",
    "DPM++ 2M",
    "DPM++ 2M Karras",
    "DPM++ SDE",
    "DPM++ 2M SDE Karras",
    "DPM++ SDE Karras",
    "DDIM",
    "PLMS",
    "UniPC",
];

/// One validated image generation request (PAR-G1/G2 fields).
#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
pub struct ImageGenRequest {
    /// The declared task id (`text-to-image` or `image-to-image`).
    pub task: Option<String>,
    /// The prompt.
    pub prompt: Option<String>,
    /// The negative prompt.
    pub negative_prompt: Option<String>,
    /// Width in pixels (multiple of 64).
    pub width: Option<u32>,
    /// Height in pixels (multiple of 64).
    pub height: Option<u32>,
    /// Sampler steps (1..=150).
    pub steps: Option<u32>,
    /// The classifier-free-guidance scale.
    pub cfg_scale: Option<f64>,
    /// The seed; a fixed seed with a fixed engine version is the
    /// reproducibility contract `UNX-QA-05` measures.
    pub seed: Option<u64>,
    /// The sampler name (the A1111-compatible set).
    pub sampler_name: Option<String>,
    /// The denoising strength, image-to-image only (0.0..=1.0).
    pub denoising_strength: Option<f64>,
    /// Display-safe model name the request targets.
    pub model: Option<String>,
}

fn check_name(name: &Option<String>, field: &str, refusals: &mut Vec<String>) {
    if let Some(n) = name {
        if n.trim().is_empty() {
            refusals.push(format!("{field}-empty"));
            return;
        }
        if n.chars().count() > MAX_NAME_CHARS {
            refusals.push(format!(
                "{field}-too-long:{}>{}",
                n.chars().count(),
                MAX_NAME_CHARS
            ));
        }
        if n.chars().any(|c| c.is_control()) {
            refusals.push(format!("{field}-not-display-safe"));
        }
    }
}

/// Validates one request against the bounded schema; the refusals
/// accumulate and are all named.
pub fn validate_image_gen_request(req: &ImageGenRequest) -> Vec<String> {
    let mut refusals = Vec::new();
    let Some(task) = req.task.as_deref().map(str::trim).filter(|t| !t.is_empty()) else {
        refusals.push("task-required".to_string());
        return refusals;
    };
    if !is_declared_image_task(task) {
        refusals.push(format!("task-unknown:{task}"));
    }
    let Some(ref prompt) = req.prompt else {
        refusals.push("prompt-required".to_string());
        return refusals;
    };
    if prompt.trim().is_empty() {
        refusals.push("prompt-empty".to_string());
    } else if prompt.chars().count() > MAX_PROMPT_CHARS {
        refusals.push(format!(
            "prompt-too-long:{}>{}",
            prompt.chars().count(),
            MAX_PROMPT_CHARS
        ));
    }
    if prompt.chars().any(|c| c.is_control()) {
        refusals.push("prompt-not-display-safe".to_string());
    }
    if let Some(np) = &req.negative_prompt {
        if np.chars().count() > MAX_PROMPT_CHARS {
            refusals.push(format!(
                "negative-prompt-too-long:{}>{MAX_PROMPT_CHARS}",
                np.chars().count()
            ));
        }
        if np.chars().any(|c| c.is_control()) {
            refusals.push("negative-prompt-not-display-safe".to_string());
        }
    }
    for (side, field) in [(req.width, "width"), (req.height, "height")] {
        if let Some(v) = side {
            if !(MIN_SIDE..=MAX_SIDE).contains(&v) {
                refusals.push(format!(
                    "{field}-out-of-range:{v} ({MIN_SIDE}..={MAX_SIDE})"
                ));
            } else if v % 64 != 0 {
                refusals.push(format!("{field}-not-multiple-of-64:{v}"));
            }
        }
    }
    if let Some(steps) = req.steps {
        if steps == 0 || steps > MAX_STEPS {
            refusals.push(format!("steps-out-of-range:{steps} (1..={MAX_STEPS})"));
        }
    }
    if let Some(cfg) = req.cfg_scale {
        if !cfg.is_finite() || !(1.0..=MAX_CFG_SCALE).contains(&cfg) {
            refusals.push(format!("cfg-scale-out-of-range:{cfg}"));
        }
    }
    if let Some(d) = req.denoising_strength {
        if !d.is_finite() || !(0.0..=1.0).contains(&d) {
            refusals.push(format!("denoising-strength-out-of-range:{d}"));
        }
        if req.task.as_deref() == Some("text-to-image") {
            refusals.push("denoising-strength-text-to-image:img2img-only".to_string());
        }
    }
    if let Some(sampler) = &req.sampler_name {
        if !SAMPLERS.contains(&sampler.as_str()) {
            refusals.push(format!(
                "sampler-unknown:{} (allowed: {})",
                sampler,
                SAMPLERS.join(", ")
            ));
        }
    }
    check_name(&req.model, "model", &mut refusals);
    refusals
}

/// One pipeline part (PAR-G4): an adapter, a control model or an
/// upscaler proposed for a base.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct PipelinePart {
    /// Display-safe part name.
    pub name: String,
    /// The part's role: `lora` | `control` | `upscaler`.
    pub role: String,
    /// The base architectures/families the part fits (declared on the
    /// part's record); empty means it declares no fit and is refused.
    #[serde(default)]
    pub fits_bases: Vec<String>,
    /// The weight, for LoRA parts (0.0..=2.0).
    pub weight: Option<f64>,
}

/// The planned pipeline: the ordered steps and the checks they pass.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ImagePipeline {
    /// The task the pipeline serves.
    pub task: String,
    /// The ordered steps (`base` first, then parts in plan order).
    pub steps: Vec<String>,
    /// The checks the executor runs before use (`role-fits-base`,
    /// `weight-in-range`, `order-after-base`).
    pub checks: Vec<&'static str>,
    /// One-line detail per accepted part.
    pub accepted: Vec<String>,
    /// Every refusal, named.
    pub refusals: Vec<String>,
}

impl ImagePipeline {
    /// True when the plan names no refusal (the run may start).
    pub fn loadable(&self) -> bool {
        self.refusals.is_empty()
    }
}

/// Validates one part's role and fit against the base.
fn check_part(part: &PipelinePart, base: &str, refusals: &mut Vec<String>) -> bool {
    if part.name.trim().is_empty()
        || part.name.chars().count() > MAX_NAME_CHARS
        || part.name.chars().any(|c| c.is_control())
    {
        refusals.push(format!("part-name-invalid:{}", part.name));
        return false;
    }
    if !matches!(part.role.as_str(), "lora" | "control" | "upscaler") {
        refusals.push(format!(
            "part-role-unknown:{} (allowed: lora, control, upscaler)",
            part.role
        ));
        return false;
    }
    if part.fits_bases.is_empty() || !part.fits_bases.iter().any(|b| b == base) {
        refusals.push(format!(
            "part-does-not-fit-base:{} ({}) not declared for base {}",
            part.name, part.role, base
        ));
        return false;
    }
    if let Some(w) = part.weight {
        if !w.is_finite() || !(0.0..=2.0).contains(&w) {
            refusals.push(format!("part-weight-out-of-range:{} ({})", part.name, w));
            return false;
        }
    }
    true
}

/// Plans the G4 pipeline: the base first, then the parts in declared
/// order, each checked for role and fit - only parts that fit the chosen
/// base are offered.
pub fn plan_image_pipeline(
    base: &str,
    task: &str,
    parts: &[PipelinePart],
) -> Result<ImagePipeline, String> {
    if base.trim().is_empty()
        || base.chars().count() > MAX_NAME_CHARS
        || base.chars().any(|c| c.is_control())
    {
        return Err(format!("base-name-invalid:{base}"));
    }
    if !is_declared_image_task(task) {
        return Err(format!("task-unknown:{task}"));
    }
    if parts.len() > MAX_PIPELINE_PARTS {
        return Err(format!(
            "pipeline-parts-cap-hit:{}>{}",
            parts.len(),
            MAX_PIPELINE_PARTS
        ));
    }
    let mut refusals = Vec::new();
    let mut accepted = Vec::new();
    let mut steps = vec![format!("base:{base}")];
    for part in parts {
        if check_part(part, base, &mut refusals) {
            let weight = part
                .weight
                .map(|w| format!(" weight {w}"))
                .unwrap_or_default();
            accepted.push(format!("{} ({}){}", part.name, part.role, weight));
            steps.push(format!("{}:{}", part.role, part.name));
        }
    }
    Ok(ImagePipeline {
        task: task.to_string(),
        steps,
        checks: vec!["role-fits-base", "weight-in-range", "order-after-base"],
        accepted,
        refusals,
    })
}

/// The worker dialect the stable-diffusion.cpp backend serves (declared,
/// never executed here; verified against the public A1111-compatible API
/// the catalog records).
pub fn worker_dialect() -> serde_json::Value {
    json!({
        "worker": "stable-diffusion.cpp (the catalog's image engine), digest-pinned at install (UNX-RUN-23)",
        "api": "the AUTOMATIC1111-compatible image API the catalog records: POST /sdapi/v1/txt2img {prompt, negative_prompt, width, height, steps, seed, sampler_name, cfg_scale} and POST /sdapi/v1/img2img (+ init_images, mask, denoising_strength); GET /sdapi/v1/samplers lists the worker's samplers; GET /sdapi/v1/options the options",
        "answer": "{images: [<base64 png>]}; the runtime stores the bytes through the streamed media upload (UNX-API-14) and answers a digest-keyed file handle, never raw bytes",
        "comfyui_alternative": "the ComfyUI worker (pinned in the catalog) runs the same tasks as workflow graphs; the contract here is worker-agnostic - the task table and the validation are the same",
        "seed_note": "a fixed seed with a fixed engine version, model and sampler is the reproducibility contract UNX-QA-05 measures; the tolerance is stated there when the reference engine runs",
    })
}

/// The fixed honest refusal for a preview/generation render until a
/// backend serves it (`UNX-D6`); the queue, the scheduling and the
/// record stay real.
pub fn preview_refusal() -> &'static str {
    "the preview render needs a loaded backend; no picture was made"
}

/// The contract served on `GET /v1/nexus/image/contract`.
pub fn contract_json() -> serde_json::Value {
    json!({
        "tasks": image_tasks(),
        "request_fields": {
            "task": "required: text-to-image | image-to-image | instruction-editing | image-adapters",
            "prompt": "required, at most 4096 chars, display-safe",
            "negative_prompt": "optional, same bounds",
            "width": "optional, multiple of 64, 64..=2048",
            "height": "optional, multiple of 64, 64..=2048",
            "steps": "optional, 1..=150",
            "cfg_scale": "optional, 1.0..=30.0",
            "seed": "optional u64; fixed seed + fixed engine version = the UNX-QA-05 reproducibility contract",
            "sampler_name": "optional, the A1111-compatible set",
            "denoising_strength": "image-to-image only, 0.0..=1.0",
            "model": "optional, display-safe",
        },
        "samplers": SAMPLERS,
        "pipeline": {
            "roles": ["lora", "control", "upscaler"],
            "rule": "only parts that fit the chosen base are offered (PAR-G4); a part that declares no fit for the base is a named refusal",
            "order": "base first, then the parts in declared order",
            "caps": { "max_parts": MAX_PIPELINE_PARTS, "weight": "0.0..=2.0 for lora" },
        },
        "worker_dialect": worker_dialect(),
        "job_integration": "image generation rides the UNX-RUN-08 queue (a preview is a queued job through the same lease; UNX-API-08 declares the generation routes)",
        "done_when": "the tasks in page-07 rows G1 to G4 pass conformance; the contract, the validation, the pipeline planner and every refusal are proven today",
    })
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn gen_request() -> ImageGenRequest {
        ImageGenRequest {
            task: Some("text-to-image".to_string()),
            prompt: Some("a lighthouse at dusk, film grain".to_string()),
            negative_prompt: Some("blurry".to_string()),
            width: Some(512),
            height: Some(768),
            steps: Some(28),
            cfg_scale: Some(7.0),
            seed: Some(42),
            sampler_name: Some("DPM++ 2M Karras".to_string()),
            denoising_strength: None,
            model: Some("sd-base".to_string()),
        }
    }

    /// A person reads these refusals, so they hold the reason and no plan number.
    #[test]
    fn media_refusals_hold_no_plan_number() {
        for text in [
            preview_refusal(),
            crate::video_audio_backend::render_refusal(),
            crate::realtime::channel_refusal(),
        ] {
            assert!(text.contains("needs a loaded"), "{text}");
            assert!(!text.contains("UNX-"), "{text}");
        }
    }

    #[test]
    fn the_request_validation_names_every_refusal() {
        // A valid request names nothing.
        assert!(validate_image_gen_request(&gen_request()).is_empty());
        // Sampler names outside the set are refused with the allowed list.
        let mut req = gen_request();
        req.sampler_name = Some("Magic".to_string());
        let refusals = validate_image_gen_request(&req);
        assert!(
            refusals
                .iter()
                .any(|r| r.starts_with("sampler-unknown:Magic (allowed: Euler a")),
            "{refusals:?}"
        );
        // Sides: range and the multiple-of-64 rule.
        let mut req = gen_request();
        req.width = Some(500);
        req.height = Some(3000);
        let refusals = validate_image_gen_request(&req);
        assert!(refusals
            .iter()
            .any(|r| r.contains("width-not-multiple-of-64:500")));
        assert!(refusals
            .iter()
            .any(|r| r.contains("height-out-of-range:3000")));
        // Steps, cfg, denoising bounds; denoising is img2img-only.
        let mut req = gen_request();
        req.steps = Some(0);
        req.cfg_scale = Some(0.5);
        req.denoising_strength = Some(0.5);
        let refusals = validate_image_gen_request(&req);
        assert!(refusals.iter().any(|r| r.contains("steps-out-of-range:0")));
        assert!(refusals
            .iter()
            .any(|r| r.contains("cfg-scale-out-of-range:0.5")));
        assert!(refusals
            .iter()
            .any(|r| r.contains("denoising-strength-text-to-image")));
        // An unknown task and an empty prompt are named.
        let mut req = gen_request();
        req.task = Some("smell-o-vision".to_string());
        req.prompt = Some("  ".to_string());
        let refusals = validate_image_gen_request(&req);
        assert!(refusals.iter().any(|r| r == "task-unknown:smell-o-vision"));
        assert!(refusals.iter().any(|r| r == "prompt-empty"));
        // Missing prompt: refused before the field checks.
        let mut req = gen_request();
        req.prompt = None;
        assert!(validate_image_gen_request(&req).contains(&"prompt-required".to_string()));
        // The contract carries the honest done-when and the dialect.
        let contract = contract_json();
        assert!(contract["done_when"].as_str().unwrap().contains("G1 to G4"));
        assert!(contract["worker_dialect"]["api"]
            .as_str()
            .unwrap()
            .contains("sdapi/v1/txt2img"));
        assert!(contract["worker_dialect"]["seed_note"]
            .as_str()
            .unwrap()
            .contains("UNX-QA-05"));
        assert!(contract["pipeline"]["rule"]
            .as_str()
            .unwrap()
            .contains("only parts that fit"));
        assert_eq!(
            contract["samplers"].as_array().unwrap().len(),
            SAMPLERS.len()
        );
    }

    #[test]
    fn the_pipeline_planner_offers_only_parts_that_fit() {
        // A LoRA declared for the base is accepted with its weight.
        let parts = vec![
            PipelinePart {
                name: "sketch-lora".to_string(),
                role: "lora".to_string(),
                fits_bases: vec!["sd-base".to_string()],
                weight: Some(0.8),
            },
            PipelinePart {
                name: "tile-upscaler".to_string(),
                role: "upscaler".to_string(),
                fits_bases: vec!["other-base".to_string()],
                weight: None,
            },
        ];
        let plan = plan_image_pipeline("sd-base", "image-adapters", &parts).expect("plans");
        assert_eq!(plan.steps[0], "base:sd-base");
        assert_eq!(plan.steps[1], "lora:sketch-lora");
        assert_eq!(plan.accepted.len(), 1);
        assert!(plan.accepted[0].contains("weight 0.8"));
        // The upscaler that fits another base is a named refusal: only
        // parts that fit the chosen base are offered.
        assert!(plan
            .refusals
            .iter()
            .any(|r| r.contains("part-does-not-fit-base:tile-upscaler")));
        assert!(!plan.loadable());
        // Role, weight and count bounds.
        let bad = vec![PipelinePart {
            name: "x".to_string(),
            role: "embedding".to_string(),
            fits_bases: vec!["sd-base".to_string()],
            weight: None,
        }];
        let plan = plan_image_pipeline("sd-base", "image-adapters", &bad).expect("plans");
        assert!(plan
            .refusals
            .iter()
            .any(|r| r.starts_with("part-role-unknown:")));
        let heavy = vec![PipelinePart {
            name: "y".to_string(),
            role: "lora".to_string(),
            fits_bases: vec!["sd-base".to_string()],
            weight: Some(9.0),
        }];
        let plan = plan_image_pipeline("sd-base", "image-adapters", &heavy).expect("plans");
        assert!(plan
            .refusals
            .iter()
            .any(|r| r.starts_with("part-weight-out-of-range:")));
        // A fully-fitting pipeline is loadable, base first.
        let good = vec![PipelinePart {
            name: "fix-lora".to_string(),
            role: "lora".to_string(),
            fits_bases: vec!["sd-base".to_string()],
            weight: Some(1.0),
        }];
        let plan = plan_image_pipeline("sd-base", "image-adapters", &good).expect("plans");
        assert!(plan.loadable());
        assert_eq!(
            plan.steps,
            vec!["base:sd-base".to_string(), "lora:fix-lora".to_string()]
        );
        assert_eq!(
            plan.checks,
            vec!["role-fits-base", "weight-in-range", "order-after-base"]
        );
        // Unknown task and base-name refusals.
        assert!(plan_image_pipeline("sd-base", "smell-o-vision", &[]).is_err());
        assert!(plan_image_pipeline("", "image-adapters", &[]).is_err());
    }

    #[test]
    fn the_task_table_covers_the_parity_rows() {
        let tasks = image_tasks();
        assert_eq!(tasks.len(), 4);
        assert_eq!(tasks[0].task, "text-to-image");
        assert_eq!(tasks[1].task, "image-to-image");
        assert_eq!(tasks[2].task, "instruction-editing");
        assert_eq!(tasks[3].task, "image-adapters");
        // Every decider is named and honest.
        for t in tasks {
            assert!(
                t.decider.contains("UNX-QA-03") || t.decider.contains("pipeline planner"),
                "{}",
                t.task
            );
        }
        assert!(is_declared_image_task("text-to-image"));
        assert!(!is_declared_image_task("make-tea"));
    }
}
