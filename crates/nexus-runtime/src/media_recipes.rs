// File: crates/nexus-runtime/src/media_recipes.rs
// @security CWE-20, CWE-22, CWE-59, CWE-400, NIST AC-3, NIST SI-7 (details below).
// =============================================================================
// Purpose: media recipes as data (LTX-E12). A recipe is one entry of `registry/media-recipes.json` (or of the
//          person's own `<models>/media-recipes.json`): engine, settings, inputs, adapter with its trigger phrase and
//          strength range, devices and licence ids. This module says which recipes can run here and what the others
//          still need, and turns "recipe + prompt" into a request for a route that already exists.
//          It never runs a model itself: there is one execution path and its gates stay in front of it.
// Routes:  `GET /v1/nexus/media/recipes`, `POST /v1/nexus/media/recipes/resolve` (manual:
//          docs/features/media-recipes.md). Both answer 404 unless `NEXUS_MEDIA_STUDIO=1` (or `true` / `on`).
// Used by: `media_turn.rs`, the assistant's queue (LTX-E14).
// Trust boundary: request bodies are untrusted; the person's own recipe file may have been copied from anywhere, so
//          it is read as data with a size cap and can only choose among engines, sizes and adapters this build knows.
// Security controls:
//   - CWE-20 / NIST SI-10: unknown JSON fields are refused, ids and adapter names are allow-listed, and every number
//     is checked by the limits of the engine that will use it.
//   - CWE-22 / CWE-59: no request names a file. The recipe file must be a regular file, not a link; adapters are
//     found by `image_lora::resolve` inside the adapter folder.
//   - CWE-400: at most 256 KiB and 64 recipes in the person's file; at most 1 GiB is hashed, once per resolve.
//   - NIST SI-7 / CWE-494: an adapter with a pinned SHA-256 is compared with the file before the recipe resolves.
//   - NIST AC-3: a recipe never grants a licence. The licence gate decides again where the weights are read.
//   - CWE-209 / CWE-200: answers hold fixed texts, registry ids and checked names, never a path.
// Dependencies: axum, serde, sha2 (all in the crate already).
// Removal: delete this file and media_turn.rs, their `pub mod` lines and their routes.
// =============================================================================

use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::jobs::{AudioJobSpec, ImageJobSpec, JobSpec, PictureSource, VideoJobSpec};
use crate::server::RuntimeAppState;

/// The recipes this build ships with.
const BUILTIN: &str = include_str!("../../../registry/media-recipes.json");
/// The `schema` value of a recipe file.
pub const SCHEMA: &str = "nexus-media-recipes/1";
/// The person's own recipes, directly in the models folder.
pub const OWN_FILE: &str = "media-recipes.json";
/// Largest recipe file read (CWE-400).
const MAX_FILE_BYTES: u64 = 256 * 1024;
/// Most recipes in one file (CWE-400).
const MAX_RECIPES: usize = 64;
/// Longest prompt (the picture backend's own cap), trigger phrase included.
pub const MAX_PROMPT_CHARS: usize = 2000;

static FORCED_ON: AtomicBool = AtomicBool::new(false);

/// Turns the media studio routes on for this process (embedders and tests; same effect as `NEXUS_MEDIA_STUDIO=1`).
pub fn enable() {
    FORCED_ON.store(true, Ordering::SeqCst);
}

/// True when [`enable`] was called or `NEXUS_MEDIA_STUDIO` turns on recipes, prompt details and assistant jobs.
///
/// SECURITY: deny by default (NIST AC-3): only the three listed words turn it on.
pub fn enabled() -> bool {
    FORCED_ON.load(Ordering::SeqCst)
        || std::env::var("NEXUS_MEDIA_STUDIO")
            .is_ok_and(|v| matches!(v.trim(), "1" | "true" | "on"))
}

/// The engine a recipe runs on. A new engine needs code here, so a recipe file can never name an unknown one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Engine {
    SdTurbo,
    Sd2,
    Sdxl,
    Sana,
    InstructPix2pix,
    VideoZero,
    Musicgen,
}

impl Engine {
    /// `image`, `video` or `audio`.
    pub fn media(self) -> &'static str {
        match self {
            Self::VideoZero => "video",
            Self::Musicgen => "audio",
            _ => "image",
        }
    }

    /// The engine's name in `image_produce::Backend::name`, for picture engines.
    fn picture_backend(self) -> Option<&'static str> {
        match self {
            Self::SdTurbo => Some("sd-turbo"),
            Self::Sd2 => Some("sd2"),
            Self::Sdxl => Some("sdxl"),
            Self::Sana => Some("sana"),
            Self::InstructPix2pix => Some("instruct-pix2pix"),
            Self::VideoZero | Self::Musicgen => None,
        }
    }

    /// The switch that has to be on before this engine answers, when it is off.
    fn switch_off(self) -> Option<&'static str> {
        match self {
            Self::Sdxl if !crate::image_produce::sdxl_enabled() => Some("NEXUS_SDXL=1"),
            Self::Sana if !crate::image_produce::sana_enabled() => Some("NEXUS_SANA=1"),
            _ => None,
        }
    }

    /// True when the engine's model folder is in the models folder.
    fn installed(self, models: &Path) -> bool {
        match self {
            Self::SdTurbo => crate::image_diffusion_candle::find_sd_dir(models).is_some(),
            Self::Sd2 | Self::VideoZero => {
                crate::image_diffusion_sd::find_sd2_multistep_dir(models).is_some()
            }
            Self::Sdxl => crate::image_diffusion_sdxl::find_sdxl_dir(models).is_some(),
            Self::Sana => crate::image_diffusion_sana::find_sana_dir(models).is_some(),
            Self::InstructPix2pix => crate::image_instruct_edit::find_dir(models).is_some(),
            Self::Musicgen => crate::audio_musicgen_candle::find_musicgen_dir(models).is_some(),
        }
    }
}

/// The numbers a recipe sets. What a recipe leaves out, the engine's own default decides.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub steps: Option<u32>,
    /// How closely the picture follows the words.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guidance: Option<f64>,
    /// Instruction edits: how closely the result follows the starting picture.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture_guidance: Option<f64>,
    /// Repainting: how much may change, 0.05 to 1.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frames: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fps: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seconds: Option<f64>,
}

impl Settings {
    /// `over` where it says something, otherwise `self`.
    fn with(&self, over: &Settings) -> Settings {
        Settings {
            width: over.width.or(self.width),
            height: over.height.or(self.height),
            steps: over.steps.or(self.steps),
            guidance: over.guidance.or(self.guidance),
            picture_guidance: over.picture_guidance.or(self.picture_guidance),
            change: over.change.or(self.change),
            frames: over.frames.or(self.frames),
            fps: over.fps.or(self.fps),
            seconds: over.seconds.or(self.seconds),
        }
    }
}

/// Where a file comes from: a Hugging Face repository at one commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub repo: String,
    pub revision: String,
    /// One file of the repository (adapters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

/// The LoRA adapter of a recipe: `<models>/image-adapters/<name>.safetensors`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipeAdapter {
    pub name: String,
    /// The words the adapter was trained to react to. They are put in front of a prompt that lacks them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger: Option<String>,
    pub strength: Strength,
    /// The licence id of the adapter file. It has its own licence, apart from the base model's.
    pub licence: String,
    /// SHA-256 of the file. With it, a file that was swapped or damaged is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Source>,
}

/// The strength range in which an adapter works well.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Strength {
    pub min: f64,
    pub default: f64,
    pub max: f64,
}

/// One recipe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    pub id: String,
    pub title: String,
    pub about: String,
    pub engine: Engine,
    /// The recipe changes a picture, so it needs one.
    #[serde(default)]
    pub needs_picture: bool,
    /// Where the engine runs. Every engine of this build runs on the processor.
    pub devices: Vec<String>,
    #[serde(default)]
    pub settings: Settings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter: Option<RecipeAdapter>,
    /// Licence ids of the model (`registry/unx-license-flags.json`).
    pub licences: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Source>,
}

/// A recipe file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecipeFile {
    schema: String,
    recipes: Vec<Recipe>,
}

/// True for 1 to `max` characters without control characters.
fn plain(s: &str, max: usize) -> bool {
    !s.trim().is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control)
}

fn hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn source_ok(s: &Source) -> bool {
    let part = |p: &str| {
        !p.is_empty()
            && p.len() <= 96
            && p != "."
            && p != ".."
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    s.repo.split('/').count() == 2
        && s.repo.split('/').all(part)
        && hex(&s.revision, 40)
        && s.file.as_deref().is_none_or(|f| f.split('/').all(part))
}

impl Recipe {
    /// The first rule this recipe breaks, as a fixed text.
    fn fault(&self) -> Option<&'static str> {
        let vocab = nexus_detect::record::Vocabulary::builtin();
        // SECURITY: only ids of the registry, so a typing error can never look like an accepted licence (CWE-863).
        let licence = |id: &str| {
            nexus_detect::licence_detect::resolve_declared(vocab, id) == id && id != "unknown"
        };
        let picture_edit = matches!(self.engine, Engine::SdTurbo | Engine::InstructPix2pix);
        if !crate::image_lora::valid_name(&self.id) {
            Some("id: use 1 to 64 lower-case letters, digits, '.', '_' or '-'")
        } else if !plain(&self.title, 80) || !plain(&self.about, 400) {
            Some("title and about: 1 to 80 and 1 to 400 characters on one line")
        } else if self.devices != ["cpu"] {
            Some("devices: every engine of this build runs on the processor, so write [\"cpu\"]")
        } else if self.licences.is_empty() || !self.licences.iter().all(|l| licence(l)) {
            Some("licences: name at least one id of registry/unx-license-flags.json")
        } else if self.source.as_ref().is_some_and(|s| !source_ok(s)) {
            Some("source: a repository name and a commit of 40 hexadecimal digits")
        } else if self.needs_picture && !picture_edit {
            Some("needs_picture: only sd-turbo and instruct-pix2pix change a picture")
        } else if !self.needs_picture && self.engine == Engine::InstructPix2pix {
            Some("needs_picture: instruct-pix2pix always changes a picture, so write true")
        } else {
            self.adapter.as_ref().and_then(|a| {
                let s = a.strength;
                // SECURITY: a number that is not a number fails every comparison (CWE-20).
                let range = 0.0 <= s.min && s.min <= s.default && s.default <= s.max && s.max <= 2.0;
                if self.engine != Engine::Sd2 {
                    Some("adapter: only the sd2 engine takes adapters")
                } else if !crate::image_lora::valid_name(&a.name) {
                    Some("adapter name: use 1 to 64 lower-case letters, digits, '.', '_' or '-'")
                } else if !range {
                    Some("adapter strength: 0 <= min <= default <= max <= 2")
                } else if a.trigger.as_deref().is_some_and(|t| !plain(t, 120)) {
                    Some("adapter trigger: 1 to 120 characters on one line")
                } else if a.sha256.as_deref().is_some_and(|h| !hex(h, 64)) {
                    Some("adapter sha256: 64 lower-case hexadecimal digits")
                } else if !licence(&a.licence) {
                    Some("adapter licence: one id of registry/unx-license-flags.json")
                } else if a.source.as_ref().is_some_and(|s| !source_ok(s)) {
                    Some("adapter source: a repository name, a commit of 40 hexadecimal digits and a file")
                } else {
                    None
                }
            })
        }
    }
}

/// Reads one recipe file from its text.
///
/// # Errors
/// A sentence for the person who wrote the file: where the JSON breaks, or which recipe breaks which rule. It holds a
/// position, an allow-listed id or fixed words, never other content of the file (CWE-209).
pub fn parse(text: &str) -> Result<Vec<Recipe>, String> {
    let file: RecipeFile = serde_json::from_str(text).map_err(|e| {
        format!(
            "the file is not a recipe file (line {}, column {})",
            e.line(),
            e.column()
        )
    })?;
    if file.schema != SCHEMA {
        return Err(format!("the file must say \"schema\": \"{SCHEMA}\""));
    }
    if file.recipes.len() > MAX_RECIPES {
        return Err(format!("the file has more than {MAX_RECIPES} recipes"));
    }
    for (i, r) in file.recipes.iter().enumerate() {
        if let Some(fault) = r.fault() {
            return Err(format!("recipe {}: {fault}", i + 1));
        }
        if file.recipes[..i].iter().any(|o| o.id == r.id) {
            return Err(format!("recipe {}: the id {} is used twice", i + 1, r.id));
        }
    }
    Ok(file.recipes)
}

/// The recipes this build ships with.
pub fn builtin() -> &'static [Recipe] {
    static LIST: OnceLock<Vec<Recipe>> = OnceLock::new();
    // The file is compiled in and a unit test parses it, so it can't be broken in a release.
    LIST.get_or_init(|| parse(BUILTIN).unwrap_or_default())
}

/// The person's own recipes. No file means none.
///
/// # Errors
/// One sentence on why the file is not used. The built-in recipes stay available.
///
/// # Security
/// CWE-59: a link is refused. CWE-400: the read stops at the cap, whatever the file's size says.
/// A recipe with the id of a built-in one is refused, so a copied file can't change what a known name does.
pub fn own(models: &Path) -> Result<Vec<Recipe>, String> {
    let path = models.join(OWN_FILE);
    let unreadable = || format!("{OWN_FILE} can't be read");
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(unreadable()),
        Ok(m) if !m.file_type().is_file() => return Err(format!("{OWN_FILE} is not a plain file")),
        Ok(_) => {}
    }
    let mut text = String::new();
    std::fs::File::open(&path)
        .and_then(|f| f.take(MAX_FILE_BYTES + 1).read_to_string(&mut text))
        .map_err(|_| unreadable())?;
    if text.len() as u64 > MAX_FILE_BYTES {
        return Err(format!("{OWN_FILE} is larger than 256 KiB"));
    }
    let list = parse(&text).map_err(|e| format!("{OWN_FILE}: {e}"))?;
    match list.iter().find(|r| builtin().iter().any(|b| b.id == r.id)) {
        Some(r) => Err(format!(
            "{OWN_FILE}: {} is the id of a built-in recipe",
            r.id
        )),
        None => Ok(list),
    }
}

/// The recipe with this id: a built-in one or one of the person's own.
pub fn find(models: &Path, id: &str) -> Option<Recipe> {
    builtin()
        .iter()
        .find(|r| r.id == id)
        .cloned()
        .or_else(|| own(models).ok()?.into_iter().find(|r| r.id == id))
}

/// What the person asks of a recipe.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Ask {
    pub prompt: String,
    /// What the picture must not show (`sd2`, `sdxl`, `instruct-pix2pix` and clips).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avoid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed: Option<u64>,
    /// Strength of the recipe's adapter, inside the recipe's range.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strength: Option<f64>,
    /// Numbers that replace the recipe's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settings: Option<Settings>,
}

fn has_phrase(prompt: &str, phrase: &str) -> bool {
    prompt.to_lowercase().contains(&phrase.to_lowercase())
}

/// Fills a recipe in: the job that makes what `ask` describes, with `source` as its starting picture.
///
/// # Errors
/// A fixed refusal that names the field.
///
/// # Security
/// CWE-20: what a recipe can't do is refused, never left out in silence. The limits of the engine are checked by
/// [`check`] and again by the route or job that runs the result.
pub fn fill(recipe: &Recipe, ask: &Ask, source: Option<PictureSource>) -> Result<JobSpec, String> {
    let mut prompt = ask.prompt.trim().to_string();
    if prompt.is_empty() {
        return Err("prompt-required".into());
    }
    let adapters = match &recipe.adapter {
        None if ask.strength.is_some() => return Err("strength-without-adapter".into()),
        None => Vec::new(),
        Some(a) => {
            if let Some(t) = a.trigger.as_deref().filter(|t| !has_phrase(&prompt, t)) {
                prompt = format!("{t}, {prompt}");
            }
            let w = ask.strength.unwrap_or(a.strength.default);
            if !(a.strength.min..=a.strength.max).contains(&w) {
                return Err(format!(
                    "strength-out-of-range:{}..={}",
                    a.strength.min, a.strength.max
                ));
            }
            vec![(a.name.clone(), w)]
        }
    };
    if prompt.chars().count() > MAX_PROMPT_CHARS {
        return Err(format!("prompt-too-long:{MAX_PROMPT_CHARS}"));
    }
    if source.is_some() && !recipe.needs_picture {
        return Err("recipe-takes-no-picture".into());
    }
    let avoid = ask.avoid.clone().filter(|a| !a.trim().is_empty());
    let takes_avoid = !matches!(
        recipe.engine,
        Engine::SdTurbo | Engine::Sana | Engine::Musicgen
    );
    if avoid.is_some() && !takes_avoid {
        return Err("avoid-unsupported-by-this-recipe".into());
    }
    let s = recipe
        .settings
        .with(ask.settings.as_ref().unwrap_or(&Settings::default()));
    // SECURITY: a number the engine has no use for is refused by name (CWE-20).
    let unused = match recipe.engine.media() {
        "audio" => {
            s.width.is_some()
                || s.height.is_some()
                || s.steps.is_some()
                || s.guidance.is_some()
                || s.frames.is_some()
                || s.fps.is_some()
        }
        "video" => s.seconds.is_some(),
        _ => {
            s.seconds.is_some()
                || s.frames.is_some()
                || s.fps.is_some()
                || (s.guidance.is_some() && recipe.engine == Engine::SdTurbo)
        }
    } || (s.change.is_some()
        && !(recipe.engine == Engine::SdTurbo && recipe.needs_picture))
        || (s.picture_guidance.is_some() && recipe.engine != Engine::InstructPix2pix);
    if unused {
        return Err("setting-unsupported-by-this-recipe".into());
    }
    let device = "cpu".to_string();
    Ok(match recipe.engine {
        Engine::VideoZero => JobSpec::Video(VideoJobSpec {
            task: "text-to-video".into(),
            prompt,
            negative_prompt: avoid,
            width: s.width,
            height: s.height,
            frames: s.frames,
            fps: s.fps,
            motion_bucket_id: None,
            noise_aug_strength: None,
            steps: s.steps,
            cfg_scale: s.guidance,
            seed: ask.seed,
            model: None,
            init_image_handle: None,
            device,
        }),
        Engine::Musicgen => JobSpec::AudioGen(AudioJobSpec {
            task: "text-to-audio".into(),
            prompt,
            duration_secs: s.seconds,
            temperature: None,
            top_k: None,
            cfg_scale: None,
            seed: ask.seed,
            model: None,
            device,
        }),
        picture => JobSpec::Image(ImageJobSpec {
            task: match picture {
                Engine::InstructPix2pix => "instruction-editing",
                _ if recipe.needs_picture => "image-to-image",
                _ => "text-to-image",
            }
            .into(),
            prompt,
            negative_prompt: avoid,
            width: s.width,
            height: s.height,
            steps: s.steps,
            cfg_scale: s.guidance,
            seed: ask.seed,
            sampler_name: None,
            denoising_strength: s.change,
            model: None,
            device,
            adapters,
            source,
            image_cfg_scale: s.picture_guidance,
            engine: picture.picture_backend().map(str::to_string),
        }),
    })
}

/// The first limit a filled-in job breaks, or `None`. Nothing is loaded.
///
/// `models` lets the picture backend that would serve the job check its own, narrower limits.
pub fn check(models: &Path, spec: &JobSpec) -> Option<String> {
    use crate::video_audio_backend::{validate_generation_request, GenerationRequest};
    let refusals = match spec {
        JobSpec::Image(i) => {
            let r = crate::image_backend::validate_image_gen_request(
                &crate::image_backend::ImageGenRequest {
                    task: Some(i.task.clone()),
                    prompt: Some(i.prompt.clone()),
                    negative_prompt: i.negative_prompt.clone(),
                    width: i.width,
                    height: i.height,
                    steps: i.steps,
                    cfg_scale: i.cfg_scale,
                    seed: i.seed,
                    sampler_name: i.sampler_name.clone(),
                    denoising_strength: i.denoising_strength,
                    model: i.model.clone(),
                },
            );
            if r.is_empty() {
                let req = picture_request(i);
                match crate::image_produce::pick_backend(models, &req) {
                    // More steps or guidance can move a request to another engine, with another licence.
                    Some(b) if Some(b.name()) != i.engine.as_deref() => {
                        vec![format!("settings-need-another-engine:{}", b.name())]
                    }
                    b => b.and_then(|b| b.limits(&req)).into_iter().collect(),
                }
            } else {
                r
            }
        }
        JobSpec::Video(v) => validate_generation_request(&GenerationRequest {
            task: Some(v.task.clone()),
            prompt: Some(v.prompt.clone()),
            negative_prompt: v.negative_prompt.clone(),
            width: v.width,
            height: v.height,
            frames: v.frames,
            fps: v.fps,
            steps: v.steps,
            cfg_scale: v.cfg_scale,
            seed: v.seed,
            ..Default::default()
        }),
        JobSpec::AudioGen(a) => validate_generation_request(&GenerationRequest {
            task: Some(a.task.clone()),
            prompt: Some(a.prompt.clone()),
            duration_secs: a.duration_secs,
            seed: a.seed,
            ..Default::default()
        }),
        _ => vec!["job-kind-not-a-recipe".to_string()],
    };
    (!refusals.is_empty()).then(|| refusals.join("; "))
}

/// The picture request of a job, with a placeholder where the starting picture will be: enough to choose the backend
/// and to check its limits.
fn picture_request(i: &ImageJobSpec) -> crate::image_produce::ImageRequest {
    let init = (i.task != "text-to-image")
        .then(|| crate::image_produce::InitSource::Output(String::new()));
    i.request(init)
}

/// One thing that stops a recipe on this computer: a code for programs and a sentence for people.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Missing {
    pub code: String,
    pub text: String,
}

/// What `recipe` still needs before it can run here; empty means ready.
///
/// * `classifier` - whether the picture safety model is installed (no picture or clip leaves without it).
///
/// # Security
/// A report, not a permission: every gate decides again when the job runs (CWE-367).
pub fn missing(models: &Path, recipe: &Recipe, classifier: bool) -> Vec<Missing> {
    let mut out = Vec::new();
    let mut add = |code: String, text: String| out.push(Missing { code, text });
    let installed = recipe.engine.installed(models);
    if !installed {
        add(
            "model-not-installed".into(),
            match &recipe.source {
                Some(s) => format!("Install the model {} first.", s.repo),
                None => "Install the model of this recipe first.".into(),
            },
        );
    }
    if let Some(switch) = recipe.engine.switch_off() {
        add(
            "engine-off".into(),
            format!("This engine is off. Start the runtime with {switch}."),
        );
    } else if installed {
        // Another installed engine may come first for the same request; then the recipe would not be what it says.
        let ask = Ask {
            prompt: "a".into(),
            ..Default::default()
        };
        if let (Some(want), Ok(JobSpec::Image(i))) =
            (recipe.engine.picture_backend(), fill(recipe, &ask, None))
        {
            let now = crate::image_produce::pick_backend(models, &picture_request(&i));
            if let Some(other) = now.map(|b| b.name()).filter(|n| *n != want) {
                add(
                    "other-engine-first".into(),
                    format!("With the current switches the {other} engine answers this request."),
                );
            }
        }
    }
    if let Some(a) = &recipe.adapter {
        if let Err(e) = crate::image_lora::resolve(models, &a.name, a.strength.default) {
            let code = e.split(':').next().unwrap_or("adapter-invalid").to_string();
            add(
                code,
                format!(
                    "The adapter {} is not ready to use in {}.",
                    a.name,
                    crate::image_lora::ADAPTER_DIR
                ),
            );
        }
    }
    if recipe.engine.media() != "audio" && !classifier {
        add(
            "safety-model-not-installed".into(),
            "Install the picture safety model first; no picture is made without it.".into(),
        );
    }
    for id in licence_ids(recipe) {
        if crate::licence_gate::accepts(id) == Some(false) {
            add(
                "licence-not-accepted".into(),
                format!(
                    "The licence {id} is not in {}.",
                    crate::licence_gate::ENV_ACCEPTED
                ),
            );
        }
    }
    out
}

/// Every licence id of a recipe, the adapter's included, each once.
fn licence_ids(recipe: &Recipe) -> Vec<&str> {
    let mut ids: Vec<&str> = recipe.licences.iter().map(String::as_str).collect();
    if let Some(a) = &recipe.adapter {
        if !ids.contains(&a.licence.as_str()) {
            ids.push(&a.licence);
        }
    }
    ids
}

/// The licences for people: id, whether the operator's list has it (null without a list), and the sentence to read
/// before accepting it.
fn licences_json(recipe: &Recipe) -> Value {
    let vocab = nexus_detect::record::Vocabulary::builtin();
    licence_ids(recipe)
        .into_iter()
        .map(|id| {
            json!({ "id": id, "accepted": crate::licence_gate::accepts(id), "notice": vocab.licence_notice(id) })
        })
        .collect()
}

/// Compares an adapter file with its pinned digest.
///
/// # Errors
/// `adapter-...:<name>` for a file that is missing, a link or too large, `adapter-differs-from-recipe:<name>` for
/// other content.
///
/// # Security
/// NIST SI-7 / CWE-494. The file could still change before it is merged (CWE-367); the finished picture's record names
/// the digest of the bytes that were really used.
fn check_pin(models: &Path, recipe: &Recipe) -> Result<(), String> {
    let Some(a) = &recipe.adapter else {
        return Ok(());
    };
    let found = crate::image_lora::resolve(models, &a.name, a.strength.default)?;
    let Some(want) = &a.sha256 else {
        return Ok(());
    };
    let differs = || format!("adapter-differs-from-recipe:{}", a.name);
    let file = std::fs::File::open(&found.path).map_err(|_| differs())?;
    let mut hash = <sha2::Sha256 as sha2::Digest>::new();
    std::io::copy(
        &mut file.take(crate::image_lora::MAX_ADAPTER_BYTES),
        &mut hash,
    )
    .map_err(|_| differs())?;
    if format!("{:x}", sha2::Digest::finalize(hash)) == *want {
        Ok(())
    } else {
        Err(differs())
    }
}

/// The recipe as a job, ready to queue: filled in, inside the engine's limits, with nothing missing.
///
/// Reads the disk: call it on a blocking thread.
///
/// # Errors
/// 404 for an unknown recipe, 400 for a wrong request, 409 with the first missing thing.
pub fn prepare(
    models: &Path,
    id: &str,
    ask: &Ask,
    source: Option<PictureSource>,
    classifier: bool,
) -> Result<(Recipe, JobSpec), (StatusCode, String)> {
    let recipe = find(models, id).ok_or((StatusCode::NOT_FOUND, "no-such-recipe".to_string()))?;
    let bad = |e: String| (StatusCode::BAD_REQUEST, e);
    let spec = fill(&recipe, ask, source).map_err(bad)?;
    if let Some(m) = missing(models, &recipe, classifier).first() {
        return Err((StatusCode::CONFLICT, format!("{}: {}", m.code, m.text)));
    }
    check(models, &spec).map_or(Ok(()), |e| Err(bad(e)))?;
    check_pin(models, &recipe).map_err(|e| (StatusCode::CONFLICT, e))?;
    Ok((recipe, spec))
}

/// The route and body that run a job directly instead of through the queue.
fn direct(spec: &JobSpec) -> Option<(&'static str, Value)> {
    let mut body = match spec {
        JobSpec::Image(i) => {
            let mut b = json!({
                "task": i.task, "prompt": i.prompt, "negative_prompt": i.negative_prompt, "width": i.width,
                "height": i.height, "steps": i.steps, "cfg_scale": i.cfg_scale, "seed": i.seed,
                "denoising_strength": i.denoising_strength, "image_cfg_scale": i.image_cfg_scale,
            });
            if let Some(PictureSource::Output(id)) = &i.source {
                b["init_output_id"] = json!(id);
            }
            if !i.adapters.is_empty() {
                // The pipeline planner wants the base an adapter fits; the merge checks every shape again.
                b["model"] = json!("sd2");
                b["parts"] = i
                    .adapters
                    .iter()
                    .map(|(n, w)| json!({"role": "lora", "name": n, "fits_bases": ["sd2"], "weight": w}))
                    .collect();
            }
            ("/v1/nexus/image/generate", b)
        }
        JobSpec::Video(v) => (
            "/v1/nexus/video/generate",
            json!({
                "task": v.task, "prompt": v.prompt, "negative_prompt": v.negative_prompt, "width": v.width,
                "height": v.height, "frames": v.frames, "fps": v.fps, "steps": v.steps, "cfg_scale": v.cfg_scale,
                "seed": v.seed,
            }),
        ),
        JobSpec::AudioGen(a) => (
            "/v1/nexus/audio/generate",
            json!({ "task": a.task, "prompt": a.prompt, "duration_secs": a.duration_secs, "seed": a.seed }),
        ),
        _ => return None,
    };
    if let Some(o) = body.1.as_object_mut() {
        o.retain(|_, v| !v.is_null());
    }
    Some(body)
}

pub(crate) fn error(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({ "error": msg }))).into_response()
}

/// Whether the picture safety model is installed.
pub(crate) async fn classifier(state: &RuntimeAppState) -> bool {
    state.content_gate.read().await.has_image_classifier()
}

/// `GET /v1/nexus/media/recipes`: every recipe with `ready`, what is `missing` and its licences.
///
/// # Security
/// Management token required (the answer says what is installed here, CWE-200); 404 while the studio is off.
pub async fn handle_recipes_get(State(state): State<Arc<RuntimeAppState>>) -> Response {
    if !enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let classifier = classifier(&state).await;
    let models = state.models_dir.clone();
    let list = tokio::task::spawn_blocking(move || {
        let (own, fault) = match own(&models) {
            Ok(list) => (list, None),
            Err(e) => (Vec::new(), Some(e)),
        };
        let entry = |r: &Recipe, own: bool| {
            let missing = missing(&models, r, classifier);
            json!({ "recipe": r, "media": r.engine.media(), "own": own, "ready": missing.is_empty(),
                "missing": missing, "licences": licences_json(r) })
        };
        let recipes: Vec<Value> = builtin()
            .iter()
            .map(|r| entry(r, false))
            .chain(own.iter().map(|r| entry(r, true)))
            .collect();
        json!({ "schema": SCHEMA, "recipes": recipes, "own_file_fault": fault })
    })
    .await;
    match list {
        Ok(v) => Json(v).into_response(),
        Err(_) => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the recipes could not be read",
        ),
    }
}

/// Body of `POST /v1/nexus/media/recipes/resolve`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveRequest {
    pub recipe: String,
    pub ask: Ask,
    /// The stored picture (`out_...`) to change.
    #[serde(default)]
    pub picture: Option<String>,
}

/// `POST /v1/nexus/media/recipes/resolve`: the route and the body that make what the person asks for.
///
/// Answers 200 with `route` and `body`, 400 for a wrong request, 404 for an unknown recipe (or while the studio is
/// off) and 409 when something is missing here.
///
/// # Security
/// Nothing runs: the caller sends the body to the named route, where every gate applies.
pub async fn handle_recipe_resolve_post(
    State(state): State<Arc<RuntimeAppState>>,
    body: Result<Json<ResolveRequest>, JsonRejection>,
) -> Response {
    if !enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    // SECURITY: a fixed message; the parser's own text could echo request content (CWE-209).
    let Ok(Json(req)) = body else {
        return error(StatusCode::BAD_REQUEST, "invalid request body");
    };
    let classifier = classifier(&state).await;
    let models = state.models_dir.clone();
    let done = tokio::task::spawn_blocking(move || {
        let source = req.picture.clone().map(PictureSource::Output);
        prepare(&models, &req.recipe, &req.ask, source, classifier)
    })
    .await;
    match done {
        Ok(Ok((recipe, spec))) => match direct(&spec) {
            Some((route, body)) => {
                let needs = recipe.needs_picture && body.get("init_output_id").is_none();
                Json(json!({ "recipe": recipe.id, "route": route, "body": body,
                    "licences": licences_json(&recipe),
                    "still_needed": if needs { json!(["picture"]) } else { json!([]) } }))
                .into_response()
            }
            None => error(StatusCode::INTERNAL_SERVER_ERROR, "the recipe has no route"),
        },
        Ok(Err((code, msg))) => error(code, &msg),
        Err(_) => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the recipe could not be read",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(recipe: Value) -> String {
        json!({ "schema": SCHEMA, "recipes": [recipe] }).to_string()
    }

    fn styled() -> Value {
        json!({
            "id": "my-style", "title": "My style", "about": "Paints in my style.", "engine": "sd2", "devices": ["cpu"],
            "licences": ["openrail++"],
            "adapter": { "name": "my-style", "trigger": "mystyle painting", "licence": "mit",
                "strength": { "min": 0.4, "default": 0.8, "max": 1.2 } }
        })
    }

    fn ask(prompt: &str) -> Ask {
        Ask {
            prompt: prompt.into(),
            ..Default::default()
        }
    }

    #[test]
    fn ltx_e12_the_built_in_recipes_are_valid_and_inside_their_engines_limits() {
        let list = parse(BUILTIN).unwrap();
        assert_eq!(list.len(), 8);
        let nothing = Path::new("/nonexistent-models");
        for r in &list {
            let source = r
                .needs_picture
                .then(|| PictureSource::Output("out_1".into()));
            let spec = fill(r, &ask("a red apple"), source).unwrap();
            assert_eq!(check(nothing, &spec), None, "{}", r.id);
            let (route, body) = direct(&spec).unwrap();
            assert_eq!(route.split('/').nth(3), Some(r.engine.media()), "{}", r.id);
            assert_eq!(body["prompt"], "a red apple");
            assert_eq!(missing(nothing, r, false)[0].code, "model-not-installed");
        }
    }

    #[test]
    fn ltx_e12_a_faulty_recipe_file_is_refused_with_its_reason() {
        for (path, value, says) in [
            ("/id", json!("../x"), "id:"),
            ("/title", json!("two\nlines"), "title"),
            ("/engine", json!("comfyui"), "not a recipe file"),
            ("/devices", json!(["gpu:0"]), "devices:"),
            ("/licences", json!(["free"]), "licences:"),
            ("/licences", json!([]), "licences:"),
            ("/needs_picture", json!(true), "needs_picture:"),
            ("/adapter/name", json!("a/b"), "adapter name"),
            ("/adapter/strength/max", json!(3.0), "adapter strength"),
            ("/adapter/strength/min", json!(1.1), "adapter strength"),
            ("/adapter/trigger", json!(""), "adapter trigger"),
            ("/adapter/licence", json!("unknown"), "adapter licence"),
            ("/adapter/sha256", json!("abc"), "adapter sha256"),
            (
                "/source",
                json!({"repo": "a/b/c", "revision": "0"}),
                "source:",
            ),
            ("/path", json!("/etc/passwd"), "not a recipe file"),
        ] {
            let mut r = styled();
            r["needs_picture"] = json!(false);
            r["source"] = json!(null);
            r["path"] = json!(null);
            r["adapter"]["sha256"] = json!(null);
            *r.pointer_mut(path).unwrap() = value;
            if path != "/path" {
                r.as_object_mut().unwrap().remove("path");
            }
            let e = parse(&file(r)).unwrap_err();
            assert!(e.contains(says) && !e.contains("passwd"), "{path}: {e}");
        }
        assert!(parse(&file(styled())).is_ok());
        let twice = json!({ "schema": SCHEMA, "recipes": [styled(), styled()] }).to_string();
        assert!(parse(&twice).unwrap_err().contains("used twice"));
        assert!(parse(r#"{"schema":"other","recipes":[]}"#)
            .unwrap_err()
            .contains(SCHEMA));
    }

    #[test]
    fn ltx_e12_an_adapter_brings_its_trigger_and_keeps_its_strength_range() {
        let r = parse(&file(styled())).unwrap().remove(0);
        let image = |a: &Ask| match fill(&r, a, None) {
            Ok(JobSpec::Image(i)) => Ok((i.prompt, i.adapters[0].1)),
            Ok(_) => unreachable!(),
            Err(e) => Err(e),
        };
        let with = |s: f64| Ask {
            strength: Some(s),
            ..ask("a MyStyle Painting of a cat")
        };
        assert_eq!(
            image(&ask("a cat")),
            Ok(("mystyle painting, a cat".into(), 0.8))
        );
        assert_eq!(
            image(&with(1.2)),
            Ok(("a MyStyle Painting of a cat".into(), 1.2))
        );
        assert_eq!(
            image(&with(1.3)),
            Err("strength-out-of-range:0.4..=1.2".into())
        );
        assert_eq!(
            image(&with(f64::NAN)),
            Err("strength-out-of-range:0.4..=1.2".into())
        );
    }

    #[test]
    fn ltx_e12_what_a_recipe_cannot_do_is_refused_by_name() {
        let quick = &builtin()[0];
        let refused = |a: Ask, s| fill(quick, &a, s).unwrap_err();
        let picture = Some(PictureSource::Output("out_1".into()));
        assert_eq!(refused(ask(" "), None), "prompt-required");
        assert_eq!(
            refused(ask(&"a".repeat(2001)), None),
            "prompt-too-long:2000"
        );
        assert_eq!(refused(ask("a"), picture), "recipe-takes-no-picture");
        let avoid = Ask {
            avoid: Some("fog".into()),
            ..ask("a")
        };
        assert_eq!(refused(avoid, None), "avoid-unsupported-by-this-recipe");
        let strength = Ask {
            strength: Some(1.0),
            ..ask("a")
        };
        assert_eq!(refused(strength, None), "strength-without-adapter");
        let set = |s: Settings| Ask {
            settings: Some(s),
            ..ask("a")
        };
        let seconds = Settings {
            seconds: Some(3.0),
            ..Default::default()
        };
        assert_eq!(
            refused(set(seconds), None),
            "setting-unsupported-by-this-recipe"
        );
        let odd = Settings {
            width: Some(100),
            ..Default::default()
        };
        let spec = fill(quick, &set(odd), None).unwrap();
        assert!(check(Path::new("/nonexistent-models"), &spec).is_some());
    }

    #[test]
    fn ltx_e12_the_persons_own_file_adds_recipes_but_changes_none() {
        let dir = std::env::temp_dir().join(format!("nexus-recipes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("image-adapters")).unwrap();
        let path = dir.join(OWN_FILE);
        assert_eq!(own(&dir), Ok(vec![]));
        std::fs::write(&path, file(styled())).unwrap();
        let mine = find(&dir, "my-style").unwrap();
        // The adapter is missing, then there, then not the pinned one.
        assert!(missing(&dir, &mine, true)
            .iter()
            .any(|m| m.code == "adapter-not-installed"));
        std::fs::write(dir.join("image-adapters/my-style.safetensors"), b"abc").unwrap();
        assert!(!missing(&dir, &mine, true)
            .iter()
            .any(|m| m.code.starts_with("adapter")));
        assert_eq!(check_pin(&dir, &mine), Ok(()));
        let mut pinned = mine.clone();
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        pinned.adapter.as_mut().unwrap().sha256 = Some(abc.into());
        assert_eq!(check_pin(&dir, &pinned), Ok(()));
        std::fs::write(dir.join("image-adapters/my-style.safetensors"), b"abd").unwrap();
        assert_eq!(
            check_pin(&dir, &pinned),
            Err("adapter-differs-from-recipe:my-style".into())
        );
        // A known name can't get a new meaning, and a broken file leaves the built-in recipes alone.
        let mut shadow = styled();
        shadow["id"] = json!("quick-picture");
        std::fs::write(&path, file(shadow)).unwrap();
        assert!(own(&dir).unwrap_err().contains("built-in"));
        assert_eq!(find(&dir, "quick-picture").unwrap().engine, Engine::SdTurbo);
        std::fs::write(&path, vec![b' '; MAX_FILE_BYTES as usize + 1]).unwrap();
        assert!(own(&dir).unwrap_err().contains("256 KiB"));
        #[cfg(unix)]
        {
            std::fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink("/etc/hostname", &path).unwrap();
            assert!(own(&dir).unwrap_err().contains("not a plain file"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
