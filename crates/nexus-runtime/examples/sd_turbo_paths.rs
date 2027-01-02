// =============================================================================
// File: crates/nexus-runtime/examples/sd_turbo_paths.rs
// @security NIST SP 800-53 SI-10, CWE-20 / CWE-200 / CWE-377 / CWE-400 (detail below)
// Purpose: LTX-E28 / LTX-E29 / LTX-E30 evidence tool (docs/roadmap/LTX-CONCEPTS-PLAN.md,
//          docs/features/media-job-planner.md). Makes the SAME real SD-Turbo picture twice, down two paths of
//          the engine, and prints how far the two pictures are apart:
//            attention  whole attention (the default) against sliced attention (LTX-E29);
//            decoder    the banded decoder (the default) against the full decoder (LTX-E30);
//            loader     the streamed U-Net load (the default) against the buffered one (LTX-E28); also says
//                       whether both loads give the same model hash and whether the buffered engine refuses
//                       sliced attention, as it must;
//            kernels    the tensor library's kernels (the default) against NEXUS's fast kernels
//                       (`NEXUS_SD_KERNELS=fast`), each with the banded and the full decoder (LTX-E32);
//            hook       the default path against the opt-in planner hook (`media_plan_hook::run_turbo`,
//                       Cautious, from a cold start), with what the planner chose and learned (LTX-E30).
//          The planner may only swap one path for the other because these numbers stay inside the tolerance
//          written in the feature page.
// Synopsis: sd_turbo_paths <attention|decoder|loader|kernels|hook> <sd-turbo-dir> <width,height,steps,seed>...
//          Up to 16 cells. Every picture runs on the CPU. `attention` and `decoder` load the engine once;
//          `loader` and `kernels` load it twice, one after the other; `hook` loads it once for the default pictures and
//          lets the hook load it again for its own.
// Inputs:  the SD-Turbo folder installed by the person under its licence opt-in; four fixed benign prompts
//          (the seed picks one).
// Outputs: one JSON line per cell on stdout (sizes, the count of bytes that differ, the largest and the mean
//          difference on the 0..255 scale, the PSNR, and the SHA-256 of each picture). No picture is written.
//          `hook` keeps its planner state in a fresh folder under the system's temporary folder and removes it.
// Security controls (development tool, never shipped; CPU only, no GPU is touched):
//   - CWE-20 / CWE-400: the mode is one of five words; every cell is parsed into numbers and range-checked here
//     and again by the engine before any tensor is built; at most 16 cells.
//   - CWE-377 / CWE-22: the `hook` mode's state folder is created new (it must not exist) under the system's
//     temporary folder with a name built from the process id and the clock, never from an argument.
//   - CWE-200: the output carries numbers, fixed words and hashes only: no path, no prompt.
//   - NIST SP 800-53 SI-10: nothing is passed to a shell.
// Dependencies: the crate itself.
// =============================================================================

use std::path::Path;

use nexus_runtime::image_diffusion_candle::{
    Attention, JobChoice, Kernels, SdTurbo, UnetLoad, VaeDecode, MAX_SIDE, MAX_STEPS, MIN_SIDE,
};
use nexus_runtime::media_plan::{self, Mode};
use nexus_runtime::media_plan_hook::{self, Switch};

/// Most cells in one run (CWE-400).
const MAX_CELLS: usize = 16;

/// Benign prompts; the seed picks one, so a run covers more than one kind of picture.
const PROMPTS: [&str; 4] = [
    "a red apple on a wooden table, photo",
    "a lighthouse on a cliff at sunset, oil painting",
    "a city street in the rain at night, neon signs",
    "a field of sunflowers under a blue sky",
];

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(2)
}

/// One cell: width, height, steps, seed.
#[derive(Clone, Copy)]
struct Cell {
    width: u32,
    height: u32,
    steps: u32,
    seed: u64,
}

/// Parses `W,H,STEPS,SEED`. SECURITY: CWE-20 - numbers only, inside the engine's ranges.
fn parse_cell(text: &str) -> Option<Cell> {
    let parts: Vec<&str> = text.split(',').collect();
    if parts.len() != 4 {
        return None;
    }
    let side = |s: &str| -> Option<u32> {
        s.parse()
            .ok()
            .filter(|v| (MIN_SIDE..=MAX_SIDE).contains(v) && v % 64 == 0)
    };
    Some(Cell {
        width: side(parts[0])?,
        height: side(parts[1])?,
        steps: parts[2]
            .parse()
            .ok()
            .filter(|s| (1..=MAX_STEPS).contains(s))?,
        seed: parts[3].parse().ok()?,
    })
}

/// How far two RGB8 pictures of the same size are apart.
struct Diff {
    /// Bytes compared.
    bytes: usize,
    /// Bytes that are not equal.
    differ: usize,
    /// Bytes more than 1 apart, and more than 2 apart.
    over_1: usize,
    over_2: usize,
    /// Largest difference, 0..=255.
    max_abs: u8,
    /// Mean difference, 0..=255.
    mean_abs: f64,
    /// Peak signal-to-noise ratio in dB; `None` when the pictures are identical.
    psnr_db: Option<f64>,
}

fn diff(a: &[u8], b: &[u8]) -> Diff {
    let (mut differ, mut over_1, mut over_2, mut max_abs) = (0usize, 0usize, 0usize, 0u8);
    let (mut sum, mut sq) = (0u64, 0u64);
    for (&x, &y) in a.iter().zip(b) {
        let d = x.abs_diff(y);
        differ += usize::from(d > 0);
        over_1 += usize::from(d > 1);
        over_2 += usize::from(d > 2);
        max_abs = max_abs.max(d);
        sum += u64::from(d);
        sq += u64::from(d) * u64::from(d);
    }
    let n = a.len().max(1) as f64;
    let mse = sq as f64 / n;
    Diff {
        bytes: a.len(),
        differ,
        over_1,
        over_2,
        max_abs,
        mean_abs: sum as f64 / n,
        psnr_db: (sq > 0).then(|| 10.0 * (255.0f64 * 255.0 / mse).log10()),
    }
}

/// The fixed prompt of a cell.
fn prompt_of(c: Cell) -> &'static str {
    PROMPTS[(c.seed % PROMPTS.len() as u64) as usize]
}

/// One picture down the path `choice` names.
fn picture(model: &SdTurbo, c: Cell, choice: JobChoice) -> Vec<u8> {
    let px = model
        .generate_planned(
            prompt_of(c),
            c.width,
            c.height,
            c.steps,
            c.seed,
            None,
            choice,
            &mut |_| {},
        )
        .unwrap_or_else(|e| die(&e));
    if px.len() != (c.width as usize) * (c.height as usize) * 3 {
        die("unexpected output");
    }
    px
}

/// Prints one result line; `extra` is appended inside the object (fixed words and numbers only, CWE-200).
fn report(compare: &str, c: Cell, pa: &[u8], pb: &[u8], extra: &str) {
    if pa.len() != pb.len() {
        die("unexpected output");
    }
    let d = diff(pa, pb);
    println!(
        "{{\"compare\":\"{compare}\",\"width\":{},\"height\":{},\"steps\":{},\"seed\":{},\"bytes\":{},\
         \"differ\":{},\"over_1\":{},\"over_2\":{},\"max_abs\":{},\"mean_abs\":{:.6},\"psnr_db\":{},\
         \"a_sha256\":\"{}\",\"b_sha256\":\"{}\"{extra}}}",
        c.width,
        c.height,
        c.steps,
        c.seed,
        d.bytes,
        d.differ,
        d.over_1,
        d.over_2,
        d.max_abs,
        d.mean_abs,
        d.psnr_db
            .map_or("null".to_string(), |p| format!("{p:.2}")),
        nexus_runtime::media_provenance::sha256_hex(pa),
        nexus_runtime::media_provenance::sha256_hex(pb),
    );
}

const WHOLE: JobChoice = JobChoice {
    decode: None,
    attention: Some(Attention::Whole),
};

/// `loader`: every cell with the streamed engine, then every cell with the buffered engine (LTX-E28). The first
/// engine is dropped before the second is loaded, so the two never sit in memory together.
fn compare_loaders(dir: &Path, cells: &[Cell]) {
    let streamed = SdTurbo::load_with(dir, UnetLoad::Streamed).unwrap_or_else(|e| die(&e));
    if streamed.unet_load() != UnetLoad::Streamed {
        die("the streamed loader stepped aside for this weight file; there is nothing to compare");
    }
    let sha_a = streamed.model_sha256.clone();
    let first: Vec<Vec<u8>> = cells
        .iter()
        .map(|&c| picture(&streamed, c, WHOLE))
        .collect();
    drop(streamed);
    let buffered = SdTurbo::load_with(dir, UnetLoad::Buffered).unwrap_or_else(|e| die(&e));
    let same_model = sha_a == buffered.model_sha256;
    // The buffered engine has no second denoiser; asking it for sliced attention must be an error, not a
    // silent whole-attention picture.
    let refuses = !buffered.sliced_available()
        && cells.first().is_some_and(|&c| {
            buffered
                .generate_planned(
                    prompt_of(c),
                    c.width,
                    c.height,
                    c.steps,
                    c.seed,
                    None,
                    JobChoice {
                        decode: None,
                        attention: Some(Attention::Sliced),
                    },
                    &mut |_| {},
                )
                .is_err_and(|e| e == "sliced-attention-unavailable")
        });
    for (&c, pa) in cells.iter().zip(&first) {
        let pb = picture(&buffered, c, WHOLE);
        let extra =
            format!(",\"same_model_sha256\":{same_model},\"buffered_refuses_sliced\":{refuses}");
        report("loader", c, pa, &pb, &extra);
    }
}

/// `kernels`: every cell with the default kernels, then with NEXUS's fast ones, each decoded by the banded and by
/// the full decoder (LTX-E32). The first engine is dropped before the second is loaded.
fn compare_kernels(dir: &Path, cells: &[Cell]) {
    let decoders = [
        ("kernels-banded", VaeDecode::Banded),
        ("kernels-full", VaeDecode::Full),
    ];
    let run = |kernels: Kernels| -> (String, Vec<Vec<u8>>) {
        let model = SdTurbo::load_with_kernels(dir, kernels).unwrap_or_else(|e| die(&e));
        if model.kernels() != kernels {
            die("the engine did not take the kernels that were asked for");
        }
        let pictures = cells
            .iter()
            .flat_map(|&c| decoders.map(|(_, d)| (c, d)))
            .map(|(c, d)| {
                let choice = JobChoice {
                    decode: Some(d),
                    attention: None,
                };
                picture(&model, c, choice)
            })
            .collect();
        (model.model_sha256.clone(), pictures)
    };
    let (sha_a, first) = run(Kernels::Candle);
    let (sha_b, second) = run(Kernels::Fast);
    let extra = format!(",\"same_model_sha256\":{}", sha_a == sha_b);
    let named = cells
        .iter()
        .flat_map(|&c| decoders.map(|(name, _)| (name, c)));
    for ((name, c), (pa, pb)) in named.zip(first.iter().zip(&second)) {
        report(name, c, pa, pb, &extra);
    }
}

/// `hook`: the default path's picture against the planner hook's picture for the same request (LTX-E30).
/// The hook starts cold (empty engine slot, empty state) for the first cell and warm after it.
fn compare_hook(dir: &Path, cells: &[Cell]) {
    let model = SdTurbo::load(dir).unwrap_or_else(|e| die(&e));
    let first: Vec<Vec<u8>> = cells
        .iter()
        .map(|&c| {
            model
                .generate(prompt_of(c), c.width, c.height, c.steps, c.seed)
                .unwrap_or_else(|e| die(&e))
        })
        .collect();
    drop(model);
    // SECURITY: CWE-377 - a new folder (creation fails if it exists), named by this process, not by an argument.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!("nexus-sd-paths-{}-{nanos}", std::process::id()));
    std::fs::create_dir(&root).unwrap_or_else(|_| die("cannot create the scratch folder"));
    let state_path = root.join("media_plan").join("state.json");
    let sw = Switch {
        mode: Mode::Cautious,
        confirmed: false,
        allow_sliced: false,
    };
    let mut slot: Option<SdTurbo> = None;
    for (&c, pa) in cells.iter().zip(&first) {
        let was_loaded = slot.is_some();
        let made = media_plan_hook::run_turbo(
            sw,
            &state_path,
            &mut slot,
            dir,
            prompt_of(c),
            c.width,
            c.height,
            c.steps,
            c.seed,
            false,
            &mut nexus_runtime::media_plan_route::available_now(),
        );
        let state = media_plan::State::load(&state_path);
        let proofs: usize = state.buckets.values().map(|b| b.proven.len()).sum();
        let full = state.buckets.contains_key("sd-turbo/full");
        let banded = state.buckets.contains_key("sd-turbo/banded");
        let timed = state
            .calibration
            .get("sd-turbo")
            .map_or(0, |k| k.decode.samples);
        match made {
            Ok(pb) => {
                let loaded = slot.as_ref().map_or([false; 3], |e| {
                    [
                        e.decoder_loaded(VaeDecode::Full),
                        e.decoder_loaded(VaeDecode::Banded),
                        e.decoder_loaded(VaeDecode::Tiny),
                    ]
                });
                let extra = format!(
                    ",\"hook\":\"ran\",\"engine_was_loaded\":{was_loaded},\"proofs\":{proofs},\
                     \"proof_full\":{full},\"proof_banded\":{banded},\"timed_jobs\":{timed},\
                     \"open_attempts\":{},\"full_loaded\":{},\"banded_loaded\":{},\"tiny_loaded\":{}",
                    state.pending.len(),
                    loaded[0],
                    loaded[1],
                    loaded[2],
                );
                report("hook", c, pa, &pb, &extra);
            }
            // A refusal is a result too: the hook said the job does not fit here. Fixed code, no path.
            Err(e) if e.starts_with(media_plan_hook::REFUSED) => println!(
                "{{\"compare\":\"hook\",\"width\":{},\"height\":{},\"steps\":{},\"seed\":{},\
                 \"hook\":\"refused\",\"code\":\"{}\",\"engine_was_loaded\":{was_loaded},\
                 \"engine_loaded_after\":{},\"open_attempts\":{}}}",
                c.width,
                c.height,
                c.steps,
                c.seed,
                e.chars()
                    .filter(|ch| ch.is_ascii_alphanumeric() || "-:_".contains(*ch))
                    .collect::<String>(),
                slot.is_some(),
                state.pending.len(),
            ),
            Err(e) => {
                let _ = std::fs::remove_dir_all(&root);
                die(&e)
            }
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 4 || a.len() > 3 + MAX_CELLS {
        die("usage: sd_turbo_paths <attention|decoder|loader|kernels|hook> <sd-turbo-dir> <width,height,steps,seed>... (1 to 16 cells)");
    }
    let cells: Vec<Cell> = a[3..]
        .iter()
        .map(|t| {
            parse_cell(t).unwrap_or_else(|| {
                die("a cell is width,height,steps,seed: sides are multiples of 64 inside 64..=768, steps 1..=8")
            })
        })
        .collect();
    let dir = Path::new(&a[2]);
    // SECURITY: CWE-20 - the mode is one of five fixed words.
    let (compare, first, second): (&str, JobChoice, JobChoice) = match a[1].as_str() {
        "attention" => (
            "attention",
            WHOLE,
            JobChoice {
                decode: None,
                attention: Some(Attention::Sliced),
            },
        ),
        "decoder" => (
            "decoder",
            JobChoice {
                decode: Some(VaeDecode::Banded),
                attention: Some(Attention::Whole),
            },
            JobChoice {
                decode: Some(VaeDecode::Full),
                attention: Some(Attention::Whole),
            },
        ),
        "loader" => return compare_loaders(dir, &cells),
        "kernels" => return compare_kernels(dir, &cells),
        "hook" => return compare_hook(dir, &cells),
        _ => die("the first argument is `attention`, `decoder`, `loader`, `kernels` or `hook`"),
    };

    let model = SdTurbo::load(dir).unwrap_or_else(|e| die(&e));
    if compare == "attention" && !model.sliced_available() {
        die("sliced attention is not available (the U-Net was loaded by the buffered loader)");
    }
    for c in cells {
        let (pa, pb) = (picture(&model, c, first), picture(&model, c, second));
        report(compare, c, &pa, &pb, "");
    }
}
