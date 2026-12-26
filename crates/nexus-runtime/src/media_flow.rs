// =============================================================================
// File: crates/nexus-runtime/src/media_flow.rs
// @security NIST SP 800-53 AC-3 / SC-5 / SI-10 / AU-10, CWE-20 / CWE-22 / CWE-400 / CWE-770 / CWE-862 (detail below)
// Purpose: The media tools as one list (DSV-56), and flows: small plans that run several tools one after the other.
//          A flow is a JSON text (`nexus-media-flow-v1`) that a person can save, read and share. One tool alone is a
//          flow with one step. `media_flow_run.rs` runs them.
// Inputs:  flows from requests: UNTRUSTED, also when somebody shared them.
// Outputs: the list of tools with their settings, and a checked `Plan`, or one reason that names the faulty step.
// Security controls:
//   - A flow is data. It names tools of the fixed list below and values; it cannot name a program, a file, an address
//     or a model, so opening a stranger's flow can only edit media (CWE-94, CWE-918, CWE-22).
//   - CWE-20: every setting has a type and a range, unknown names are refused, and a step can only read what an earlier
//     step made, so there are no loops.
//   - CWE-400: at most 32 steps and 8 inputs; long texts and lists are capped.
//   - Everything is checked before the first step runs, so a flow does not fail half-way for a typing mistake.
// Dependencies: serde only.
// =============================================================================

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Format tag of a flow.
pub const FORMAT: &str = "nexus-media-flow-v1";
pub const MAX_STEPS: usize = 32;
pub const MAX_INPUTS: usize = 8;

/// What goes from one step to the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Sound,
    Picture,
    /// A picture with a see-through part.
    Cutout,
    /// Words with their times.
    Words,
    /// What stays of a recording (`media_edit::EditList`).
    CutList,
    /// Text for people or other programs: captions, a list of clips, a cut list file.
    Text,
}

/// The type and range of one setting.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Range {
    Number(f64, f64),
    Whole(u64, u64),
    Flag,
    Text(usize),
    Choice(&'static [&'static str]),
    /// `#rrggbb`.
    Colour,
    /// Word numbers.
    Numbers,
    /// Runs of words `[first, last]`.
    Runs,
    /// Rectangles `[x, y, width, height]` in pixels.
    Boxes,
    /// Spoken lines `{start_ms, end_ms, text}`.
    Lines,
}

pub struct Setting {
    pub name: &'static str,
    pub range: Range,
    /// JSON text of the value that is used when the setting is missing; "" = the setting is optional and has none.
    pub usual: &'static str,
    pub help: &'static str,
}

pub struct Port {
    pub name: &'static str,
    pub kind: Kind,
    pub optional: bool,
}

pub struct Tool {
    pub id: &'static str,
    pub label: &'static str,
    pub help: &'static str,
    pub takes: &'static [Port],
    pub gives: &'static [Port],
    pub settings: &'static [Setting],
    /// What must be installed: `speech-to-text`, `voice`, `enlarge`, `cut-out`, or "" for nothing.
    pub needs: &'static str,
}

const fn port(name: &'static str, kind: Kind) -> Port {
    Port {
        name,
        kind,
        optional: false,
    }
}

const fn set(name: &'static str, range: Range, usual: &'static str, help: &'static str) -> Setting {
    Setting {
        name,
        range,
        usual,
        help,
    }
}

const SOUND: &[Port] = &[port("sound", Kind::Sound)];
const PICTURE: &[Port] = &[port("picture", Kind::Picture)];
const WORDS: &[Port] = &[port("words", Kind::Words)];
const TEXT: &[Port] = &[port("text", Kind::Text)];

/// Every tool there is.
pub const TOOLS: &[Tool] = &[
    Tool {
        id: "sound.clean",
        label: "Remove background noise",
        help: "Lowers steady noise such as a fan or hiss and keeps the voice.",
        takes: SOUND,
        gives: SOUND,
        settings: &[set("strength_db", Range::Number(3.0, 40.0), "18", "How much quieter the noise gets, in dB")],
        needs: "",
    },
    Tool {
        id: "sound.level",
        label: "Set the loudness",
        help: "Makes the whole recording as loud as podcasts or videos usually are, without clipping.",
        takes: SOUND,
        gives: SOUND,
        settings: &[set("lufs", Range::Number(-36.0, -9.0), "-16", "Loudness in LUFS: -16 for podcasts, -14 for most video sites, -23 for European television")],
        needs: "",
    },
    Tool {
        id: "sound.speed",
        label: "Faster or slower",
        help: "Changes the length and keeps the pitch of the voice.",
        takes: SOUND,
        gives: SOUND,
        settings: &[set("speed", Range::Number(0.5, 2.0), "1", "2 = twice as fast, 0.5 = half as fast")],
        needs: "",
    },
    Tool {
        id: "sound.mix",
        label: "Lay one sound over another",
        help: "For example music under a voice.",
        takes: &[port("sound", Kind::Sound), port("over", Kind::Sound)],
        gives: SOUND,
        settings: &[
            set("start_ms", Range::Whole(0, 600_000), "0", "When the second sound begins, in thousandths of a second"),
            set("gain_db", Range::Number(-40.0, 12.0), "0", "How much louder or quieter the second sound is, in dB"),
        ],
        needs: "",
    },
    Tool {
        id: "speech.words",
        label: "Write down what is said",
        help: "Finds every spoken word and its time.",
        takes: SOUND,
        gives: WORDS,
        settings: &[set("language", Range::Text(8), "\"auto\"", "Two letters such as en or de, or auto")],
        needs: "speech-to-text",
    },
    Tool {
        id: "speech.edit",
        label: "Edit by text",
        help: "Take out words, filler sounds and long pauses; the recording is cut to match.",
        takes: &[port("sound", Kind::Sound), port("words", Kind::Words)],
        gives: &[port("sound", Kind::Sound), port("words", Kind::Words), port("cuts", Kind::CutList)],
        settings: &[
            set("remove_words", Range::Numbers, "[]", "Numbers of the words to take out; the first word is 0"),
            set("keep_words", Range::Runs, "", "Only these runs of words, first and last, in this order"),
            set("remove_fillers", Range::Flag, "false", "Take out um, uh and the like"),
            set("max_pause_ms", Range::Whole(100, 5_000), "", "Shorten every pause to this length"),
        ],
        needs: "",
    },
    Tool {
        id: "speech.captions",
        label: "Captions",
        help: "A caption file for a video, two lines at most.",
        takes: WORDS,
        gives: TEXT,
        settings: &[
            set("format", Range::Choice(&["srt", "vtt"]), "\"srt\"", "File format"),
            set("line_chars", Range::Whole(16, 80), "42", "Most characters in a line"),
        ],
        needs: "",
    },
    Tool {
        id: "speech.clips",
        label: "Find clips",
        help: "Whole sentences of a chosen length that can stand alone, or that contain chosen words.",
        takes: WORDS,
        gives: TEXT,
        settings: &[
            set("min_s", Range::Number(2.0, 600.0), "15", "Shortest clip in seconds"),
            set("max_s", Range::Number(2.0, 600.0), "60", "Longest clip in seconds"),
            set("find", Range::Text(200), "", "Only clips with these words"),
        ],
        needs: "",
    },
    Tool {
        id: "speech.cutlist",
        label: "Cut list for a video editor",
        help: "The same cuts as a CMX 3600 file (.edl), to make them in the video.",
        takes: &[port("cuts", Kind::CutList)],
        gives: TEXT,
        settings: &[
            set("fps", Range::Choice(&["24", "25", "30"]), "\"25\"", "Pictures per second of the video"),
            set("title", Range::Text(60), "\"NEXUS cut\"", "Title in the file"),
        ],
        needs: "",
    },
    Tool {
        id: "speech.say",
        label: "Speak a text",
        help: "A built-in English voice reads the text. The result is AI-generated and marked so.",
        takes: &[],
        gives: SOUND,
        settings: &[set("text", Range::Text(600), "", "The text, at most 600 characters")],
        needs: "voice",
    },
    Tool {
        id: "speech.dub",
        label: "Speak a recording in English",
        help: "Translates speech to English, speaks it with a built-in voice at the same times and lowers the original. The result is AI-generated and marked so.",
        takes: SOUND,
        gives: &[port("sound", Kind::Sound), port("text", Kind::Text)],
        settings: &[
            set("original_db", Range::Number(-60.0, 0.0), "-20", "How much quieter the original is while the new voice speaks"),
            set("language", Range::Text(8), "\"auto\"", "Language of the recording"),
            set("lines", Range::Lines, "", "Your own lines instead of the automatic translation"),
        ],
        needs: "voice",
    },
    Tool {
        id: "picture.enlarge",
        label: "Make larger",
        help: "Two or four times as large on each side. Fine detail is guessed by a model.",
        takes: PICTURE,
        gives: PICTURE,
        settings: &[set("scale", Range::Choice(&["2", "4"]), "\"2\"", "How many times larger")],
        needs: "enlarge",
    },
    Tool {
        id: "picture.cutout",
        label: "Remove the background",
        help: "Keeps the main person or thing, on nothing or on one colour.",
        takes: PICTURE,
        gives: &[port("cutout", Kind::Cutout), port("mask", Kind::Picture)],
        settings: &[set("background", Range::Colour, "", "A colour such as #ffffff; empty = see-through")],
        needs: "cut-out",
    },
    Tool {
        id: "picture.erase",
        label: "Erase something",
        help: "Fills the marked places with what is around them.",
        takes: &[
            port("picture", Kind::Picture),
            Port { name: "mask", kind: Kind::Picture, optional: true },
        ],
        gives: PICTURE,
        settings: &[
            set("boxes", Range::Boxes, "[]", "Rectangles to erase: left, top, width, height"),
            set("grow", Range::Whole(0, 32), "4", "Erase this many more pixels around, for soft edges and shadows"),
        ],
        needs: "",
    },
];

/// One spoken line of `speech.dub`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Line {
    pub start_ms: u64,
    pub end_ms: u64,
    pub text: String,
}

/// A flow as it is written down.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Flow {
    pub format: String,
    #[serde(default)]
    pub name: String,
    /// Name and kind (`sound` or `picture`) of what the person brings.
    #[serde(default)]
    pub inputs: BTreeMap<String, Kind>,
    pub steps: Vec<Step>,
    /// What the person gets: `step.port`, or `step` when the step gives one thing.
    pub outputs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub id: String,
    pub tool: String,
    /// For each port of the tool: `input.<name>`, `step.port` or `step`.
    #[serde(default, rename = "in")]
    pub takes: BTreeMap<String, String>,
    #[serde(default)]
    pub set: BTreeMap<String, Value>,
}

/// Where a value comes from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum From {
    Input(String),
    /// Step number and port name.
    Step(usize, &'static str),
}

/// One checked step.
pub struct Ready {
    pub id: String,
    pub tool: &'static Tool,
    pub takes: HashMap<&'static str, From>,
    /// All settings that have a value, the usual ones filled in.
    pub set: HashMap<&'static str, Value>,
}

/// A flow that can run.
pub struct Plan {
    pub inputs: BTreeMap<String, Kind>,
    pub steps: Vec<Ready>,
    /// Name as written, source and kind.
    pub outputs: Vec<(String, From, Kind)>,
}

/// A name that is safe in a reference, a file name and a log.
fn good_name(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn tool(id: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|t| t.id == id)
}

/// Checks a value against a range.
fn fits(r: Range, v: &Value) -> bool {
    let whole = |v: &Value| v.as_u64().is_some_and(|n| n <= 1 << 32);
    match r {
        Range::Number(lo, hi) => v.as_f64().is_some_and(|n| n >= lo && n <= hi),
        Range::Whole(lo, hi) => v.as_u64().is_some_and(|n| n >= lo && n <= hi),
        Range::Flag => v.is_boolean(),
        Range::Text(most) => v.as_str().is_some_and(|s| {
            s.chars().count() <= most && !s.chars().any(|c| c.is_control() && c != '\n')
        }),
        Range::Choice(c) => v.as_str().is_some_and(|s| c.contains(&s)),
        Range::Colour => colour(v).is_some(),
        Range::Numbers => v
            .as_array()
            .is_some_and(|a| a.len() <= crate::media_edit::MAX_WORDS && a.iter().all(whole)),
        Range::Runs => v.as_array().is_some_and(|a| {
            a.len() <= crate::media_edit::MAX_PARTS
                && a.iter().all(|r| {
                    r.as_array()
                        .is_some_and(|r| r.len() == 2 && r.iter().all(whole))
                })
        }),
        Range::Boxes => v.as_array().is_some_and(|a| {
            a.len() <= 64
                && a.iter().all(|r| {
                    r.as_array()
                        .is_some_and(|r| r.len() == 4 && r.iter().all(whole))
                })
        }),
        Range::Lines => v.as_array().is_some_and(|a| {
            (1..=500).contains(&a.len())
                && a.iter().all(|l| {
                    serde_json::from_value::<Line>(l.clone()).is_ok_and(|l| {
                        l.start_ms < l.end_ms
                            && l.end_ms <= 600_000
                            && !l.text.trim().is_empty()
                            && l.text.chars().count() <= 600
                    })
                })
        }),
    }
}

/// `#rrggbb` as numbers.
pub fn colour(v: &Value) -> Option<[u8; 3]> {
    let h = v.as_str()?.strip_prefix('#')?;
    let b = hex::decode(h).ok()?;
    b.try_into().ok()
}

/// Checks a whole flow.
///
/// # Errors
/// One reason that names the place, for example `step cut: unknown tool` or `step cut: setting lufs is out of range`.
pub fn check(flow: &Flow) -> Result<Plan, String> {
    if flow.format != FORMAT {
        return Err(format!("the format must be {FORMAT}"));
    }
    if flow.name.chars().count() > 80 || flow.name.chars().any(char::is_control) {
        return Err("the name is too long or has control characters".into());
    }
    if flow.inputs.len() > MAX_INPUTS || flow.steps.is_empty() || flow.steps.len() > MAX_STEPS {
        return Err(format!(
            "a flow has 1 to {MAX_STEPS} steps and at most {MAX_INPUTS} inputs"
        ));
    }
    for (n, k) in &flow.inputs {
        if !good_name(n) || !matches!(k, Kind::Sound | Kind::Picture) {
            return Err(
                "an input needs a name of small letters and is a sound or a picture".into(),
            );
        }
    }
    let mut steps: Vec<Ready> = Vec::new();
    // SECURITY: a name is looked up only among inputs and EARLIER steps, so a flow cannot go round in circles.
    let find = |name: &str, steps: &[Ready]| -> Option<(From, Kind)> {
        if let Some(i) = name.strip_prefix("input.") {
            return flow.inputs.get(i).map(|k| (From::Input(i.into()), *k));
        }
        let (id, p) = name.split_once('.').unwrap_or((name, ""));
        let n = steps.iter().position(|s| s.id == id)?;
        let gives = steps[n].tool.gives;
        let port = match p {
            "" if gives.len() == 1 => &gives[0],
            _ => gives.iter().find(|g| g.name == p)?,
        };
        Some((From::Step(n, port.name), port.kind))
    };
    for s in &flow.steps {
        if !good_name(&s.id) || s.id == "input" || steps.iter().any(|x| x.id == s.id) {
            return Err("every step needs its own name of small letters, digits, - or _".into());
        }
        let bad = |what: String| format!("step {}: {what}", s.id);
        let t = tool(&s.tool).ok_or_else(|| bad("unknown tool".into()))?;
        let mut takes = HashMap::new();
        for p in t.takes {
            let Some(name) = s.takes.get(p.name) else {
                if p.optional {
                    continue;
                }
                return Err(bad(format!("{} is not connected", p.name)));
            };
            let (from, kind) =
                find(name, &steps).ok_or_else(|| bad(format!("{} comes from nowhere", p.name)))?;
            if kind != p.kind {
                return Err(bad(format!("{} has the wrong kind", p.name)));
            }
            takes.insert(p.name, from);
        }
        if s.takes.keys().any(|k| t.takes.iter().all(|p| p.name != k)) {
            return Err(bad("connects something that this tool does not take".into()));
        }
        if s.set.keys().any(|k| t.settings.iter().all(|x| x.name != k)) {
            return Err(bad("has a setting that this tool does not know".into()));
        }
        let mut set = HashMap::new();
        for x in t.settings {
            match s.set.get(x.name).filter(|v| !v.is_null()) {
                Some(v) if fits(x.range, v) => {
                    set.insert(x.name, v.clone());
                }
                Some(_) => return Err(bad(format!("setting {} is out of range", x.name))),
                None if !x.usual.is_empty() => {
                    set.insert(x.name, serde_json::from_str(x.usual).unwrap_or(Value::Null));
                }
                None => {}
            }
        }
        if t.id == "speech.say"
            && set
                .get("text")
                .and_then(Value::as_str)
                .is_none_or(|x| x.trim().is_empty())
        {
            return Err(bad("setting text is missing".into()));
        }
        steps.push(Ready {
            id: s.id.clone(),
            tool: t,
            takes,
            set,
        });
    }
    if flow.outputs.is_empty() || flow.outputs.len() > MAX_STEPS {
        return Err("a flow needs at least one output".into());
    }
    let mut outputs: Vec<(String, From, Kind)> = Vec::new();
    for o in &flow.outputs {
        match find(o, &steps) {
            Some((f @ From::Step(..), k)) if outputs.iter().all(|x| x.1 != f) => {
                outputs.push((o.clone(), f, k))
            }
            _ => return Err("an output must be the result of a step, each one once".into()),
        }
    }
    Ok(Plan {
        inputs: flow.inputs.clone(),
        steps,
        outputs,
    })
}

/// The list of tools for a program that shows them. `ready` says whether what a tool needs is installed.
pub fn describe(ready: impl Fn(&str) -> bool) -> Value {
    let ports = |p: &[Port]| -> Vec<Value> {
        p.iter()
            .map(|p| json!({ "name": p.name, "kind": p.kind, "optional": p.optional }))
            .collect()
    };
    let one = |t: &Tool| {
        let settings: Vec<Value> = t
            .settings
            .iter()
            .map(|s| {
                let mut v = match s.range {
                    Range::Number(a, b) => json!({ "type": "number", "min": a, "max": b }),
                    Range::Whole(a, b) => json!({ "type": "whole", "min": a, "max": b }),
                    Range::Flag => json!({ "type": "flag" }),
                    Range::Text(n) => json!({ "type": "text", "max": n }),
                    Range::Choice(c) => json!({ "type": "choice", "choices": c }),
                    Range::Colour => json!({ "type": "colour" }),
                    Range::Numbers => json!({ "type": "numbers" }),
                    Range::Runs => json!({ "type": "runs" }),
                    Range::Boxes => json!({ "type": "boxes" }),
                    Range::Lines => json!({ "type": "lines" }),
                };
                v["name"] = json!(s.name);
                v["help"] = json!(s.help);
                v["usual"] = serde_json::from_str(s.usual).unwrap_or(Value::Null);
                v
            })
            .collect();
        json!({
            "id": t.id, "label": t.label, "help": t.help, "in": ports(t.takes), "out": ports(t.gives),
            "settings": settings, "needs": t.needs, "ready": t.needs.is_empty() || ready(t.needs),
        })
    };
    json!({
        "format": FORMAT, "max_steps": MAX_STEPS, "max_inputs": MAX_INPUTS,
        "tools": TOOLS.iter().map(one).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(v: Value) -> Result<Plan, String> {
        check(&serde_json::from_value(v).map_err(|e| e.to_string())?)
    }

    fn podcast() -> Value {
        json!({
            "format": FORMAT, "name": "Podcast", "inputs": { "rec": "sound" },
            "steps": [
                { "id": "clean", "tool": "sound.clean", "in": { "sound": "input.rec" } },
                { "id": "text", "tool": "speech.words", "in": { "sound": "clean" } },
                { "id": "cut", "tool": "speech.edit", "in": { "sound": "clean", "words": "text.words" },
                  "set": { "remove_fillers": true, "max_pause_ms": 600 } },
                { "id": "loud", "tool": "sound.level", "in": { "sound": "cut.sound" }, "set": { "lufs": -14 } },
                { "id": "subs", "tool": "speech.captions", "in": { "words": "cut.words" } }
            ],
            "outputs": ["loud", "subs"]
        })
    }

    #[test]
    fn a_real_flow_is_understood_and_usual_values_are_filled_in() {
        let p = flow(podcast()).unwrap();
        assert_eq!(p.steps.len(), 5);
        assert_eq!(p.steps[0].set["strength_db"], json!(18));
        assert_eq!(p.steps[2].takes["sound"], From::Step(0, "sound"));
        assert_eq!(p.outputs[1].2, Kind::Text);
    }

    #[test]
    fn a_faulty_flow_is_refused_with_the_place_of_the_fault() {
        let with = |path: &str, v: Value| {
            let mut f = podcast();
            *f.pointer_mut(path).unwrap() = v;
            flow(f).err().unwrap()
        };
        assert_eq!(
            with("/steps/0/tool", json!("shell.run")),
            "step clean: unknown tool"
        );
        // Forward and self references: no loops.
        assert_eq!(
            with("/steps/0/in/sound", json!("loud")),
            "step clean: sound comes from nowhere"
        );
        assert_eq!(
            with("/steps/0/in/sound", json!("clean")),
            "step clean: sound comes from nowhere"
        );
        assert_eq!(
            with("/steps/4/in/words", json!("loud")),
            "step subs: words has the wrong kind"
        );
        assert_eq!(
            with("/steps/3/set/lufs", json!(5)),
            "step loud: setting lufs is out of range"
        );
        assert_eq!(
            with("/steps/3/set/lufs", json!("-14")),
            "step loud: setting lufs is out of range"
        );
        assert_eq!(
            with("/steps/1/id", json!("clean")),
            "every step needs its own name of small letters, digits, - or _"
        );
        assert_eq!(
            with("/steps/1/id", json!("../x")),
            "every step needs its own name of small letters, digits, - or _"
        );
        assert_eq!(
            with("/steps/3/set", json!({ "path": "/etc" })),
            "step loud: has a setting that this tool does not know"
        );
        assert!(with("/outputs", json!(["input.rec"])).contains("output"));
        assert!(with("/outputs", json!(["subs", "subs.text"])).contains("output"));
        assert!(with("/inputs", json!({ "rec": "words" })).contains("input"));
        // A step that gives two things must be named with its port.
        assert_eq!(
            with("/steps/3/in/sound", json!("cut")),
            "step loud: sound comes from nowhere"
        );
        let mut many = podcast();
        many["steps"] = json!(vec![json!({ "id": "a", "tool": "speech.say" }); 33]);
        assert!(flow(many).is_err());
    }

    #[test]
    fn every_tool_of_the_list_is_well_formed() {
        for t in TOOLS {
            for s in t.settings.iter().filter(|s| !s.usual.is_empty()) {
                let v = serde_json::from_str(s.usual).unwrap();
                assert!(fits(s.range, &v), "{} {}", t.id, s.name);
            }
            assert!(!t.gives.is_empty() && TOOLS.iter().filter(|x| x.id == t.id).count() == 1);
        }
        let d = describe(|n| n != "voice");
        let say = d["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["id"] == "speech.say")
            .unwrap();
        assert_eq!(say["ready"], json!(false));
        assert!(fits(Range::Colour, &json!("#00ff7F")) && !fits(Range::Colour, &json!("#00ff7")));
        assert!(!fits(
            Range::Lines,
            &json!([{ "start_ms": 5, "end_ms": 5, "text": "x" }])
        ));
    }
}
