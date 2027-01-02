// =============================================================================
// File: crates/nexus-bench/src/cli.rs
// Purpose: what each `nexus-bench` command accepts (plan row NBS-56): the help text, one table with the options and
//          the number of arguments of every command, and the check that refuses a command line outside that table.
//          The binary (src/bin/nexus-bench.rs) runs the check before it reads any file.
//          Docs: docs/commands/nexus-bench.md.
// Inputs / trust boundaries: the command line of the local user or of a calling script.
// Outputs: Ok, or the text for standard error (the binary then exits with code 2). Nothing is read or written here.
// Security controls:
//   - CWE-636 / CWE-20 (NIST SI-10): an allow-list per command. A mistyped `--require-pq` stops the tool; skipping
//     it would accept records without the post-quantum signature, and the caller would never know.
//   - CWE-117 / CWE-150: the caller's own words are printed with debug escaping only.
// Dependencies: std only.
// =============================================================================

//! The command line of `nexus-bench`: help text, table of commands, and the check against that table.

/// The help text. Each command starts with two spaces and `nexus-bench`; its further lines are indented deeper.
/// A unit test keeps it equal to [`COMMANDS`], and an integration test keeps the docs page equal to it.
pub const USAGE: &str = "usage:
  nexus-bench registry [--axis AXIS] [--signature SIG]
  nexus-bench profiles
  nexus-bench key --key-dir DIR [--pq]
  nexus-bench sign-result FILE --key-dir DIR --out FILE [--pq]
  nexus-bench sign-import FILE --key-dir DIR --out FILE [--pq]
  nexus-bench verify PATH... [--require-pq]
  nexus-bench score PATH... [--model KEY] [--view all|network] [--rounds N]
                    [--admitted HEX[,HEX]] [--tolerance PERMILLE] [--require-pq]
  nexus-bench sheet PATH... --out FILE [--model KEY] [--target ID=N[,ID=N]] [--require-pq]
  nexus-bench cite FILE [--require-pq]
  nexus-bench block PATH... --model KEY [--base KEY] [--compare N] [--view all|network] [--rounds N]
                    [--admitted HEX[,HEX]] [--tolerance PERMILLE] [--readme FILE --out FILE] [--require-pq]
  nexus-bench import epoch|lmarena|huggingface DIR --key-dir DIR --out-dir DIR [--retrieved-at TIME] [--pq]
  nexus-bench import vendor PAGE --map FILE --key-dir DIR --out-dir DIR [--review FILE] [--retrieved-at TIME] [--pq]
  nexus-bench vendor tables PAGE
  nexus-bench export PATH... --out FILE [--rounds N] [--admitted HEX[,HEX]] [--tolerance PERMILLE] [--require-pq]
  nexus-bench hf-eval-results PATH... --model CID --source-url URL --out FILE
                    [--admitted HEX[,HEX]] [--tolerance PERMILLE] [--require-pq]
  nexus-bench pack build SPEC --items FILE --out-dir DIR --key-dir DIR [--sealed-permille N] [--pq]
  nexus-bench pack verify DIR [--require-pq]
  nexus-bench irt fit PATH... --out FILE [--min-models N] [--iterations N] [--anchor AXIS=LOW,HIGH]... [--require-pq]
  nexus-bench irt select --irt FILE --benchmark ID [--data SHA256 --n N --seed S] --k N --out FILE
  nexus-bench irt estimate RECORD --irt FILE --selection FILE [--require-pq]
  nexus-bench quality PATH... [--packs DIR] [--irt FILE] [--model-dates FILE] [--min-models N] [--require-pq]
  nexus-bench judge rubrics
  nexus-bench judge prompt --rubric ID --question FILE --answer FILE [--reference FILE]
  nexus-bench judge commit --rubric ID --judge-model CID --judge-family F --item ID --answer FILE --reply FILE
                    --key-dir DIR --out FILE --secret-out FILE [--pq]
  nexus-bench judge reveal --commit FILE --secret FILE (--candidate CID --candidate-family F | --calibration)
                    --key-dir DIR --out FILE [--pq]
  nexus-bench judge verify COMMIT REVEAL [--require-pq]
  nexus-bench judge calibrate DIR --gold FILE [--require-pq]
  nexus-bench reviews FILE --reviews-key HEX
  nexus-bench reviews FILE... --reviews-trust TRUST
  nexus-bench queue sign-job|sign-witness|sign-claim|sign-part FILE --key-dir DIR --out FILE [--pq]
  nexus-bench queue verify PATH... [--require-pq]
  nexus-bench queue order PATH... [--witnesses K] [--require-pq]
  nexus-bench queue winner PATH... --job CID --shard N [--role primary|verify|tiebreak] [--now TIME]
                    [--exclude HEX[,HEX]] [--admitted HEX[,HEX]] [--result-cid CID --permille N] [--require-pq]
  nexus-bench queue draw --result-cid CID --permille N --key-dir DIR
  nexus-bench queue tally PATH... [--admitted HEX[,HEX]] [--tolerance PERMILLE] [--require-pq]
  nexus-bench queue parts PATH... [--job CID] [--admitted HEX[,HEX]] [--tolerance PERMILLE] [--require-pq]
  nexus-bench host sign PATH... --key-dir DIR --out FILE [--days N] [--now TIME] [--pq] [--require-pq]
  nexus-bench host verify PATH... [--require-pq]
  nexus-bench host check PATH... --model CID --benchmark ID --min VALUE [--min-items N] [--max-age-days N]
                    [--confident] [--confirmed N --admitted HEX[,HEX] [--tolerance PERMILLE]] [--now TIME] [--require-pq]
  nexus-bench host pick PATH... (--candidates FILE | --models-dir DIR) --key HEX --benchmark ID --min VALUE
                    [--hardware TEXT] [--min-items N] [--max-age-days N] [--confident] [--now TIME] [--require-pq]
  nexus-bench host export PATH... --out FILE [--admitted HEX[,HEX]] [--cards-only] [--min-items N] [--max-age-days N]
                    [--now TIME] [--require-pq]
  nexus-bench host export-check FILE
  nexus-bench evidence PATH... [--model-file FILE] [--require-pq]
  nexus-bench evidence-check FILE
  nexus-bench api-check FILE
  nexus-bench connectome [--neurons N] [--ticks N]
  nexus-bench router-compare [--repetitions N] [--seed N]
  nexus-bench meta-metrics [--cal-items N] [--mae-micro N] [--agreement-micro N] [--alias LABEL]
  nexus-bench distill-gate --rubric ID --score N [--draft-banner] [--cal-items N] [--mae-micro N] [--agreement-micro N] [--min-score N]
PATH is a file or a folder (its *.json files, not its sub-folders).
Commands that score results also read job and part records: the shards of one job then count as one run. With --admitted
(keys you trust) results that at least two of these keys contradict are left out.
Review lists for published scores: verify, score, sheet, cite, block, export, hf-eval-results, irt fit, irt estimate, quality
take [--reviews FILE --reviews-key HEX [--reviewed-only]] (NBS-23): imports that the master's signed list rejected are
refused, and with --reviewed-only unreviewed imports too; or
[--reviews FILE]... --reviews-trust TRUST [--reviewed-only]: several reviewers' lists, your own trusted
reviewer keys and quorums (docs/files/bench-review-trust.md).
An option that a command does not take, an option without its value or given twice, and a wrong number of arguments
stop the tool with exit code 2 before any file is read. Write ./-name for a file whose name starts with a dash.";

/// Options that stand alone. Every other option takes the next word as its value.
pub const SWITCHES: &[&str] = &[
    "--pq",
    "--require-pq",
    "--calibration",
    "--reviewed-only",
    "--confident",
    "--cards-only",
    "--draft-banner",
];

/// Extra options of the commands that read import records (review lists, NBS-23/37).
pub const REVIEW_OPTIONS: &[&str] = &[
    "--reviews",
    "--reviews-key",
    "--reviews-trust",
    "--reviewed-only",
];

/// No upper limit on paths here; the files behind them are counted and capped where they are read (CWE-400).
const MANY: usize = usize::MAX;

/// What one command accepts.
pub struct Command {
    /// The words as the help text writes them: `verify`, `irt fit`, `queue sign-job|sign-witness|sign-claim|sign-part`.
    pub words: &'static str,
    /// Fewest and most arguments after the words.
    pub arguments: (usize, usize),
    /// True when the command reads import records and so takes [`REVIEW_OPTIONS`] too.
    pub reviews: bool,
    /// Its own options.
    pub options: &'static [&'static str],
}

/// A row for a command that reads no import records.
const fn row(
    words: &'static str,
    fewest: usize,
    most: usize,
    options: &'static [&'static str],
) -> Command {
    Command {
        words,
        arguments: (fewest, most),
        reviews: false,
        options,
    }
}

/// A row for a command that reads import records.
const fn reading(
    words: &'static str,
    fewest: usize,
    most: usize,
    options: &'static [&'static str],
) -> Command {
    Command {
        words,
        arguments: (fewest, most),
        reviews: true,
        options,
    }
}

/// Every command of the tool.
///
/// SECURITY: this is the allow-list that [`check`] applies (CWE-20). When a command starts to use an option, add it
/// here and to [`USAGE`]; until then the option is refused, never ignored.
pub const COMMANDS: &[Command] = &[
    row("registry", 0, 0, &["--axis", "--signature"]),
    row("profiles", 0, 0, &[]),
    row("key", 0, 0, &["--key-dir", "--pq"]),
    row("sign-result", 1, 1, &["--key-dir", "--out", "--pq"]),
    row("sign-import", 1, 1, &["--key-dir", "--out", "--pq"]),
    reading("verify", 1, MANY, &["--require-pq"]),
    reading(
        "score",
        1,
        MANY,
        &[
            "--model",
            "--view",
            "--rounds",
            "--admitted",
            "--tolerance",
            "--require-pq",
        ],
    ),
    reading(
        "sheet",
        1,
        MANY,
        &["--out", "--model", "--target", "--require-pq"],
    ),
    reading("cite", 1, 1, &["--require-pq"]),
    reading(
        "block",
        1,
        MANY,
        &[
            "--model",
            "--base",
            "--compare",
            "--view",
            "--rounds",
            "--admitted",
            "--tolerance",
            "--readme",
            "--out",
            "--require-pq",
        ],
    ),
    row(
        "import epoch|lmarena|huggingface",
        1,
        1,
        &["--key-dir", "--out-dir", "--retrieved-at", "--pq"],
    ),
    row(
        "import vendor",
        1,
        1,
        &[
            "--map",
            "--key-dir",
            "--out-dir",
            "--review",
            "--retrieved-at",
            "--pq",
        ],
    ),
    row("vendor tables", 1, 1, &[]),
    reading(
        "export",
        1,
        MANY,
        &[
            "--out",
            "--rounds",
            "--admitted",
            "--tolerance",
            "--require-pq",
        ],
    ),
    reading(
        "hf-eval-results",
        1,
        MANY,
        &[
            "--model",
            "--source-url",
            "--out",
            "--admitted",
            "--tolerance",
            "--require-pq",
        ],
    ),
    row(
        "pack build",
        1,
        1,
        &[
            "--items",
            "--out-dir",
            "--key-dir",
            "--sealed-permille",
            "--pq",
        ],
    ),
    row("pack verify", 1, 1, &["--require-pq"]),
    reading(
        "irt fit",
        1,
        MANY,
        &[
            "--out",
            "--min-models",
            "--iterations",
            "--anchor",
            "--require-pq",
        ],
    ),
    row(
        "irt select",
        0,
        0,
        &[
            "--irt",
            "--benchmark",
            "--data",
            "--n",
            "--seed",
            "--k",
            "--out",
        ],
    ),
    reading(
        "irt estimate",
        1,
        1,
        &["--irt", "--selection", "--require-pq"],
    ),
    reading(
        "quality",
        1,
        MANY,
        &[
            "--packs",
            "--irt",
            "--model-dates",
            "--min-models",
            "--require-pq",
        ],
    ),
    row("judge rubrics", 0, 0, &[]),
    row(
        "judge prompt",
        0,
        0,
        &["--rubric", "--question", "--answer", "--reference"],
    ),
    row(
        "judge commit",
        0,
        0,
        &[
            "--rubric",
            "--judge-model",
            "--judge-family",
            "--item",
            "--answer",
            "--reply",
            "--key-dir",
            "--out",
            "--secret-out",
            "--pq",
        ],
    ),
    row(
        "judge reveal",
        0,
        0,
        &[
            "--commit",
            "--secret",
            "--candidate",
            "--candidate-family",
            "--calibration",
            "--key-dir",
            "--out",
            "--pq",
        ],
    ),
    row("judge verify", 2, 2, &["--require-pq"]),
    row("judge calibrate", 1, 1, &["--gold", "--require-pq"]),
    // One list with --reviews-key, any number with --reviews-trust (see `check`).
    row("reviews", 1, MANY, &["--reviews-key", "--reviews-trust"]),
    row(
        "queue sign-job|sign-witness|sign-claim|sign-part",
        1,
        1,
        &["--key-dir", "--out", "--pq"],
    ),
    row("queue verify", 1, MANY, &["--require-pq"]),
    row("queue order", 1, MANY, &["--witnesses", "--require-pq"]),
    row(
        "queue winner",
        1,
        MANY,
        &[
            "--job",
            "--shard",
            "--role",
            "--now",
            "--exclude",
            "--admitted",
            "--result-cid",
            "--permille",
            "--require-pq",
        ],
    ),
    row(
        "queue draw",
        0,
        0,
        &["--result-cid", "--permille", "--key-dir"],
    ),
    row(
        "queue tally",
        1,
        MANY,
        &["--admitted", "--tolerance", "--require-pq"],
    ),
    row(
        "queue parts",
        1,
        MANY,
        &["--job", "--admitted", "--tolerance", "--require-pq"],
    ),
    row(
        "host sign",
        1,
        MANY,
        &[
            "--key-dir",
            "--out",
            "--days",
            "--now",
            "--pq",
            "--require-pq",
        ],
    ),
    row("host verify", 1, MANY, &["--require-pq"]),
    row(
        "host check",
        1,
        MANY,
        &[
            "--model",
            "--benchmark",
            "--min",
            "--min-items",
            "--max-age-days",
            "--confident",
            "--confirmed",
            "--admitted",
            "--tolerance",
            "--now",
            "--require-pq",
        ],
    ),
    row(
        "host pick",
        1,
        MANY,
        &[
            "--candidates",
            "--models-dir",
            "--key",
            "--benchmark",
            "--min",
            "--hardware",
            "--min-items",
            "--max-age-days",
            "--confident",
            "--now",
            "--require-pq",
        ],
    ),
    row(
        "host export",
        1,
        MANY,
        &[
            "--out",
            "--admitted",
            "--cards-only",
            "--min-items",
            "--max-age-days",
            "--now",
            "--require-pq",
        ],
    ),
    row("host export-check", 1, 1, &[]),
    row("evidence", 1, MANY, &["--model-file", "--require-pq"]),
    row("evidence-check", 1, 1, &[]),
    row("api-check", 1, 1, &[]),
    row("connectome", 0, 0, &["--neurons", "--ticks"]),
    row("router-compare", 0, 0, &["--repetitions", "--seed"]),
    row(
        "meta-metrics",
        0,
        0,
        &["--cal-items", "--mae-micro", "--agreement-micro", "--alias"],
    ),
    row(
        "distill-gate",
        0,
        0,
        &[
            "--rubric",
            "--score",
            "--draft-banner",
            "--cal-items",
            "--mae-micro",
            "--agreement-micro",
            "--min-score",
        ],
    ),
];

/// The options of a command line in the order given, each with its value.
pub type Options = Vec<(String, Option<String>)>;

/// Splits the words after the command name into arguments and options.
///
/// A switch has the value `None`; so has any other option when no value follows it. Nothing is judged here:
/// [`check`] refuses what is wrong and names it.
pub fn split(words: Vec<String>) -> (Vec<String>, Options) {
    let (mut arguments, mut options) = (Vec::new(), Options::new());
    let mut it = words.into_iter().peekable();
    while let Some(w) = it.next() {
        if !w.starts_with("--") {
            arguments.push(w);
        } else if SWITCHES.contains(&w.as_str()) {
            options.push((w, None));
        } else {
            // SECURITY: the next option is never taken as a value. `--out --require-pq` would write a file with
            // that name and drop the requirement (CWE-636).
            let value = it.next_if(|v| !v.starts_with("--"));
            options.push((w, value));
        }
    }
    (arguments, options)
}

/// Refuses a command line that holds anything its command does not take.
///
/// `command` is the first word; `arguments` and `options` come from [`split`] (a sub-command such as `fit` is the
/// first argument). On refusal returns the text for standard error: what is wrong and the help lines of that
/// command, or the whole help text when there is no such command. The caller exits with code 2.
///
/// Security: each option must be in the command's row, must have its value, and may be given only once, because of
/// two values one would be dropped without a word (CWE-636, CWE-20). A word with a single dash is a mistyped option,
/// not a file: `cite FILE -require-pq` must not run without the requirement. The caller's words are printed with
/// debug escaping, so control characters in them reach no terminal or log (CWE-117, CWE-150).
pub fn check(
    command: &str,
    arguments: &[String],
    options: &[(String, Option<String>)],
) -> Result<(), String> {
    let found = COMMANDS.iter().find(|c| match c.words.split_once(' ') {
        None => c.words == command,
        Some((group, subs)) => {
            group == command
                && arguments
                    .first()
                    .is_some_and(|a| subs.split('|').any(|s| s == a))
        }
    });
    let Some(row) = found else {
        return Err(USAGE.into());
    };
    let refuse = |why: String| Err(format!("error: {why}\n{}", usage_of(row.words)));
    let count = |o: &str| options.iter().filter(|(k, _)| k == o).count();
    let own_trust = count("--reviews-trust") > 0;
    for (o, value) in options {
        let o = o.as_str();
        if !row.options.contains(&o) && !(row.reviews && REVIEW_OPTIONS.contains(&o)) {
            return refuse(format!("unknown option {o:?}"));
        }
        if SWITCHES.contains(&o) {
            continue; // a switch given twice says the same thing twice
        }
        if value.is_none() {
            return refuse(format!("option {o:?} needs a value"));
        }
        // One anchor pair per axis, and one list per reviewer when the caller's own trust file judges them.
        let repeats = o == "--anchor" || (o == "--reviews" && own_trust);
        if count(o) > 1 && !repeats {
            return refuse(format!("option {o:?} given more than once"));
        }
    }
    let arguments = &arguments[usize::from(row.words.contains(' '))..];
    if let Some(a) = arguments.iter().find(|a| a.starts_with('-')) {
        return refuse(format!("unknown option {a:?}"));
    }
    let (fewest, mut most) = row.arguments;
    if command == "reviews" && !own_trust {
        most = 1; // SECURITY: one key judges one list; a second list would be skipped without a word (CWE-636)
    }
    if arguments.len() < fewest {
        return refuse("an argument is missing".into());
    }
    if let Some(a) = arguments.get(most) {
        return refuse(format!("unexpected argument {a:?}"));
    }
    Ok(())
}

/// The help lines of one command, `words` as its row writes them.
fn usage_of(words: &str) -> String {
    let start = format!("  nexus-bench {words}");
    let mut out = String::from("usage:");
    let mut inside = false;
    for line in USAGE.lines().skip(1) {
        // A deeper indented line belongs to the command above it.
        if !line.starts_with("    ") {
            inside = line
                .strip_prefix(&start)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '));
        }
        if inside {
            out.push('\n');
            out.push_str(line);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// Runs `split` and `check` on a command line written as words.
    fn line(words: &[&str]) -> Result<(), String> {
        let (a, o) = split(words[1..].iter().map(|w| w.to_string()).collect());
        check(words[0], &a, &o)
    }

    /// The first line of a refusal.
    fn why(words: &[&str]) -> String {
        let e = line(words).expect_err(&format!("accepted: {words:?}"));
        e.lines().next().unwrap_or_default().to_string()
    }

    /// A row's command words (its first spelling) and its fewest arguments.
    fn shortest(c: &Command) -> Vec<&'static str> {
        let mut w: Vec<&str> = c
            .words
            .split(' ')
            .map(|x| x.split('|').next().unwrap())
            .collect();
        w.extend(std::iter::repeat_n("x", c.arguments.0));
        w
    }

    /// The option names in a piece of help text.
    fn named(text: &str) -> BTreeSet<String> {
        text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            .filter(|w| w.starts_with("--"))
            .map(String::from)
            .collect()
    }

    #[test]
    fn help_text_and_table_agree() {
        for c in COMMANDS {
            let text = usage_of(c.words);
            let own: BTreeSet<String> = c.options.iter().map(|o| o.to_string()).collect();
            assert_eq!(own.len(), c.options.len(), "{}: an option twice", c.words);
            assert_eq!(named(&text), own, "{}", c.words);
            // Arguments are the words in capitals between the command and its first option.
            let mut most = 0;
            for l in text.lines().skip(1) {
                let Some(rest) = l.strip_prefix(&format!("  nexus-bench {}", c.words)) else {
                    continue;
                };
                let args: Vec<&str> = rest
                    .split_whitespace()
                    .take_while(|w| !w.starts_with(['-', '[', '(']))
                    .collect();
                assert_eq!(args.len(), c.arguments.0, "{}: {args:?}", c.words);
                let many = args.iter().any(|a| a.ends_with("..."));
                most = most.max(if many { MANY } else { args.len() });
            }
            assert_eq!(most, c.arguments.1, "{}", c.words);
        }
        // Nothing in the help text is missing from the table (`reviews` has two lines).
        let lines = USAGE
            .lines()
            .filter(|l| l.starts_with("  nexus-bench "))
            .count();
        assert_eq!(lines, COMMANDS.len() + 1);
        let with_lists: Vec<&str> = COMMANDS
            .iter()
            .filter(|c| c.reviews)
            .map(|c| c.words)
            .collect();
        assert!(USAGE.contains(&format!("{}\ntake [--reviews", with_lists.join(", "))));
    }

    #[test]
    fn every_command_takes_its_own_options_and_no_other() {
        let all: BTreeSet<&str> = COMMANDS
            .iter()
            .flat_map(|c| c.options)
            .chain(REVIEW_OPTIONS)
            .copied()
            .collect();
        for s in SWITCHES {
            assert!(all.contains(s), "{s} belongs to no command");
        }
        for c in COMMANDS {
            let base = shortest(c);
            assert_eq!(line(&base), Ok(()), "{base:?}");
            let with = |more: &[&'static str]| [base.as_slice(), more].concat();
            for &o in &all {
                let own = c.options.contains(&o) || (c.reviews && REVIEW_OPTIONS.contains(&o));
                if !own {
                    assert_eq!(
                        why(&with(&[o, "v"])),
                        format!("error: unknown option {o:?}")
                    );
                } else if SWITCHES.contains(&o) {
                    assert_eq!(line(&with(&[o])), Ok(()));
                    assert_eq!(line(&with(&[o, o])), Ok(()));
                } else {
                    assert_eq!(
                        line(&with(&[o, "-5"])),
                        Ok(()),
                        "a value may start with one dash"
                    );
                    let empty = format!("error: option {o:?} needs a value");
                    assert_eq!(why(&with(&[o])), empty);
                    assert_eq!(why(&with(&[o, "--require-pq"])), empty);
                    if o != "--anchor" {
                        let twice = format!("error: option {o:?} given more than once");
                        assert_eq!(why(&with(&[o, "v", o, "v"])), twice);
                    }
                }
            }
            // The mistakes that used to pass: a letter left out, one dash, `=`, a value for a switch.
            for bad in ["--requir-pq", "-require-pq", "--require-pq=1", "--", "-"] {
                let unknown = format!("error: unknown option {bad:?}");
                assert_eq!(why(&with(&[bad])), unknown);
                assert_eq!(why(&with(&[bad, "x"])), unknown);
            }
            if c.arguments.1 != MANY {
                assert_eq!(why(&with(&["more"])), "error: unexpected argument \"more\"");
            }
            if c.arguments.0 > 0 {
                let short = &base[..base.len() - 1];
                assert_eq!(why(short), "error: an argument is missing");
            }
        }
    }

    #[test]
    fn options_that_may_repeat() {
        let anchors = [
            "irt", "fit", "r", "--anchor", "math=a,b", "--anchor", "x=a,b",
        ];
        assert_eq!(line(&anchors), Ok(()));
        let two = ["score", "r", "--reviews", "a", "--reviews", "b"];
        let own = [&two[..], &["--reviews-trust", "t"]].concat();
        assert_eq!(line(&own), Ok(()));
        // With one pinned key only the last list was used: now the call is refused.
        let one_key = [&two[..], &["--reviews-key", "k"]].concat();
        let twice = "error: option \"--reviews\" given more than once";
        assert_eq!(why(&one_key), twice);
        assert_eq!(why(&two), twice);
        assert_eq!(line(&["reviews", "a", "b", "--reviews-trust", "t"]), Ok(()));
        assert_eq!(
            why(&["reviews", "a", "b", "--reviews-key", "k"]),
            "error: unexpected argument \"b\""
        );
    }

    #[test]
    fn a_refusal_shows_the_help_of_that_command() {
        let e = line(&["block", "r", "--modle", "k"]).unwrap_err();
        let l: Vec<&str> = e.lines().collect();
        assert_eq!(l[0], "error: unknown option \"--modle\"");
        assert_eq!(l[1], "usage:");
        assert!(l[2].starts_with("  nexus-bench block PATH..."), "{e}");
        assert!(l[3].contains("--readme") && l.len() == 4, "{e}");
        // `evidence` must not show the help of `evidence-check`.
        assert_eq!(line(&["evidence"]).unwrap_err().lines().count(), 3);
        // No such command or sub-command: the whole help text.
        for w in [
            &["frob"][..],
            &["irt"],
            &["irt", "frob"],
            &["--help"],
            &["import"],
        ] {
            assert_eq!(line(w), Err(USAGE.to_string()), "{w:?}");
        }
        // The caller's own words are escaped (CWE-150).
        let e = line(&["verify", "r", "--\u{1b}[31m"]).unwrap_err();
        assert!(!e.contains('\u{1b}') && e.contains("\\u{1b}"), "{e}");
    }
}
