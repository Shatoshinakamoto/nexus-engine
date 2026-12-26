//! File: crates/nexus-router9/src/strategy.rs
//!
//! Purpose: orders a combo's members for one request. Ports 9router's strategies (fallback, round robin with a
//! sticky limit, smart switch with session stickiness and a confidence threshold, capability auto-switch) and
//! adds NEXUS fixes:
//!  - warm first: loaded local models go first, so a fallback or rotation does not evict the model in memory;
//!  - warm-only round robin for local Ollama members (rotating cold local models reloads one per request);
//!  - a local smart classifier (no cloud call): 9router's smart router asks a hosted router model by default,
//!    so offline/local-only setups silently fell back to list order.
//! Inputs: the combo, request features (tools, pictures, size, code), which models are loaded, session id.
//! Outputs: an ordered list of `provider/model` strings and a reason line for the status log.
//! Security: pure computation over bounded inputs; session maps are size-capped and expire (CWE-400, CWE-770).
//! Dependencies: serde_json.

use crate::config::{Combo, Member, Strategy};
use serde_json::Value;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// What a request needs, read from its body.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Needs {
    pub tools: bool,
    pub vision: bool,
    pub prompt_tokens: u64,
    pub code: bool,
    pub reasoning: bool,
}

/// Reads the request's needs. Pictures count only in the latest user turn (9router rule: older pictures must not
/// pin the whole session to a vision model).
pub fn needs(body: &Value, prompt_tokens: u64, wants_thinking: bool) -> Needs {
    let msgs = body
        .get("messages")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let last_user = msgs
        .iter()
        .rev()
        .find(|m| m.get("role").and_then(Value::as_str) == Some("user"));
    let vision = last_user
        .and_then(|m| m.get("content"))
        .and_then(Value::as_array)
        .is_some_and(|a| {
            a.iter()
                .any(|p| p.get("type").and_then(Value::as_str) == Some("image_url"))
        });
    let text = last_user
        .and_then(|m| m.get("content"))
        .map(|c| c.to_string())
        .unwrap_or_default();
    let code_marks = [
        "```",
        "fn ",
        "def ",
        "class ",
        "import ",
        "error[",
        "Traceback",
        "stack trace",
        "compile",
        "refactor",
        "function",
        "bug",
    ];
    let code = code_marks.iter().any(|m| text.contains(m));
    Needs {
        tools: body
            .get("tools")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty()),
        vision,
        prompt_tokens,
        code,
        reasoning: wants_thinking,
    }
}

/// Per-combo rotation and per-session stickiness.
#[derive(Default)]
pub struct StrategyState {
    rr: HashMap<String, (usize, u32)>,
    sessions: HashMap<(String, String), (String, Instant)>,
}

const SESSION_TTL: Duration = Duration::from_secs(2 * 3600);
const MAX_SESSIONS: usize = 4096;

impl StrategyState {
    fn sticky(&mut self, combo: &str, session: &str) -> Option<String> {
        let k = (combo.to_string(), session.to_string());
        match self.sessions.get(&k) {
            Some((m, t)) if t.elapsed() < SESSION_TTL => Some(m.clone()),
            Some(_) => {
                self.sessions.remove(&k);
                None
            }
            None => None,
        }
    }
    pub(crate) fn set_sticky(&mut self, combo: &str, session: &str, model: &str) {
        if self.sessions.len() >= MAX_SESSIONS {
            self.sessions.retain(|_, (_, t)| t.elapsed() < SESSION_TTL);
            if self.sessions.len() >= MAX_SESSIONS {
                self.sessions.clear();
            }
        }
        self.sessions.insert(
            (combo.to_string(), session.to_string()),
            (model.to_string(), Instant::now()),
        );
    }
    /// Forgets a session's model after it failed, so the next turn re-evaluates (9router behaviour).
    pub fn clear_sticky(&mut self, combo: &str, session: &str) {
        self.sessions
            .remove(&(combo.to_string(), session.to_string()));
    }
}

/// Facts about a member the router already knows (from Ollama `/api/show` + `/api/ps`; cloud members: unknown).
#[derive(Clone, Debug, Default)]
pub struct MemberFacts {
    pub local: bool,
    pub warm: bool,
    /// `Some(false)` when the model is known not to support tools / vision.
    pub tools: Option<bool>,
    pub vision: Option<bool>,
    pub ctx_max: Option<u32>,
    pub price: Option<crate::spend::Price>,
    /// Requests this member is answering now.
    pub active: u32,
    /// Usual time to the first content, milliseconds.
    pub first_ms: Option<f64>,
}

/// Output length assumed when prices are compared; the real one is not known before the answer.
const TYPICAL_ANSWER: u64 = 500;

/// Sorts by a number, smallest first; equal members keep their listed order.
fn by_number(list: &[String], key: impl Fn(&str) -> f64) -> Vec<String> {
    let mut l = list.to_vec();
    l.sort_by(|a, b| key(a).total_cmp(&key(b)));
    l
}

/// Smart score of one member for a request, 0..1, plus the reason words.
fn smart_score(m: &Member, f: &MemberFacts, n: &Needs) -> f64 {
    let tags: Vec<&str> = m.tags().iter().map(String::as_str).collect();
    let mut s: f64 = 0.5;
    if n.tools {
        s += match f.tools {
            Some(true) => 0.15,
            Some(false) => -0.5,
            None => 0.0,
        };
    }
    if n.vision {
        s += match f.vision {
            Some(true) => 0.3,
            Some(false) => -0.6,
            None if tags.contains(&"vision") => 0.3,
            None => -0.1,
        };
    }
    if n.code && tags.contains(&"code") {
        s += 0.25;
    }
    if !n.code && tags.contains(&"chat") {
        s += 0.1;
    }
    if n.reasoning && tags.contains(&"reasoning") {
        s += 0.2;
    }
    if n.prompt_tokens > 24_000 && tags.contains(&"long") {
        s += 0.2;
    }
    if n.prompt_tokens < 2_000 && !n.tools && tags.contains(&"fast") {
        s += 0.15;
    }
    if let Some(c) = f.ctx_max {
        if (c as u64) < n.prompt_tokens + 512 {
            s -= 0.6;
        }
    }
    if f.warm {
        s += 0.05; // a loaded model answers sooner; small nudge only
    }
    s.clamp(0.0, 1.0)
}

/// Stable partition: members whose `pred` is true first, order kept.
fn float_up(list: Vec<String>, pred: impl Fn(&str) -> bool) -> Vec<String> {
    let (a, b): (Vec<_>, Vec<_>) = list.into_iter().partition(|m| pred(m));
    a.into_iter().chain(b).collect()
}

/// Orders the members of `combo` for this request. `facts` is keyed by `provider/model`.
pub fn order(
    st: &mut StrategyState,
    combo: &Combo,
    n: &Needs,
    facts: &HashMap<String, MemberFacts>,
    session: Option<&str>,
    warm_only_rr: bool,
    warm_first_everywhere: bool,
) -> (Vec<String>, String) {
    let names: Vec<String> = combo.models.iter().map(|m| m.model().to_string()).collect();
    let fact = |m: &str| facts.get(m).cloned().unwrap_or_default();
    let is_warm = |m: &str| fact(m).warm;
    let mut why;
    let mut list = match combo.strategy {
        Strategy::Fallback | Strategy::Fusion => {
            why = format!("{:?} in listed order", combo.strategy).to_lowercase();
            names.clone()
        }
        Strategy::Swarm => {
            // Lead first (the member tagged `lead`, else the first listed); the rest are its helpers and fallbacks.
            let lead = combo
                .models
                .iter()
                .find(|m| m.tags().iter().any(|t| t == "lead"))
                .map(|m| m.model().to_string())
                .unwrap_or_else(|| names[0].clone());
            why = format!("swarm: lead {lead} with {} helper(s)", names.len() - 1);
            let mut l = vec![lead.clone()];
            l.extend(names.iter().filter(|m| **m != lead).cloned());
            l
        }
        Strategy::WarmFirst => {
            why = "warm first: loaded models before cold ones".into();
            float_up(names.clone(), |m| is_warm(m))
        }
        Strategy::LowestCost => {
            let l = by_number(&names, |m| {
                fact(m)
                    .price
                    .map_or(f64::INFINITY, |p| p.cost(n.prompt_tokens, TYPICAL_ANSWER))
            });
            why = match fact(&l[0]).price {
                Some(p) => format!(
                    "lowest cost: {} at about ${:.5}",
                    l[0],
                    p.cost(n.prompt_tokens, TYPICAL_ANSWER)
                ),
                None => "lowest cost: no price is known, listed order".into(),
            };
            l
        }
        Strategy::LeastBusy => {
            let l = by_number(&names, |m| f64::from(fact(m).active));
            why = format!("least busy: {} with {} running", l[0], fact(&l[0]).active);
            l
        }
        Strategy::LowestLatency => {
            // A member without a measurement goes first once, so that every member gets one.
            let l = by_number(&names, |m| fact(m).first_ms.unwrap_or(-1.0));
            why = match fact(&l[0]).first_ms {
                Some(ms) => format!("lowest latency: {} usually starts after {ms:.0} ms", l[0]),
                None => format!("lowest latency: measuring {}", l[0]),
            };
            l
        }
        Strategy::RoundRobin => {
            // NEXUS fix: rotating among cold local models reloads one model per request (the thrash seen with
            // 9router). With warm-only on, local members rotate only among the ones already in memory.
            let pool: Vec<String> = if warm_only_rr {
                let warm_local: Vec<String> = names
                    .iter()
                    .filter(|m| fact(m).local && is_warm(m))
                    .cloned()
                    .collect();
                let cloud: Vec<String> = names.iter().filter(|m| !fact(m).local).cloned().collect();
                let mut p: Vec<String> = names
                    .iter()
                    .filter(|m| warm_local.contains(m) || cloud.contains(m))
                    .cloned()
                    .collect();
                if p.is_empty() {
                    p = names.clone();
                }
                p
            } else {
                names.clone()
            };
            let e = st.rr.entry(combo.name.clone()).or_insert((0, 0));
            let i = e.0 % pool.len();
            e.1 += 1;
            if e.1 >= combo.sticky_limit.max(1) {
                e.0 = (i + 1) % pool.len();
                e.1 = 0;
            }
            let head = pool[i].clone();
            why = format!(
                "round robin -> {head} (pool of {}{})",
                pool.len(),
                if warm_only_rr && pool.len() < names.len() {
                    ", warm local only"
                } else {
                    ""
                }
            );
            let mut l = vec![head.clone()];
            l.extend(names.iter().filter(|m| **m != head).cloned());
            l
        }
        Strategy::Smart => {
            let scored: Vec<(String, f64)> = combo
                .models
                .iter()
                .map(|m| (m.model().to_string(), smart_score(m, &fact(m.model()), n)))
                .collect();
            let mut best = scored.clone();
            best.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
            let (top, top_s) = best[0].clone();
            let second = best.get(1).map(|b| b.1).unwrap_or(0.0);
            // Confidence: how clearly the top member beats the runner-up, mapped to 0.5..1.
            let conf = (0.5 + (top_s - second)).clamp(0.0, 1.0);
            let policy = combo.smart.policy.as_str();
            let sticky = match (policy, session) {
                ("per-turn", _) | (_, None) => None,
                (_, Some(s)) => st.sticky(&combo.name, s),
            };
            let pick = match sticky {
                Some(cur) if policy == "strict" => {
                    why = format!("smart strict: session stays on {cur}");
                    cur
                }
                Some(cur) if cur != top && conf >= combo.smart.threshold => {
                    why = format!(
                        "smart switch {cur} -> {top} (confidence {conf:.2} >= {:.2})",
                        combo.smart.threshold
                    );
                    top.clone()
                }
                Some(cur) => {
                    why = format!(
                        "smart: kept {cur} for the session (warm cache; top {top} at {conf:.2})"
                    );
                    cur
                }
                None => {
                    why = format!("smart pick {top} (confidence {conf:.2})");
                    top.clone()
                }
            };
            if let (Some(s), false) = (session, policy == "per-turn") {
                st.set_sticky(&combo.name, s, &pick);
            }
            let mut l = vec![pick.clone()];
            l.extend(best.into_iter().map(|b| b.0).filter(|m| *m != pick));
            l
        }
    };
    // Capability auto-switch (9router autoSwitch): members known to lack a needed capability go last.
    if n.vision {
        list = float_up(list, |m| fact(m).vision != Some(false));
    }
    if n.tools {
        list = float_up(list, |m| fact(m).tools != Some(false));
    }
    // ECO-REF-10: a member whose window is known to be too small for this prompt goes last instead of failing first.
    let fits = |m: &str| {
        fact(m)
            .ctx_max
            .is_none_or(|c| u64::from(c) >= n.prompt_tokens + 512)
    };
    if combo.strategy != Strategy::Fusion
        && list.iter().any(|m| !fits(m))
        && list.iter().any(|m| fits(m))
    {
        list = float_up(list, fits);
        why.push_str("; too small windows last");
    }
    if warm_first_everywhere
        && combo.strategy != Strategy::Fusion
        && !list.first().is_some_and(|m| is_warm(m) || !fact(m).local)
    {
        list = float_up(list, |m| is_warm(m));
        why.push_str("; warm-first override");
    }
    (list, why)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SmartCfg;

    fn combo(strategy: Strategy, models: &[&str]) -> Combo {
        Combo {
            name: "c".into(),
            strategy,
            models: models
                .iter()
                .map(|m| Member::Plain(m.to_string()))
                .collect(),
            sticky_limit: 1,
            smart: SmartCfg::default(),
            judge: None,
            swarm: Default::default(),
        }
    }
    fn local(warm: bool) -> MemberFacts {
        MemberFacts {
            local: true,
            warm,
            tools: Some(true),
            ..Default::default()
        }
    }

    #[test]
    fn round_robin_rotates_and_warm_only_stops_thrash() {
        let c = combo(Strategy::RoundRobin, &["o/a", "o/b"]);
        let mut st = StrategyState::default();
        let mut f = HashMap::new();
        f.insert("o/a".to_string(), local(true));
        f.insert("o/b".to_string(), local(true));
        let n = Needs::default();
        let a = order(&mut st, &c, &n, &f, None, false, false).0[0].clone();
        let b = order(&mut st, &c, &n, &f, None, false, false).0[0].clone();
        assert_ne!(a, b, "plain round robin rotates");
        // Only o/a is loaded: warm-only keeps hitting o/a instead of loading o/b every other request.
        f.insert("o/b".to_string(), local(false));
        let mut st = StrategyState::default();
        for _ in 0..4 {
            assert_eq!(order(&mut st, &c, &n, &f, None, true, false).0[0], "o/a");
        }
    }

    #[test]
    fn cost_load_latency_and_window() {
        use crate::spend::Price;
        let member = |cost: Option<f64>, active, first_ms, ctx_max| MemberFacts {
            price: cost.map(|c| Price {
                input: c,
                output: c,
            }),
            active,
            first_ms,
            ctx_max,
            ..Default::default()
        };
        let f: HashMap<String, MemberFacts> = [
            ("a", member(None, 2, Some(900.0), None)),
            ("b", member(Some(5.0), 1, Some(300.0), Some(8_000))),
            ("c", member(Some(1.0), 1, Some(400.0), Some(100_000))),
        ]
        .map(|(k, v)| (k.to_string(), v))
        .into();
        let go = |s, prompt_tokens| {
            let n = Needs {
                prompt_tokens,
                ..Default::default()
            };
            order(
                &mut StrategyState::default(),
                &combo(s, &["a", "b", "c"]),
                &n,
                &f,
                None,
                false,
                false,
            )
            .0
        };
        assert_eq!(go(Strategy::LowestCost, 10), ["c", "b", "a"]);
        assert_eq!(go(Strategy::LeastBusy, 10), ["b", "c", "a"]);
        assert_eq!(go(Strategy::LowestLatency, 10), ["b", "c", "a"]);
        assert_eq!(go(Strategy::LowestLatency, 9_000), ["c", "a", "b"]);
    }

    #[test]
    fn tools_and_vision_auto_switch() {
        let c = combo(Strategy::Fallback, &["o/notools", "o/tools"]);
        let mut f = HashMap::new();
        f.insert(
            "o/notools".to_string(),
            MemberFacts {
                local: true,
                tools: Some(false),
                ..Default::default()
            },
        );
        f.insert("o/tools".to_string(), local(false));
        let n = Needs {
            tools: true,
            ..Default::default()
        };
        assert_eq!(
            order(&mut StrategyState::default(), &c, &n, &f, None, true, false).0[0],
            "o/tools"
        );
    }

    #[test]
    fn smart_picks_by_tags_and_sticks_per_session() {
        let mut c = combo(Strategy::Smart, &[]);
        c.models = vec![
            Member::Tagged {
                model: "o/chat".into(),
                tags: vec!["chat".into(), "fast".into()],
            },
            Member::Tagged {
                model: "o/coder".into(),
                tags: vec!["code".into()],
            },
        ];
        let f = HashMap::new();
        let mut st = StrategyState::default();
        let chat = Needs {
            prompt_tokens: 20,
            ..Default::default()
        };
        let code = Needs {
            code: true,
            prompt_tokens: 20,
            ..Default::default()
        };
        assert_eq!(
            order(&mut st, &c, &chat, &f, Some("s1"), true, false).0[0],
            "o/chat"
        );
        // Code turn in the same session: coder 0.75 vs chat 0.65 -> confidence 0.6 < 0.8 -> keep the warm session model.
        assert_eq!(
            order(&mut st, &c, &code, &f, Some("s1"), true, false).0[0],
            "o/chat"
        );
        c.smart.threshold = 0.55;
        assert_eq!(
            order(&mut st, &c, &code, &f, Some("s1"), true, false).0[0],
            "o/coder"
        );
        c.smart.policy = "strict".into();
        assert_eq!(
            order(&mut st, &c, &chat, &f, Some("s1"), true, false).0[0],
            "o/coder"
        );
    }

    #[test]
    fn needs_reads_last_user_turn_only() {
        let b = serde_json::json!({"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:x"}}]},
                                               {"role":"assistant","content":"ok"},{"role":"user","content":"fix this bug in fn main"}],
                                   "tools":[{"type":"function","function":{"name":"x"}}]});
        let n = needs(&b, 10, false);
        assert!(!n.vision && n.code && n.tools);
    }
}
