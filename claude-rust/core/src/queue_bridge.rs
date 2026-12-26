//! File: claude-rust/core/src/queue_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the desktop side of SHP-13 and SHP-24. Five `develop.act` actions, all for the person only:
//! - `eventsWait {after?, timeoutSecs?}`: returns when a Develop store changed (crate::event_log), so the panels
//!   refresh without asking again and again;
//! - `mergeQueueList {projectId}`: the project's merge queues;
//! - `mergeQueueRun {key, target?, checkId?, allowNet?}`: tests the waiting offers with the approved check;
//! - `mergeQueueLand {key, target}`: moves the local target branch to the tested commits, after a native dialog;
//! - `mergeQueueWithdraw {id}`: takes an offer back.
//!
//! Security controls:
//! - A model never gets here, not even inside a Bypass window (NIST AC-6, CWE-862).
//! - The window names a queue by its key and never sends a folder (CWE-22); crate::merge_queue_cli::repo_of_key
//!   checks that the folder still holds the same repository.
//! - Land always asks in a native dialog that names branch, folder and commits and says that nothing is pushed. Run
//!   asks when the offered code would not be confined (no sandbox here) or may use the network (CWE-451, NIST SC-39).
//! - The dialog's Land is compared again after the answer: the landed commit must be the one that was shown (CWE-367).
//! - Run, Land and Withdraw go to the hash-chained activity log (NIST AU-2, AU-10).
//!
//! Dependencies: crate::merge_queue, crate::event_log, crate::agent_cli (sandbox names), crate::develop.

use super::*;
use crate::agent_cli::{sandbox_line, Sandbox};
use crate::describe::ApprovalRequest;
use crate::develop::{is_id, Actor};
use crate::event_log::{wait_args, EventLog, Filter};
use crate::git_run::is_branch;
use crate::merge_queue::{view, Queues, RunOptions, DEFAULT_CHECKS};
use crate::merge_queue_cli::repo_of_key;

fn bad(msg: impl Into<String>) -> Value {
    json!({ "ok": false, "error": msg.into(), "code": "E_BAD_REQUEST" })
}

fn done(v: impl serde::Serialize) -> Value {
    json!({ "ok": true, "value": v })
}

/// An optional text field that passes `good`; Err = present but wrong.
fn opt(p: &Value, name: &str, good: fn(&str) -> bool) -> Result<Option<String>, ()> {
    match field(p, name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if good(s) => Ok(Some(s.clone())),
        Some(_) => Err(()),
    }
}

impl Bridge {
    /// Routes the five actions (module header).
    pub(super) async fn develop_queue(
        &self,
        action: &str,
        actor: Actor,
        p: &Value,
    ) -> Result<Value, BridgeError> {
        // SECURITY: deny a model before anything is read (NIST AC-6).
        if actor == Actor::Model {
            return Ok(bad("Only the person can do that."));
        }
        match action {
            "eventsWait" => self.events_wait(p).await,
            "mergeQueueList" => {
                let Ok(Some(project)) = opt(p, "projectId", is_id) else {
                    return Ok(bad("Unknown project."));
                };
                let dir = self.deps.develop_dir.clone();
                let r = blocking(move || Ok(Queues::new(&dir).list(Some(&project)))).await?;
                Ok(match r {
                    Ok(q) => {
                        let mut v = view(&q, None);
                        v["sandbox"] = json!(crate::mcp_stdio::Isolation::detect().confines());
                        done(v)
                    }
                    Err(e) => bad(e),
                })
            }
            "mergeQueueRun" => self.queue_run(p).await,
            "mergeQueueLand" => self.queue_land(p).await,
            _ => {
                let Ok(Some(id)) = opt(p, "id", is_id) else {
                    return Ok(bad("Unknown offer."));
                };
                let (dir, id2) = (self.deps.develop_dir.clone(), id.clone());
                let r = blocking(move || Ok(Queues::new(&dir).withdraw(&id2, None))).await?;
                let said = if r.is_ok() { "allowed" } else { "failed" };
                self.queue_audit("mergeQueueWithdraw", &id, said, String::new())
                    .await;
                Ok(r.map_or_else(bad, done))
            }
        }
    }

    async fn queue_audit(&self, action: &str, target: &str, decision: &str, detail: String) {
        self.audit(NewAuditEntry {
            action: format!("develop.{action}"),
            target: utf16_prefix(target, 200),
            decision: decision.into(),
            detail: utf16_prefix(&detail, 400),
            digest: NO_DIGEST.into(),
        })
        .await;
    }

    /// Waits for a change. In steps of one second, so closing the app never waits for a long call.
    async fn events_wait(&self, p: &Value) -> Result<Value, BridgeError> {
        let (after, secs) = match wait_args(p, 25) {
            Ok((a, s)) => (a.map(str::to_string), s),
            Err(e) => return Ok(bad(e)),
        };
        let until = std::time::Instant::now() + Duration::from_secs(secs);
        let mut cursor = after;
        loop {
            let left = until.saturating_duration_since(std::time::Instant::now());
            let (dir, c) = (self.deps.develop_dir.clone(), cursor.clone());
            let step = left.min(Duration::from_secs(1));
            let r = blocking(move || {
                Ok(EventLog::new(&dir).wait(c.as_deref(), &Filter::default(), 200, step))
            })
            .await?;
            match r {
                Err(e) => return Ok(bad(e)),
                Ok(a) if a.reset || !a.events.is_empty() || left <= step => return Ok(done(a)),
                Ok(a) => cursor = Some(a.cursor),
            }
        }
    }

    async fn queue_run(&self, p: &Value) -> Result<Value, BridgeError> {
        let (Ok(Some(key)), Ok(target), Ok(check)) = (
            opt(p, "key", |s| s.len() <= 32),
            opt(p, "target", is_branch),
            opt(p, "checkId", is_id),
        ) else {
            return Ok(bad("Unknown queue, branch or check."));
        };
        let net = match field(p, "allowNet") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Ok(bad("allowNet must be true or false.")),
        };
        let (store, k) = (self.develop_store(), key.clone());
        let found = blocking(move || {
            Ok(repo_of_key(&store, &k).and_then(|(q, repo)| {
                let queue = q.of_repo(&repo)?;
                Ok((store.load()?, queue))
            }))
        })
        .await?;
        let (board, queue) = match found {
            Ok(x) => x,
            Err(e) => return Ok(bad(e)),
        };
        let id = check.clone().unwrap_or(queue.check_id);
        let Some(c) = board
            .checks
            .iter()
            .find(|c| c.id == id && c.project_id == queue.project_id)
        else {
            return Ok(bad("Choose one of this project's approved checks."));
        };
        let iso = crate::mcp_stdio::Isolation::detect();
        if net || !iso.confines() {
            let req = ApprovalRequest {
                action: "develop.mergeQueueRun".into(),
                target: key.clone(),
                title: "Run this check on the offered commits?".into(),
                detail: vec![
                    format!("Command: {}", crate::describe::quote(&c.argv.join(" "), 300)),
                    format!("Repository: {}", crate::describe::quote(&queue.root, 200)),
                    "It runs on code that threads offered, in a private folder, not in your checkout.".into(),
                    sandbox_line(Sandbox::Auto, net, &iso),
                ],
                body: json!({ "key": key, "argv": c.argv, "allowNet": net }),
                allow_label: Some("Run".into()),
            };
            let answer = self.deps.approvals.request(&req).await?;
            if answer.decision != Decision::Allowed {
                self.queue_audit("mergeQueueRun", &key, "declined", String::new())
                    .await;
                return Ok(declined(answer.decision, "Nothing was run."));
            }
        }
        let (store, k) = (self.develop_store(), key.clone());
        let r = blocking(move || {
            Ok(repo_of_key(&store, &k).and_then(|(q, repo)| {
                let o = RunOptions {
                    target: target.as_deref(),
                    check: Some(&id),
                    max_checks: DEFAULT_CHECKS,
                    sandbox: Sandbox::Auto,
                    allow_net: net,
                };
                q.run(&store, &repo, &o, &mut std::io::sink())
            }))
        })
        .await?;
        match r {
            Ok(rep) => {
                self.queue_audit("mergeQueueRun", &key, "allowed", rep.note.clone())
                    .await;
                Ok(done(rep))
            }
            Err(e) => {
                self.queue_audit("mergeQueueRun", &key, "failed", e.clone())
                    .await;
                Ok(bad(e))
            }
        }
    }

    async fn queue_land(&self, p: &Value) -> Result<Value, BridgeError> {
        let (Ok(Some(key)), Ok(Some(target))) = (
            opt(p, "key", |s| s.len() <= 32),
            opt(p, "target", is_branch),
        ) else {
            return Ok(bad("Unknown queue or branch."));
        };
        let (store, k) = (self.develop_store(), key.clone());
        let queue =
            match blocking(move || Ok(repo_of_key(&store, &k).and_then(|(q, r)| q.of_repo(&r))))
                .await?
            {
                Ok(q) => q,
                Err(e) => return Ok(bad(e)),
            };
        let Some(f) = queue.futures.iter().find(|f| f.target == target).cloned() else {
            return Ok(bad("Nothing is ready to land. Run the queue first."));
        };
        let mut detail = vec![
            format!("Repository: {}", crate::describe::quote(&queue.root, 200)),
            format!(
                "Branch {target}: from {} to {}",
                &f.base[..12],
                &f.tip[..12]
            ),
            "If the branch is checked out and clean, its files change too. Nothing is pushed."
                .into(),
        ];
        for o in queue
            .offers
            .iter()
            .filter(|o| f.offers.contains(&o.id))
            .take(20)
        {
            detail.push(format!(
                "{} ({})",
                crate::describe::quote(&o.title, 100),
                &o.commit[..12]
            ));
        }
        if f.offers.len() > 20 {
            detail.push(format!("... and {} more", f.offers.len() - 20));
        }
        let req = ApprovalRequest {
            action: "develop.mergeQueueLand".into(),
            target: key.clone(),
            title: format!(
                "Land {} tested offer(s) on the local branch {target}?",
                f.offers.len()
            ),
            detail,
            body: json!({ "key": key, "target": target, "from": f.base, "to": f.tip }),
            allow_label: Some("Land".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            self.queue_audit("mergeQueueLand", &key, "declined", f.tip)
                .await;
            return Ok(declined(answer.decision, "Nothing was landed."));
        }
        let (store, k) = (self.develop_store(), key.clone());
        let tip = f.tip.clone();
        let r = blocking(move || {
            Ok(repo_of_key(&store, &k)
                .and_then(|(q, repo)| q.land(&repo, Some(&target), Some(&tip))))
        })
        .await?;
        match r {
            Ok(l) => {
                self.queue_audit(
                    "mergeQueueLand",
                    &key,
                    "allowed",
                    format!("{} {} -> {}", l.target, l.from, l.to),
                )
                .await;
                Ok(done(l))
            }
            Err(e) => {
                self.queue_audit("mergeQueueLand", &key, "failed", e.clone())
                    .await;
                Ok(bad(e))
            }
        }
    }
}
