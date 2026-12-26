//! File: claude-rust/core/src/command_catalog.rs
//!
//! Purpose: SHP-22 (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md): the one table of the Develop, Coordinator and guard-rail
//! commands: id, title, arguments, who may use it, and where it can be used (terminal, MCP, command palette). What it
//! feeds: `nexus-develop commands` and the action lists of `nexus-develop --help`, the `action` lists of the MCP tools
//! `develop_act` and `coord_act`, the desktop's command palette (through the generated file
//! `claude-ui/src/shared/command-catalog.json`) and the palette commands that UI mods may name (crate::ui_mods).
//! A test fails when an action is missing here, or when a place is left out without a reason.
//!
//! Inputs: none (a constant table). Outputs: text and JSON without personal data.
//!
//! Security:
//! - This table describes rights, it does not give them. crate::develop, crate::coord and the bridge check every call as
//!   before (NIST AC-3, AC-6); a test compares both, so the table cannot promise a model more than the stores allow.
//! - A command that is not in the table cannot be named by a UI mod or the palette (allow-list, CWE-749).
//!
//! Dependencies: serde_json; crate::{develop, coord} (only the tests compare the lists).
//! Attribution: the idea of one catalog for every surface is Sheprd's (Apache-2.0, CREDITS.md). No code copied.

use serde_json::{json, Value};

/// Which part answers a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Area {
    /// A board action: `nexus-develop act`, `develop_act`, `develop.act`.
    Board,
    /// A coordinator action: `nexus-develop coord act`, `coord_act`, `coord.act`.
    Coord,
    /// An action that needs the desktop's window (its dialogs or attached folders).
    Window,
    /// The person's guard rails: path locks and budgets.
    Guards,
    /// A command of the program that is not a single action.
    Program,
}

impl Area {
    pub fn name(self) -> &'static str {
        match self {
            Area::Board => "board",
            Area::Coord => "coord",
            Area::Window => "window",
            Area::Guards => "guards",
            Area::Program => "program",
        }
    }
}

/// Where a command is, or why it is not there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// The words of the terminal, the MCP tool, or the panel of the Develop tab.
    At(&'static str),
    /// Palette only: a form with the command's arguments.
    Form,
    /// Not there, and why.
    No(&'static str),
}

/// One command.
#[derive(Clone, Copy, Debug)]
pub struct Command {
    pub id: &'static str,
    pub area: Area,
    pub title: &'static str,
    /// `name:type` words; `*` after the name means it must be given. Types: text, long, id, ids, list, int, flag, json,
    /// project (the open project) and a|b|c (one of these).
    pub args: &'static str,
    /// Only the person may use it.
    pub person_only: bool,
    pub cli: Place,
    pub mcp: Place,
    pub palette: Place,
}

/// One argument of a command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arg {
    pub name: &'static str,
    pub required: bool,
    pub kind: &'static str,
    /// The choices when `kind` is `choice`.
    pub choices: Vec<&'static str>,
}

#[cfg(test)]
const KINDS: [&str; 9] = [
    "text", "long", "id", "ids", "list", "int", "flag", "json", "project",
];

impl Command {
    pub fn arguments(&self) -> Vec<Arg> {
        self.args
            .split_whitespace()
            .map(|w| {
                let (name, kind) = w.split_once(':').unwrap_or((w, "text"));
                let choices: Vec<&str> = if kind.contains('|') {
                    kind.split('|').collect()
                } else {
                    Vec::new()
                };
                Arg {
                    name: name.trim_end_matches('*'),
                    required: name.ends_with('*'),
                    kind: if choices.is_empty() { kind } else { "choice" },
                    choices,
                }
            })
            .collect()
    }

    /// The command line without `nexus-develop`; None when it is not in the terminal.
    pub fn cli_words(&self) -> Option<String> {
        match self.cli {
            Place::At("") if self.area == Area::Coord => {
                Some(format!("nexus-develop coord act {}", self.id))
            }
            Place::At("") => Some(format!("nexus-develop act {}", self.id)),
            Place::At(w) => Some(w.to_string()),
            _ => None,
        }
    }

    fn json(&self) -> Value {
        let place = |p: Place, at: Option<String>| match p {
            Place::No(why) => json!({ "missing": why }),
            Place::Form => json!({ "at": "form" }),
            Place::At(x) => json!({ "at": at.unwrap_or_else(|| x.to_string()) }),
        };
        let args: Vec<Value> = self
            .arguments()
            .into_iter()
            .map(|a| {
                let mut v = json!({ "name": a.name, "kind": a.kind, "required": a.required });
                if !a.choices.is_empty() {
                    v["choices"] = json!(a.choices);
                }
                v
            })
            .collect();
        json!({
            "id": self.id, "area": self.area.name(), "title": self.title, "personOnly": self.person_only, "args": args,
            "cli": place(self.cli, self.cli_words()), "mcp": place(self.mcp, None), "palette": place(self.palette, None),
        })
    }
}

/// Why a model has no such command.
const PERSON: &str = "Only the person can do this.";
/// Actions of the window that a chat's model may also ask for; crate::develop_bridge checks it on every call.
const BYPASS: &str = "A chat's model may do this only while the person has Bypass permissions on; it is not an MCP action.";
const WINDOW_READ: &str = "A chat's model may read this in the window; it is not an MCP action.";
/// Why a window action has no command in the terminal.
const DIALOG: &str =
    "It needs the native dialog of the desktop, which shows the exact command first.";
const ONLY_WINDOW: &str = "It answers a question of the window and does nothing by itself.";
const NOTE_BLOCK: &str = "The model of a chat proposes a note with a NOTE block in its answer; the person accepts it.";
const NOT_ALONE: &str = "It is a step of its panel and needs what the panel shows.";
const TERMINAL: &str = "It runs in a terminal, beside the project folder.";
const FOR_PROGRAMS: &str = "It is for programs, not for a person who picks a command.";

const fn board(id: &'static str, title: &'static str, args: &'static str) -> Command {
    Command {
        id,
        area: Area::Board,
        title,
        args,
        person_only: false,
        cli: Place::At(""),
        mcp: Place::At("develop_act"),
        palette: Place::Form,
    }
}

const fn coord(id: &'static str, title: &'static str, args: &'static str) -> Command {
    Command {
        id,
        area: Area::Coord,
        title,
        args,
        person_only: false,
        cli: Place::At(""),
        mcp: Place::At("coord_act"),
        palette: Place::Form,
    }
}

const fn window(
    id: &'static str,
    title: &'static str,
    args: &'static str,
    cli: Place,
    palette: Place,
) -> Command {
    Command {
        id,
        area: Area::Window,
        title,
        args,
        person_only: true,
        cli,
        mcp: Place::No(PERSON),
        palette,
    }
}

const fn program(
    id: &'static str,
    title: &'static str,
    cli: &'static str,
    mcp: Place,
    palette: Place,
) -> Command {
    Command {
        id,
        area: Area::Program,
        title,
        args: "",
        person_only: false,
        cli: Place::At(cli),
        mcp,
        palette,
    }
}

/// Makes a command the person's only.
const fn person(c: Command) -> Command {
    Command {
        person_only: true,
        mcp: Place::No(PERSON),
        ..c
    }
}

/// A window action that the model of a chat may ask for, under the condition `why`.
const fn chat_model(c: Command, why: &'static str) -> Command {
    Command {
        person_only: false,
        mcp: Place::No(why),
        ..c
    }
}

/// A command that a person does better in its panel than in a form.
const fn panel(c: Command, section: &'static str) -> Command {
    Command {
        palette: Place::At(section),
        ..c
    }
}

const fn no_palette(c: Command, why: &'static str) -> Command {
    Command {
        palette: Place::No(why),
        ..c
    }
}

use Place::{At, No};

/// Every command. The order is the order of the lists that are made from it.
pub const COMMANDS: &[Command] = &[
    // ---- the board (crate::develop) ----
    board("projectCreate", "Create a project", "name*:text description:long workspaces:list docsFolder:text instructions:long"),
    board("projectUpdate", "Change a project", "id*:project name:text description:long docsFolder:text instructions:long starred:flag archived:flag"),
    person(board("projectRemove", "Remove a project", "id*:project")),
    board("threadCreate", "Create a thread", "projectId*:project title*:text kind:chat|planning|brainstorm|research|credits|subagent|swarm parentId:id model:text"),
    board("threadUpdate", "Change a thread", "id*:id title:text status:active|waiting|done|archived summary:long model:text starred:flag"),
    board("threadRemove", "Remove a thread", "id*:id"),
    board("noteAdd", "Add a note", "projectId*:project title*:text body:long kind:brainstorm|research|credits|artifact format:markdown|code|text|json|mermaid|csv sources:list threadId:id"),
    board("noteUpdate", "Change a note", "id*:id title:text body:long appendBody:long kind:brainstorm|research|credits|artifact sources:list"),
    board("noteRemove", "Remove a note", "id*:id"),
    board("itemAdd", "Add a plan item, to-do, goal or roadmap line", "projectId*:project title*:text kind:plan|todo|goal|roadmap detail:long state:triage|queued|now priority:int milestone:text parentId:id dependsOn:ids"),
    board("itemUpdate", "Change an item", "id*:id title:text detail:long kind:plan|todo|goal|roadmap priority:int milestone:text dependsOn:ids threadIds:ids checkIds:ids"),
    board("itemMove", "Move an item to another state", "id*:id state*:triage|queued|now|blocked|review|done|cancelled"),
    board("itemRemove", "Remove an item", "id*:id"),
    board("checkAdd", "Add a check", "projectId*:project name*:text argv*:list workdir:text timeoutSecs:int"),
    board("checkUpdate", "Change a check", "id*:id name:text argv:list workdir:text timeoutSecs:int"),
    board("checkRemove", "Remove a check", "id*:id"),
    board("creditAdd", "Add a credit", "projectId*:project name*:text url:text licence:text kind:code|idea|data|model|tool|paper usedIn:list evidence:long"),
    board("creditUpdate", "Change a credit", "id*:id name:text url:text licence:text kind:code|idea|data|model|tool|paper status:suggested|confirmed|rejected usedIn:list evidence:long"),
    board("creditRemove", "Remove a credit", "id*:id"),
    panel(person(board("routingSet", "Set the model routing", "policy*:json")), "routing"),
    person(board("activityClear", "Clear the activity list", "")),
    person(board("checkRevoke", "Take back the approval of a check", "id*:id")),
    no_palette(person(board("boardImport", "Import a board file", "schema*:text from:text projectId:project")), "A board file is imported on the project page, which shows what is in it first."),
    // ---- the coordinator (crate::coord) ----
    coord("roleSet", "Give a thread a role", "projectId*:project threadId*:id role:coordinator|worker title:text"),
    coord("statusSet", "Set a thread's status", "threadId*:id status:working|waiting|blocked|review|done waitingOn:text progress:json"),
    no_palette(coord("send", "Send a message between threads", "from*:id to*:text text*:long reason:progress|result|blocker|question cites:ids"), "Threads send these; the person writes with \"Message a thread\"."),
    coord("relay", "Pass a message on", "messageId*:id to*:id note:long"),
    person(coord("personSay", "Message a thread", "projectId*:project text*:long to:text")),
    no_palette(coord("inbox", "Take a thread's new messages", "threadId*:id"), "It marks messages as read; the Coordinator panel shows them without doing that."),
    person(coord("resourceCreate", "Create a shared resource", "projectId*:project name*:text capacity:int leaseSecs:int order:fifo|fair|manual backfill:flag takeover:flag")),
    person(coord("resourceRemove", "Remove a shared resource", "id*:id")),
    person(coord("resourceSet", "Set take-over of a resource", "resourceId*:id takeover*:flag")),
    person(coord("resourceStop", "Stop everyone on a resource now", "resourceId*:id")),
    person(coord("resourceResume", "Resume a stopped resource", "resourceId*:id")),
    coord("queueJoin", "Join the queue of a resource", "resourceId*:id threadId:id units:int note:text class:human|agent|automation"),
    coord("queueLeave", "Leave the queue of a resource", "resourceId*:id threadId:id"),
    coord("queueOrder", "Order the queue of a resource", "resourceId*:id order*:ids"),
    coord("release", "Release a resource", "resourceId*:id threadId:id leaseId:id"),
    coord("renew", "Renew a lease", "resourceId*:id threadId:id leaseId:id"),
    person(coord("ruleAdd", "Add a standing rule", "projectId:project text*:long quote:long")),
    coord("ruleSuggest", "Suggest a standing rule", "projectId:project text*:long quote:long"),
    person(coord("ruleAccept", "Accept a suggested rule", "id*:id")),
    person(coord("ruleRetire", "Retire a rule", "id*:id")),
    no_palette(coord("decisionAsk", "Ask the person to decide", "threadId*:id question*:text options*:list recommended:int reason:text reversible:flag"), "A thread asks this; the person answers it."),
    person(coord("decisionAnswer", "Answer an open decision", "id*:id chosen*:int")),
    coord("decisionWithdraw", "Withdraw a decision", "id*:id"),
    person(coord("directivePost", "Post a directive to all threads", "projectId*:project text*:long saveAsRule:flag")),
    person(coord("settingsSet", "Change the coordinator settings", "projectId*:project autoDecide:flag copyCoordinator:flag replyBudget:int")),
    coord("memoryWrite", "Write a memory note", "projectId*:project name*:text description*:text body*:long"),
    coord("memoryRemove", "Remove a memory note", "projectId*:project name*:text"),
    panel(person(coord("memoryAccept", "Accept a waiting memory note", "projectId*:project name*:text hash*:text")), "coordinator"),
    person(coord("memoryDecline", "Decline a waiting memory note", "projectId*:project name*:text")),
    // ---- actions of the window (crate::bridge) ----
    chat_model(window("checkApprove", "Approve a check", "id*:id", No(DIALOG), At("checks")), BYPASS),
    chat_model(window("checkRun", "Run a check", "id*:id workspaceId*:text", No("The desktop runs it; in a terminal `nexus-develop queue run` and `nexus-develop automation run` run approved checks."), At("checks")), BYPASS),
    window("bypassSet", "Turn Bypass permissions on or off", "projectId*:project minutes*:int", No(DIALOG), At("settings")),
    chat_model(window("creditScan", "Scan the folder for credits", "projectId*:project workspaceId*:text", No("It reads a folder that is attached in the desktop."), At("credits")), BYPASS),
    window("creditCompare", "Compare the folder with a source", "workspaceId*:text url*:text", No(DIALOG), At("credits")),
    chat_model(window("importWorkflows", "Import GitHub Actions as checks", "projectId*:project workspaceId*:text", No("It reads a folder that is attached in the desktop."), At("checks")), BYPASS),
    chat_model(window("converge", "Compare the folder with the acceptance lines", "projectId*:project workspaceId*:text requireFailingTest:flag dryRun:flag", At("nexus-develop converge"), At("plan")), BYPASS),
    chat_model(window("explain", "Explain the changes in the folder", "workspaceId*:text range:text", At("nexus explain"), At("quality")), BYPASS),
    window("explainProve", "Prove the marks of an explanation", "workspaceId*:text range*:text test*:text paths:list sample:int", At("nexus explain --prove"), At("quality")),
    window("explainSummarize", "Summarize the changes with a model", "workspaceId*:text model*:text range:text", At("nexus explain --summarize"), At("quality")),
    chat_model(window("fastStatus", "Speed-up: status", "", At("nexus fast"), At("quality")), WINDOW_READ),
    window("fastScan", "Speed-up: find slow parts", "command:text duration:int", At("nexus fast"), At("quality")),
    window("fastPort", "Speed-up: write a faster version", "id*:text model*:text attempts:int", At("nexus fast"), At("quality")),
    window("fastVerify", "Speed-up: check a faster version", "id*:text", At("nexus fast"), At("quality")),
    window("fastEnable", "Speed-up: use a faster version", "id*:text", At("nexus fast"), At("quality")),
    window("fastDisable", "Speed-up: go back to the original", "id*:text", At("nexus fast"), At("quality")),
    chat_model(window("cliWorkerPresets", "Outside coding program: list", "", No(ONLY_WINDOW), At("plan")), WINDOW_READ),
    window("cliWorkerRun", "Hand an item to an outside coding program", "workspaceId*:text itemId*:id preset*:text model:text budget:int minutes:int", No(DIALOG), At("plan")),
    window("cliWorkerApply", "Take over the changes of an outside program", "workspaceId*:text runId*:text digest*:text", No(DIALOG), At("plan")),
    window("cliWorkerDiscard", "Throw away the changes of an outside program", "workspaceId*:text runId*:text", No(NOT_ALONE), At("plan")),
    window("railGet", "Show the last test runs", "id:text", At("nexus rail show"), At("chats")),
    window("turnsHeld", "Show turns held for review", "", At("nexus sessions held"), At("agents")),
    window("turnsDrop", "Drop a held turn", "id*:text", At("nexus sessions drop"), At("agents")),
    window("turnsResend", "Send a held turn again", "id*:text", At("nexus sessions resend"), At("agents")),
    window("turnsSwitch", "Go on with another model after a usage limit", "id*:text endpoint*:text model*:text keyEnv:text", At("nexus sessions switch"), At("agents")),
    window("needsYou", "Show what needs you", "all:flag", At("nexus-develop needs-you"), At("agents")),
    window("needsYouSnooze", "Snooze a row until it asks a question", "id*:text secs:int", At("nexus-develop needs-you snooze"), At("agents")),
    window("needsYouWake", "Show a snoozed row again", "id*:text", At("nexus-develop needs-you wake"), At("agents")),
    window("eventsWait", "Wait for a change of the stores", "after:text timeoutSecs:int", At("nexus-develop events wait"), No(ONLY_WINDOW)),
    window("mergeQueueList", "Show the merge queue", "projectId*:project", At("nexus-develop queue list"), At("coordinator")),
    window("mergeQueueRun", "Test an entry of the merge queue", "key*:text target:text checkId:id allowNet:flag", At("nexus-develop queue run"), At("coordinator")),
    window("mergeQueueLand", "Land an entry of the merge queue", "key*:text target*:text", At("nexus-develop queue land"), At("coordinator")),
    window("mergeQueueWithdraw", "Withdraw an entry of the merge queue", "id*:text", At("nexus-develop queue withdraw"), At("coordinator")),
    window("automationList", "Show the automations", "projectId*:project", At("nexus-develop automation list"), At("agents")),
    window("automationSave", "Add or change an automation", "id:text text*:json", At("nexus-develop automation add"), At("agents")),
    window("automationApprove", "Approve an automation", "id*:text sha256*:text", At("nexus-develop automation approve"), At("agents")),
    window("automationRun", "Run an automation now", "id*:text", At("nexus-develop automation run"), At("agents")),
    window("automationPause", "Pause or resume an automation", "id*:text paused:flag", At("nexus-develop automation pause"), At("agents")),
    window("automationRemove", "Remove an automation", "id*:text", At("nexus-develop automation rm"), At("agents")),
    window("automationDismiss", "Dismiss the question of an automation", "id*:text", At("nexus-develop automation dismiss"), At("agents")),
    window("checkpointList", "Show the checkpoints of the folder", "workspaceId*:text", At("nexus checkpoint list"), At("plan")),
    window("checkpointTake", "Take a checkpoint of the folder", "workspaceId*:text label:text include:list", At("nexus checkpoint take"), At("plan")),
    window("checkpointDiff", "Compare with a checkpoint", "workspaceId*:text id*:text to:text", At("nexus checkpoint diff"), At("plan")),
    window("checkpointRestore", "Go back to a checkpoint", "workspaceId*:text id*:text words*:text", At("nexus checkpoint restore"), At("plan")),
    window("checkpointAuto", "Automatic checkpoints on or off", "workspaceId*:text on*:flag", At("nexus checkpoint auto"), At("plan")),
    window("worktreeList", "Show the agent worktrees", "workspaceId*:text", At("nexus worktree list"), At("plan")),
    window("worktreeNew", "Make a worktree for an agent", "workspaceId*:text name*:text branch:text threadId:id", At("nexus worktree new"), At("plan")),
    window("worktreeReport", "What a worktree still holds", "workspaceId*:text id*:text", At("nexus worktree finish"), At("plan")),
    window("worktreeRemove", "Remove an agent worktree", "workspaceId*:text id*:text token*:text deleteBranch:flag", At("nexus worktree remove"), At("plan")),
    window("overlapReport", "Show who plans to change what", "workspaceId*:text", At("nexus-develop overlap report"), At("plan")),
    window("overlapAnnounce", "Say which files you plan to change", "workspaceId*:text path*:text symbol:text", At("nexus-develop overlap announce"), At("plan")),
    window("overlapWithdraw", "Take your plans back", "workspaceId*:text", At("nexus-develop overlap withdraw"), At("plan")),
    window("overlapClear", "Remove a plan of an agent", "workspaceId*:text key*:text", At("nexus-develop overlap clear"), At("plan")),
    window("rewindTurn", "Mark the files at the start of an answer", "workspaceId*:text", No(ONLY_WINDOW), No(NOT_ALONE)),
    window("rewindFiles", "Put the files back as before an answer", "workspaceId*:text id*:text words*:text", No(ONLY_WINDOW), At("chats")),
    window("rewindExcerpt", "Clean the excerpt for a fork", "workspaceId*:text text*:long", No(ONLY_WINDOW), No(NOT_ALONE)),
    window("rewindRuns", "Show the saved runs of nexus", "workspaceId*:text", At("nexus sessions list"), At("plan")),
    window("rewindDraft", "Draft the excerpt of a run", "workspaceId*:text id*:text before:int", At("nexus sessions fork"), At("plan")),
    window("rewindRun", "Go back in a saved run", "workspaceId*:text id*:text before*:int words:text", At("nexus sessions rewind"), At("plan")),
    window("rewindUndo", "Undo going back in a run", "workspaceId*:text id*:text", At("nexus sessions rewind --undo"), At("plan")),
    window("rewindFork", "Fork a saved run", "workspaceId*:text id*:text name*:text excerpt*:long before:int", At("nexus sessions fork"), At("plan")),
    window("notesList", "Show the notes of the repository", "workspaceId*:text", At("nexus memory list"), At("plan")),
    window("notesRead", "Read a repository note", "workspaceId*:text name*:text", At("nexus memory show"), At("plan")),
    window("notesSave", "Write a repository note", "workspaceId*:text name*:text text*:long base:text", At("nexus memory save"), At("plan")),
    window("notesDelete", "Delete a repository note", "workspaceId*:text name*:text base*:text", At("nexus memory delete"), At("plan")),
    window("notesSearch", "Search the repository notes", "workspaceId*:text query*:text", At("nexus memory search"), At("plan")),
    window("notesSettings", "Repository notes for agents on or off", "workspaceId*:text on*:flag indexChars:int recallChars:int", At("nexus memory use"), At("plan")),
    window("notesPreview", "What a message would take along of the notes", "workspaceId*:text message*:long", At("nexus memory preview"), At("plan")),
    window("notesForTurn", "Add the notes to a message", "workspaceId*:text message*:long", No(ONLY_WINDOW), No(NOT_ALONE)),
    chat_model(window("notesPropose", "Propose a repository note", "workspaceId*:text threadId:id answer*:long", At("nexus memory propose"), No(NOT_ALONE)), NOTE_BLOCK),
    window("notesAccept", "Accept a proposed note", "workspaceId*:text id*:text", At("nexus memory accept"), At("plan")),
    window("notesReject", "Decline a proposed note", "workspaceId*:text id*:text", At("nexus memory reject"), At("plan")),
    window("reviewList", "Show the review notes of a chat", "workspaceId*:text threadId*:id", At("nexus notes list"), At("chats")),
    window("reviewAdd", "Add a review note to a line", "workspaceId*:text threadId*:id path*:text line:int side:new|old quote:text text*:long", At("nexus notes add"), At("chats")),
    window("reviewEdit", "Change a review note", "workspaceId*:text threadId*:id n*:int text*:long", At("nexus notes edit"), At("chats")),
    window("reviewRemove", "Remove a review note", "workspaceId*:text threadId*:id n*:int", At("nexus notes remove"), At("chats")),
    window("reviewSend", "Make one prompt of the review notes", "workspaceId*:text threadId*:id state*:idle|busy|asking all:flag heldOnly:flag", At("nexus notes prompt"), At("chats")),
    window("reviewWithdraw", "Take back review notes that wait", "workspaceId*:text threadId*:id", At("nexus notes withdraw"), At("chats")),
    window("reviewClear", "Clear the review notes", "workspaceId*:text threadId*:id all:flag", At("nexus notes clear"), At("chats")),
    window("tracesList", "Search agent sessions", "query:text", At("nexus traces search"), At("plan")),
    window("tracesFile", "Sessions that changed a file", "workspaceId*:text path*:text", At("nexus traces file"), At("plan")),
    window("tracesShow", "Read a session in the index", "id*:text", At("nexus traces show"), At("plan")),
    window("tracesDays", "Agent activity per day", "", At("nexus traces days"), At("plan")),
    window("tracesExport", "Export session receipts", "", At("nexus traces export"), At("plan")),
    window("tracesIndex", "Read new agent sessions into the index", "", At("nexus traces index"), At("plan")),
    window("tracesSource", "Read the sessions of another program", "source*:claude-code|codex on:flag", At("nexus traces sources"), At("plan")),
    window("tracesDelete", "Delete sessions from the index", "id:text all:flag", At("nexus traces delete"), At("plan")),
    window("dreamGet", "Settings of the day's consolidation", "projectId*:project", At("nexus-develop dream show"), At("coordinator")),
    window("dreamSet", "Change the day's consolidation", "projectId*:project daily:flag minute:int endpoint:text model:text budget:text", At("nexus-develop dream set"), At("coordinator")),
    window("dreamRun", "Propose memory notes from the last hours", "projectId*:project hours:int", At("nexus-develop dream run"), At("coordinator")),
    window("dreamDue", "Run the consolidations that are due", "", At("nexus-develop dream run-due"), At("coordinator")),
    window("uiModsList", "Show the UI mods", "", At("nexus-develop mods list"), At("settings")),
    window("uiModsSet", "Switch a UI mod on or off", "name*:text on:flag sha256:text", At("nexus-develop mods on"), At("settings")),
    window("handoffPreview", "Share the project: preview", "projectId*:project", No(ONLY_WINDOW), At("settings")),
    window("handoffExport", "Share the project as a folder", "projectId*:project", No(DIALOG), At("settings")),
    window("handoffOpen", "Open a shared project folder", "projectId*:project", No(DIALOG), At("settings")),
    window("handoffApply", "Take in a shared project folder", "token*:text resolve:json deletions:flag memory:flag", No(NOT_ALONE), At("settings")),
    // ---- guard rails (crate::guards_bridge, crate::guards_cli) ----
    guard("unlock", "Take a path lock away", "projectId*:project folder*:text lease*:id", "nexus-develop locks unlock"),
    guard("budgetPause", "Pause a budget", "id*:text", "nexus-develop budget pause"),
    guard("budgetResume", "Resume a budget", "id*:text", "nexus-develop budget resume"),
    guard("budgetExtend", "Extend a budget", "id*:text more*:json", "nexus-develop budget extend"),
    // ---- commands of the program ----
    program("show", "Show the board", "nexus-develop show", At("develop_read"), At("plan")),
    program("act", "Take one board action", "nexus-develop act", At("develop_act"), No("Every action is in the palette by its own name.")),
    program("coord", "Show and change the coordinator", "nexus-develop coord", At("coord_read"), At("coordinator")),
    program("locks", "Path locks between agents", "nexus-develop locks", At("path_locks"), At("coordinator")),
    program("budget", "Budgets for agent work", "nexus-develop budget", No(PERSON), At("coordinator")),
    program("events", "List or wait for changes", "nexus-develop events", At("events_wait"), No(FOR_PROGRAMS)),
    program("queue", "The local merge queue", "nexus-develop queue", At("merge_queue"), At("coordinator")),
    program("overlap", "Who plans to change what", "nexus-develop overlap", At("overlap"), At("plan")),
    program("automation", "Automations: list, add, approve, run, nudge", "nexus-develop automation", No("A model can only nudge, with `nexus-develop automation nudge ID`; it starts nothing."), At("agents")),
    program("needs-you", "What waits for you, runs or is done", "nexus-develop needs-you", No(PERSON), At("agents")),
    program("findings", "Findings of an outside reviewer: add, list", "nexus-develop findings", At("review_findings"), At("plan")),
    program("dream", "Turn the day's notes into memory proposals", "nexus-develop dream", No(PERSON), At("coordinator")),
    program("mods", "UI mods: list, check, on, off", "nexus-develop mods", No(PERSON), At("settings")),
    program("actions", "List the board actions", "nexus-develop actions", No("tools/list answers this."), No("The palette is this list.")),
    program("commands", "List every command and where it is", "nexus-develop commands", No("tools/list answers this."), No("The palette is this list.")),
    program("mcp", "Serve the board to a model", "nexus-develop mcp", No("It is the server itself."), No(FOR_PROGRAMS)),
    program("channel", "Allow or revoke a chat channel", "nexus-develop channel", No(PERSON), No(TERMINAL)),
    program("docs", "The documenter", "nexus-develop docs", No(TERMINAL), At("docs")),
    program("audit", "Plans for the auditors", "nexus-develop audit", At("quality"), At("quality")),
    program("runner", "Run background threads", "nexus-develop runner", No("A model does not start other agents."), No(TERMINAL)),
    program("work", "Run the work loop of a local model", "nexus-develop work", No("A model does not start other agents."), No(TERMINAL)),
];

const fn guard(
    id: &'static str,
    title: &'static str,
    args: &'static str,
    cli: &'static str,
) -> Command {
    Command {
        id,
        area: Area::Guards,
        title,
        args,
        person_only: true,
        cli: At(cli),
        mcp: No(PERSON),
        palette: At("coordinator"),
    }
}

/// The command `id`.
pub fn find(id: &str) -> Option<&'static Command> {
    COMMANDS.iter().find(|c| c.id == id)
}

/// The commands of one area.
pub fn of(area: Area) -> impl Iterator<Item = &'static Command> {
    COMMANDS.iter().filter(move |c| c.area == area)
}

/// The action names that an MCP tool takes (`develop_act`, `coord_act`), in table order.
pub fn mcp_actions(tool: &str) -> Vec<&'static str> {
    COMMANDS
        .iter()
        .filter(|c| c.area != Area::Program && c.mcp == Place::At(tool_name(tool)))
        .map(|c| c.id)
        .collect()
}

fn tool_name(tool: &str) -> &'static str {
    if tool == "coord_act" {
        "coord_act"
    } else {
        "develop_act"
    }
}

/// The whole table as JSON, for the desktop's palette and for programs.
pub fn to_json() -> Value {
    json!({ "version": 1, "commands": COMMANDS.iter().map(Command::json).collect::<Vec<_>>() })
}

/// The file the desktop is built with.
pub fn to_file_text() -> String {
    let list: Vec<String> = COMMANDS.iter().map(|c| format!("  {}", c.json())).collect();
    // One command per line keeps changes readable.
    format!(
        "{{\"version\":1,\"commands\":[\n{}\n]}}\n",
        list.join(",\n")
    )
}

/// The table as text for `nexus-develop commands`; `area` limits it.
pub fn to_text(area: Option<Area>) -> String {
    let mut out = String::new();
    for c in COMMANDS.iter().filter(|c| area.is_none_or(|a| a == c.area)) {
        let args: Vec<String> = c
            .arguments()
            .iter()
            .map(|a| {
                let kind = if a.choices.is_empty() {
                    a.kind.to_string()
                } else {
                    a.choices.join("|")
                };
                if a.required {
                    format!("{}: {kind}", a.name)
                } else {
                    format!("[{}: {kind}]", a.name)
                }
            })
            .collect();
        out.push_str(&format!(
            "{} - {}{}\n",
            c.id,
            c.title,
            if c.person_only { " (person only)" } else { "" }
        ));
        if !args.is_empty() {
            out.push_str(&format!("    arguments  {}\n", args.join(", ")));
        }
        for (name, p, at) in [
            ("terminal", c.cli, c.cli_words()),
            ("mcp", c.mcp, None),
            ("palette", c.palette, None),
        ] {
            let text = match p {
                Place::At(x) if name == "palette" => format!("opens Develop, {x}"),
                Place::At(x) => at.unwrap_or_else(|| x.to_string()),
                Place::Form => "a form".to_string(),
                Place::No(why) => format!("no: {why}"),
            };
            out.push_str(&format!("    {name:<9}  {text}\n"));
        }
    }
    out
}

/// `nexus-develop commands [--area A] [--json] [--file]`. Exit codes 0 and 2.
pub fn cli(more: &[&str], out: &mut dyn std::io::Write, err: &mut dyn std::io::Write) -> u8 {
    let (mut area, mut as_json, mut file) = (None, false, false);
    let mut it = more.iter();
    while let Some(a) = it.next() {
        match *a {
            "--json" => as_json = true,
            "--file" => file = true,
            "--area" => {
                let all = [
                    Area::Board,
                    Area::Coord,
                    Area::Window,
                    Area::Guards,
                    Area::Program,
                ];
                match it
                    .next()
                    .and_then(|v| all.into_iter().find(|x| x.name() == *v))
                {
                    Some(x) => area = Some(x),
                    None => {
                        let _ = writeln!(err, "nexus-develop commands: --area is board, coord, window, guards or program");
                        return 2;
                    }
                }
            }
            _ => {
                let _ = writeln!(
                    err,
                    "nexus-develop commands: takes --area A, --json or --file"
                );
                return 2;
            }
        }
    }
    let text = if file {
        to_file_text()
    } else if as_json {
        let list: Vec<Value> = COMMANDS
            .iter()
            .filter(|c| area.is_none_or(|a| a == c.area))
            .map(Command::json)
            .collect();
        format!(
            "{}\n",
            serde_json::to_string_pretty(&json!({ "version": 1, "commands": list }))
                .unwrap_or_default()
        )
    } else {
        to_text(area)
    };
    let _ = out.write_all(text.as_bytes());
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn ids(area: Area) -> BTreeSet<&'static str> {
        of(area).map(|c| c.id).collect()
    }

    #[test]
    fn every_store_action_is_in_the_table_and_nothing_else() {
        assert_eq!(
            ids(Area::Board),
            crate::develop::ACTIONS.into_iter().collect()
        );
        assert_eq!(
            ids(Area::Coord),
            crate::coord::ACTIONS.into_iter().collect()
        );
        let mut seen = BTreeSet::new();
        for c in COMMANDS {
            assert!(seen.insert(c.id), "{} is twice in the table", c.id);
            // Only the words of the program may have a dash (`needs-you`).
            let ok = |b: u8| b.is_ascii_alphanumeric() || (b == b'-' && c.area == Area::Program);
            assert!(c.id.bytes().all(ok), "{}", c.id);
            assert!(
                !c.title.is_empty() && !c.title.contains(['<', '>']),
                "{}",
                c.id
            );
        }
    }

    /// The rows' rule: a place without the command says why.
    #[test]
    fn a_missing_place_has_a_reason() {
        for c in COMMANDS {
            for p in [c.cli, c.mcp, c.palette] {
                if let Place::No(why) = p {
                    assert!(why.len() >= 12 && why.ends_with('.'), "{}: {why:?}", c.id);
                }
            }
            assert!(
                !matches!((c.cli, c.mcp), (Place::Form, _) | (_, Place::Form)),
                "{}",
                c.id
            );
        }
    }

    /// The table must not promise a model more, or less, than the stores allow.
    #[test]
    fn rights_are_those_of_the_stores() {
        for c in of(Area::Board) {
            assert_eq!(
                c.person_only,
                crate::develop::is_person_only(c.id),
                "{}",
                c.id
            );
        }
        for c in of(Area::Coord) {
            assert_eq!(
                c.person_only,
                crate::coord::is_person_only(c.id),
                "{}",
                c.id
            );
        }
        for c in COMMANDS.iter().filter(|c| c.person_only) {
            assert!(
                matches!(c.mcp, Place::No(_)),
                "{} is the person's and is offered over MCP",
                c.id
            );
        }
        // Whatever the table says, the store refuses a model (NIST AC-6).
        let dir =
            std::env::temp_dir().join(format!("nexus-cat-{}", crate::rng::random_hex(6).unwrap()));
        let store = crate::develop::DevelopStore::new(dir.clone());
        for c in of(Area::Board).filter(|c| c.person_only) {
            assert!(
                store
                    .act(crate::develop::Actor::Model, c.id, &json!({}))
                    .is_err(),
                "{}",
                c.id
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn arguments_are_well_formed_and_needed_ones_are_needed() {
        let dir =
            std::env::temp_dir().join(format!("nexus-cat-{}", crate::rng::random_hex(6).unwrap()));
        let board = crate::develop::DevelopStore::new(dir.clone());
        let coord = crate::coord::CoordStore::new(dir.clone());
        for c in COMMANDS {
            let args = c.arguments();
            for a in &args {
                assert!(
                    a.kind == "choice" || KINDS.contains(&a.kind),
                    "{}: {a:?}",
                    c.id
                );
                assert!(
                    a.name.bytes().all(|b| b.is_ascii_alphanumeric()),
                    "{}: {a:?}",
                    c.id
                );
                assert!(a.choices.iter().all(|x| !x.is_empty()), "{}: {a:?}", c.id);
            }
            // A form that leaves out something needed gets a refusal from the store, so `*` tells the truth.
            if args.iter().any(|a| a.required) {
                match c.area {
                    Area::Board => assert!(
                        board
                            .act(crate::develop::Actor::Person, c.id, &json!({}))
                            .is_err(),
                        "{}",
                        c.id
                    ),
                    Area::Coord => assert!(
                        coord
                            .act(&crate::coord::Who::Person, c.id, &json!({}))
                            .is_err(),
                        "{}",
                        c.id
                    ),
                    _ => {}
                }
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_desktop_is_built_with_this_table() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../claude-ui/src/shared/command-catalog.json");
        let have = std::fs::read_to_string(path)
            .expect("command-catalog.json")
            .replace("\r\n", "\n");
        assert!(
            have == to_file_text(),
            "run: nexus-develop commands --file > claude-ui/src/shared/command-catalog.json"
        );
        assert_eq!(serde_json::from_str::<Value>(&have).unwrap(), to_json());
    }

    #[test]
    fn the_command_lists_and_filters() {
        let run = |a: &[&str]| {
            let (mut o, mut e) = (Vec::new(), Vec::new());
            let code = cli(a, &mut o, &mut e);
            (
                code,
                String::from_utf8(o).unwrap(),
                String::from_utf8(e).unwrap(),
            )
        };
        assert!(run(&["--area", "coord"])
            .1
            .contains("nexus-develop coord act queueJoin"));
        assert!(!run(&["--area", "coord"]).1.contains("itemAdd"));
        let v: Value = serde_json::from_str(&run(&["--area", "board", "--json"]).1).unwrap();
        assert_eq!(
            v["commands"].as_array().unwrap().len(),
            crate::develop::ACTIONS.len()
        );
        for bad in [vec!["--area", "x"], vec!["--area"], vec!["--jsn"]] {
            assert_eq!(run(&bad).0, 2);
        }
    }
}
