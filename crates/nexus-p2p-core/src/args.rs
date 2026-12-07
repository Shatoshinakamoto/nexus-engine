//! args -- turn the choices made in the app into `setup.sh`'s argument list.
//!
//! Security: every value is checked against the options list before it becomes an argument (CWE-20); the result is a
//! list of separate arguments for a process spawn, never a shell string (CWE-78, CWE-88); a secret (the enrollment
//! token) is passed only as the path of a file through its `--...-file` flag, never as text (CWE-214); a choice that
//! opens something (`opens`) is refused until the person confirmed it (NIST CM-7); errors name the option only and
//! never echo the value (CWE-532, CWE-117).

use crate::options::{Catalog, Kind, OptionDef};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// What the person chose in the app.
#[derive(Debug, Clone, Default)]
pub struct Request {
    /// `setup.sh --role`: `both`, `node` or `gateway` (the app's Node/Gateway switch).
    pub role: String,
    /// Option id to value. Options left out keep their default. Bool: true/false; number: an integer; others: a string.
    pub values: BTreeMap<String, Value>,
    /// Ids of options with `opens` that the person confirmed a second time.
    pub confirmed: BTreeSet<String>,
    /// Replace existing setup files (`--force`); the app asks before it sets this.
    pub force: bool,
}

/// Why the choices cannot become a setup command. Each variant names the option id, never the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgError {
    UnknownOption(String),
    NotForRole(String),
    BadValue(String),
    Requires(String),
    NeedsConfirmation(String),
}

impl fmt::Display for ArgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArgError::UnknownOption(id) => write!(f, "{id}: not an option of this setup"),
            ArgError::NotForRole(id) => write!(f, "{id}: not offered for this role"),
            ArgError::BadValue(id) => write!(f, "{id}: the value is not allowed"),
            ArgError::Requires(id) => write!(f, "{id}: another choice rules this out"),
            ArgError::NeedsConfirmation(id) => write!(f, "{id}: confirm this choice first"),
        }
    }
}

impl std::error::Error for ArgError {}

/// The value in effect for `o`: the chosen one, or the default.
/// The role is not in `values`; the caller substitutes `Request.role` for it.
fn effective<'a>(o: &'a OptionDef, req: &'a Request) -> &'a Value {
    req.values.get(&o.id).unwrap_or(&o.default)
}

/// Builds the arguments for `deploy/volunteer/setup.sh` from the person's choices.
///
/// * `cat` -- the checked options list.
/// * `req` -- the role, the chosen values, the confirmed `opens` options and `force`.
///
/// Returns the arguments in the list's order, starting with `--role ROLE`; options at their default are left out.
/// Errors: [`ArgError`] for an unknown option, an option the role does not offer, a value outside the allow-list, a
/// broken `requires` rule, or an unconfirmed `opens` choice.
pub fn build_args(cat: &Catalog, req: &Request) -> Result<Vec<String>, ArgError> {
    let role_def = cat
        .get("role")
        .ok_or_else(|| ArgError::UnknownOption("role".into()))?;
    let role_value = Value::String(req.role.clone());
    if !cat.value_ok(role_def, &role_value, false) {
        return Err(ArgError::BadValue("role".into()));
    }
    for id in req.values.keys() {
        if id == "role" {
            // SECURITY: the role comes only from Request.role, so it cannot be given twice (CWE-88).
            return Err(ArgError::UnknownOption(id.clone()));
        }
        let o = cat
            .get(id)
            .ok_or_else(|| ArgError::UnknownOption(id.clone()))?;
        if !o.offered_in(&req.role) {
            return Err(ArgError::NotForRole(id.clone()));
        }
    }
    let value_of = |o: &OptionDef| -> Value {
        if o.id == "role" {
            role_value.clone()
        } else {
            effective(o, req).clone()
        }
    };
    let mut out = vec![role_def.flag.clone(), req.role.clone()];
    for o in &cat.options {
        if o.id == "role" || !req.values.contains_key(&o.id) {
            continue;
        }
        let v = value_of(o);
        if !cat.value_ok(o, &v, true) {
            return Err(ArgError::BadValue(o.id.clone()));
        }
        if v == o.default {
            continue; // nothing chosen: setup.sh uses the same default
        }
        for r in &o.requires {
            let other = cat
                .get(&r.option)
                .ok_or_else(|| ArgError::Requires(o.id.clone()))?;
            let ov = value_of(other);
            let holds = match (&r.is, &r.not) {
                (Some(want), _) => &ov == want,
                (_, Some(bad)) => &ov != bad,
                _ => false,
            };
            if !holds {
                return Err(ArgError::Requires(o.id.clone()));
            }
        }
        if o.opens.is_some() && !req.confirmed.contains(&o.id) {
            return Err(ArgError::NeedsConfirmation(o.id.clone()));
        }
        match o.kind {
            Kind::Bool => {
                // Only "true" differs from the default false; a bool option with default true has no off flag.
                if v != Value::Bool(true) {
                    return Err(ArgError::BadValue(o.id.clone()));
                }
                out.push(o.flag.clone());
            }
            Kind::Number => {
                out.push(o.flag.clone());
                out.push(
                    v.as_i64()
                        .map(|n| n.to_string())
                        .ok_or_else(|| ArgError::BadValue(o.id.clone()))?,
                );
            }
            Kind::Secret => {
                // SECURITY: the secret's own flag reads stdin or the command line; only its file flag is used, with
                // a checked path, so the token never appears in the process list (CWE-214).
                let ff = o
                    .alt_flags
                    .iter()
                    .find(|f| f.ends_with("-file"))
                    .ok_or_else(|| ArgError::BadValue(o.id.clone()))?;
                out.push(ff.clone());
                out.push(v.as_str().unwrap_or_default().to_string());
            }
            Kind::Choice | Kind::Text | Kind::List | Kind::File => {
                out.push(o.flag.clone());
                out.push(
                    v.as_str()
                        .ok_or_else(|| ArgError::BadValue(o.id.clone()))?
                        .to_string(),
                );
            }
        }
    }
    if req.force {
        out.push("--force".into());
    }
    Ok(out)
}
