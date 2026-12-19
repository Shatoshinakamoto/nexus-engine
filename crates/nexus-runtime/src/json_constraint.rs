// =============================================================================
// File: crates/nexus-runtime/src/json_constraint.rs
// @security NIST SP 800-53 SI-10 / SC-5, NIST SSDF PW.5, OWASP ASVS L2 V5.1,
//           CWE-20 / CWE-400 / CWE-674 / CWE-1333
// Purpose: schema-constrained output for the OpenAI `response_format` field (UNX-RUN-05,
//          2026-12-08). `{"type":"json_object"}` makes the answer one JSON object;
//          `{"type":"json_schema","json_schema":{"schema":{...}}}` makes it one JSON value
//          that matches a stated subset of JSON Schema. At every decode step the session
//          keeps only tokens whose bytes keep the answer a valid prefix, so the model
//          cannot write anything else (constrained decoding, not after-the-fact checking).
// How:     the schema compiles to a small node arena; a byte-level pushdown recognizer
//          (`JsonMachine`) walks the answer one byte at a time. A token is allowed when
//          all of its bytes are accepted. The session samples as usual first and only
//          masks the logits when that token is refused, which samples from exactly the
//          masked distribution (accept-or-resample) at little cost per step.
// Inputs:  the request's `response_format` value (UNTRUSTED JSON), the model vocabulary.
// Outputs: a compiled guide, or a named refusal (`response-format-unsupported:...`).
// Security controls:
//   - CWE-20: unknown schema keywords are refused by name, never silently ignored, so a
//     caller never believes a constraint is enforced when it is not.
//   - CWE-400 / CWE-674: node count, nesting depth, property count, enum size, key and
//     string lengths and whitespace runs are capped; the recognizer is an explicit stack
//     (no recursion over model output) bounded by `MAX_STACK`.
//   - CWE-1333: no regular expressions (`pattern` is refused), so no ReDoS surface.
//   - Control tokens (chat markers, BOS/EOS) are never allowed inside the JSON, so the
//     answer cannot end a turn or open a new one mid-value (CWE-74).
// Dependencies: `serde_json` (already in the tree). No new crates.
// =============================================================================

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Most schema nodes a compiled schema may hold (CWE-400).
pub const MAX_NODES: usize = 256;
/// Deepest schema nesting accepted at compile time (CWE-674).
pub const MAX_SCHEMA_DEPTH: usize = 16;
/// Most properties per object schema (the seen-set is a 64-bit mask).
pub const MAX_PROPERTIES: usize = 64;
/// Most entries in one `enum`.
pub const MAX_ENUM: usize = 64;
/// Longest property name or enum string, in bytes.
pub const MAX_NAME_BYTES: usize = 256;
/// Longest free string value, in bytes, unless the schema's `maxLength` is smaller.
pub const MAX_STRING_BYTES: usize = 8192;
/// Deepest nesting of the generated JSON value (CWE-674).
pub const MAX_STACK: usize = 32;
/// Longest run of whitespace between tokens: stops a model from padding forever.
pub const MAX_WS_RUN: usize = 64;
/// Longest number literal, in bytes.
pub const MAX_NUMBER_BYTES: usize = 32;

/// What the caller asked for in `response_format`.
#[derive(Debug, Clone, PartialEq)]
pub enum ResponseFormat {
    /// Plain text (the default; no constraint).
    Text,
    /// Any single JSON object.
    JsonObject,
    /// A JSON value matching the given schema (root must be an object, as in OpenAI's API).
    JsonSchema(serde_json::Value),
}

/// Parses the OpenAI `response_format` field.
///
/// Accepted shapes: `{"type":"text"}`, `{"type":"json_object"}`,
/// `{"type":"json_schema","json_schema":{"name":..,"schema":{..},"strict":..}}`.
///
/// # Errors
/// A named reason (`response-format-unsupported:...`) for any other shape.
pub fn parse_response_format(v: &serde_json::Value) -> Result<ResponseFormat, String> {
    let obj = v
        .as_object()
        .ok_or("response-format-unsupported:response_format must be an object")?;
    match obj.get("type").and_then(|t| t.as_str()) {
        Some("text") => Ok(ResponseFormat::Text),
        Some("json_object") => Ok(ResponseFormat::JsonObject),
        Some("json_schema") => {
            let js = obj
                .get("json_schema")
                .and_then(|j| j.as_object())
                .ok_or("response-format-unsupported:json_schema must be an object with a schema")?;
            let schema = js
                .get("schema")
                .ok_or("response-format-unsupported:json_schema.schema is required")?;
            Ok(ResponseFormat::JsonSchema(schema.clone()))
        }
        _ => {
            Err("response-format-unsupported:type must be text, json_object or json_schema".into())
        }
    }
}

/// One compiled schema node.
#[derive(Debug, Clone)]
enum Node {
    /// Any JSON value.
    Any,
    /// An object: declared properties `(name, node)`, required property indexes, and the
    /// node for extra keys (`None` = no extra keys).
    Object {
        props: Vec<(Vec<u8>, usize)>,
        required: u64,
        additional: Option<usize>,
    },
    /// An array of `items` with a length range.
    Array {
        items: usize,
        min: usize,
        max: usize,
    },
    /// A string, optionally one of `choices` (raw bytes, no escapes).
    Str {
        choices: Option<Vec<Vec<u8>>>,
        max_len: usize,
    },
    /// A number (`integer` = no fraction or exponent).
    Num {
        integer: bool,
    },
    Bool,
    Null,
    /// One of several nodes that differ in kind (chosen by the first byte).
    Union(Vec<usize>),
    /// Placeholder while a `$ref` target is compiled (never seen by the machine); holds the
    /// kinds its definition declares so a recursive `anyOf` can still be checked.
    Pending(Vec<Kind>),
}

/// The first-byte kind a value starts with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Object,
    Array,
    Str,
    Num,
    Bool,
    Null,
}

fn kind_of_start(b: u8) -> Option<Kind> {
    match b {
        b'{' => Some(Kind::Object),
        b'[' => Some(Kind::Array),
        b'"' => Some(Kind::Str),
        b'-' | b'0'..=b'9' => Some(Kind::Num),
        b't' | b'f' => Some(Kind::Bool),
        b'n' => Some(Kind::Null),
        _ => None,
    }
}

/// A compiled schema: the node arena and the root.
#[derive(Debug, Clone)]
pub struct Schema {
    nodes: Vec<Node>,
    root: usize,
}

const ANNOTATIONS: [&str; 6] = [
    "description",
    "title",
    "$schema",
    "default",
    "examples",
    "$comment",
];

struct Compiler<'a> {
    nodes: Vec<Node>,
    defs: Option<&'a serde_json::Map<String, serde_json::Value>>,
    refs: BTreeMap<String, usize>,
}

impl<'a> Compiler<'a> {
    fn push(&mut self, n: Node) -> Result<usize, String> {
        // SECURITY: bounded arena (CWE-400).
        if self.nodes.len() >= MAX_NODES {
            return Err(format!(
                "response-format-unsupported:schema has more than {MAX_NODES} nodes"
            ));
        }
        self.nodes.push(n);
        Ok(self.nodes.len() - 1)
    }

    fn compile(&mut self, v: &'a serde_json::Value, depth: usize) -> Result<usize, String> {
        if depth > MAX_SCHEMA_DEPTH {
            return Err(format!(
                "response-format-unsupported:schema nesting deeper than {MAX_SCHEMA_DEPTH}"
            ));
        }
        if let Some(b) = v.as_bool() {
            // `true` = anything; `false` = nothing can match, which a generator cannot honour.
            return if b {
                self.push(Node::Any)
            } else {
                Err("response-format-unsupported:a false schema cannot be generated".into())
            };
        }
        let o = v
            .as_object()
            .ok_or("response-format-unsupported:every schema must be an object or a boolean")?;
        // SECURITY: refuse every keyword we do not enforce, by name (CWE-20).
        const KNOWN: [&str; 15] = [
            "type",
            "properties",
            "required",
            "additionalProperties",
            "items",
            "enum",
            "const",
            "minItems",
            "maxItems",
            "maxLength",
            "anyOf",
            "$ref",
            "$defs",
            "definitions",
            "nullable",
        ];
        for k in o.keys() {
            if !KNOWN.contains(&k.as_str()) && !ANNOTATIONS.contains(&k.as_str()) {
                return Err(format!(
                    "response-format-unsupported:keyword {k} is not enforced (supported: type, properties, required, \
                     additionalProperties, items, enum, const, minItems, maxItems, maxLength, anyOf, $ref to $defs)"
                ));
            }
        }
        if let Some(r) = o.get("$ref") {
            return self.reference(r.as_str().unwrap_or(""), depth);
        }
        if let Some(any) = o.get("anyOf") {
            let list = any
                .as_array()
                .ok_or("response-format-unsupported:anyOf must be a list")?;
            let mut members = Vec::new();
            for s in list {
                members.push(self.compile(s, depth + 1)?);
            }
            return self.union(members);
        }
        if let Some(c) = o.get("const") {
            return self.enum_node(std::slice::from_ref(c));
        }
        if let Some(e) = o.get("enum") {
            let list = e
                .as_array()
                .ok_or("response-format-unsupported:enum must be a list")?;
            return self.enum_node(list);
        }
        let types: Vec<&str> = match o.get("type") {
            None => {
                if o.contains_key("properties") {
                    vec!["object"]
                } else if o.contains_key("items") {
                    vec!["array"]
                } else {
                    return self.push(Node::Any);
                }
            }
            Some(serde_json::Value::String(s)) => vec![s.as_str()],
            Some(serde_json::Value::Array(a)) => a.iter().filter_map(|x| x.as_str()).collect(),
            _ => return Err("response-format-unsupported:type must be a string or a list".into()),
        };
        let mut members = Vec::new();
        for t in &types {
            let n = match *t {
                "object" => self.object(o, depth)?,
                "array" => {
                    let items = match o.get("items") {
                        Some(s) => self.compile(s, depth + 1)?,
                        None => self.push(Node::Any)?,
                    };
                    let min = o.get("minItems").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
                    let max = o
                        .get("maxItems")
                        .and_then(|x| x.as_u64())
                        .map(|x| x as usize)
                        .unwrap_or(usize::MAX);
                    if min > max {
                        return Err(
                            "response-format-unsupported:minItems is larger than maxItems".into(),
                        );
                    }
                    self.push(Node::Array { items, min, max })?
                }
                "string" => {
                    let max_len = o
                        .get("maxLength")
                        .and_then(|x| x.as_u64())
                        .map(|x| (x as usize).min(MAX_STRING_BYTES))
                        .unwrap_or(MAX_STRING_BYTES);
                    self.push(Node::Str {
                        choices: None,
                        max_len,
                    })?
                }
                "number" => self.push(Node::Num { integer: false })?,
                "integer" => self.push(Node::Num { integer: true })?,
                "boolean" => self.push(Node::Bool)?,
                "null" => self.push(Node::Null)?,
                other => return Err(format!("response-format-unsupported:type {other}")),
            };
            members.push(n);
        }
        if o.get("nullable").and_then(|x| x.as_bool()) == Some(true) && !types.contains(&"null") {
            members.push(self.push(Node::Null)?);
        }
        self.union(members)
    }

    fn object(
        &mut self,
        o: &'a serde_json::Map<String, serde_json::Value>,
        depth: usize,
    ) -> Result<usize, String> {
        let mut props = Vec::new();
        if let Some(p) = o.get("properties") {
            let p = p
                .as_object()
                .ok_or("response-format-unsupported:properties must be an object")?;
            if p.len() > MAX_PROPERTIES {
                return Err(format!(
                    "response-format-unsupported:more than {MAX_PROPERTIES} properties"
                ));
            }
            for (name, s) in p {
                check_name(name)?;
                let n = self.compile(s, depth + 1)?;
                props.push((name.as_bytes().to_vec(), n));
            }
        }
        let mut required = 0u64;
        if let Some(r) = o.get("required") {
            let r = r
                .as_array()
                .ok_or("response-format-unsupported:required must be a list")?;
            for name in r {
                let name = name
                    .as_str()
                    .ok_or("response-format-unsupported:required names must be strings")?;
                let i = props
                    .iter()
                    .position(|(p, _)| p == name.as_bytes())
                    .ok_or_else(|| {
                        format!(
                            "response-format-unsupported:required property {name} is not declared"
                        )
                    })?;
                required |= 1u64 << i;
            }
        }
        let additional = match o.get("additionalProperties") {
            None => {
                if props.is_empty() {
                    Some(self.push(Node::Any)?)
                } else {
                    // JSON Schema's default allows extra keys; we keep that meaning.
                    Some(self.push(Node::Any)?)
                }
            }
            Some(serde_json::Value::Bool(false)) => None,
            Some(s) => Some(self.compile(s, depth + 1)?),
        };
        self.push(Node::Object {
            props,
            required,
            additional,
        })
    }

    fn enum_node(&mut self, list: &[serde_json::Value]) -> Result<usize, String> {
        if list.is_empty() || list.len() > MAX_ENUM {
            return Err(format!(
                "response-format-unsupported:enum needs 1 to {MAX_ENUM} values"
            ));
        }
        let mut strings = Vec::new();
        let mut members = Vec::new();
        for v in list {
            match v {
                serde_json::Value::String(s) => {
                    check_name(s)?;
                    strings.push(s.as_bytes().to_vec());
                }
                serde_json::Value::Null => members.push(self.push(Node::Null)?),
                _ => {
                    return Err(
                        "response-format-unsupported:enum values must be strings or null".into(),
                    );
                }
            }
        }
        if !strings.is_empty() {
            members.push(self.push(Node::Str {
                choices: Some(strings),
                max_len: MAX_NAME_BYTES,
            })?);
        }
        self.union(members)
    }

    fn union(&mut self, members: Vec<usize>) -> Result<usize, String> {
        if members.len() == 1 {
            return Ok(members[0]);
        }
        // The machine picks a member by the value's first byte, so members must differ in kind.
        let mut kinds: Vec<Kind> = Vec::new();
        for &m in &members {
            for k in self.kinds(m) {
                if kinds.contains(&k) {
                    return Err(
                        "response-format-unsupported:anyOf/type members must differ in JSON kind"
                            .into(),
                    );
                }
                kinds.push(k);
            }
        }
        self.push(Node::Union(members))
    }

    fn kinds(&self, n: usize) -> Vec<Kind> {
        match &self.nodes[n] {
            Node::Any => vec![
                Kind::Object,
                Kind::Array,
                Kind::Str,
                Kind::Num,
                Kind::Bool,
                Kind::Null,
            ],
            Node::Pending(k) => k.clone(),
            Node::Object { .. } => vec![Kind::Object],
            Node::Array { .. } => vec![Kind::Array],
            Node::Str { .. } => vec![Kind::Str],
            Node::Num { .. } => vec![Kind::Num],
            Node::Bool => vec![Kind::Bool],
            Node::Null => vec![Kind::Null],
            Node::Union(m) => m.iter().flat_map(|&x| self.kinds(x)).collect(),
        }
    }

    fn reference(&mut self, r: &str, depth: usize) -> Result<usize, String> {
        let name = r
            .strip_prefix("#/$defs/")
            .or_else(|| r.strip_prefix("#/definitions/"))
            .ok_or_else(|| {
                format!("response-format-unsupported:$ref {r} (only #/$defs/<name> is supported)")
            })?;
        if let Some(&id) = self.refs.get(name) {
            return Ok(id);
        }
        let target = self
            .defs
            .and_then(|d| d.get(name))
            .ok_or_else(|| format!("response-format-unsupported:$ref {r} names no definition"))?;
        // Recursive schemas: reserve the id first, then fill it in.
        let slot = self.push(Node::Pending(declared_kinds(target)))?;
        self.refs.insert(name.to_string(), slot);
        let real = self.compile(target, depth + 1)?;
        self.nodes[slot] = self.nodes[real].clone();
        Ok(slot)
    }
}

/// The kinds a schema declares without compiling it (for recursive references).
fn declared_kinds(v: &serde_json::Value) -> Vec<Kind> {
    let all = vec![
        Kind::Object,
        Kind::Array,
        Kind::Str,
        Kind::Num,
        Kind::Bool,
        Kind::Null,
    ];
    let one = |t: &str| match t {
        "object" => Some(Kind::Object),
        "array" => Some(Kind::Array),
        "string" => Some(Kind::Str),
        "number" | "integer" => Some(Kind::Num),
        "boolean" => Some(Kind::Bool),
        "null" => Some(Kind::Null),
        _ => None,
    };
    match v.get("type") {
        Some(serde_json::Value::String(t)) => one(t).map(|k| vec![k]).unwrap_or(all),
        Some(serde_json::Value::Array(a)) => {
            let k: Vec<Kind> = a.iter().filter_map(|x| x.as_str().and_then(one)).collect();
            if k.is_empty() {
                all
            } else {
                k
            }
        }
        _ if v.get("properties").is_some() => vec![Kind::Object],
        _ => all,
    }
}

fn check_name(s: &str) -> Result<(), String> {
    // Property names and enum strings are matched byte for byte without escapes.
    if s.len() > MAX_NAME_BYTES || s.bytes().any(|b| b < 0x20 || b == b'"' || b == b'\\') {
        return Err(
            "response-format-unsupported:names and enum strings must be at most 256 bytes without quotes, \
             backslashes or control characters"
                .into(),
        );
    }
    Ok(())
}

impl Schema {
    /// Compiles a response format into a schema (`None` for plain text).
    ///
    /// # Errors
    /// A named `response-format-unsupported:...` reason.
    pub fn from_format(f: &ResponseFormat) -> Result<Option<Schema>, String> {
        match f {
            ResponseFormat::Text => Ok(None),
            ResponseFormat::JsonObject => {
                let mut c = Compiler {
                    nodes: Vec::new(),
                    defs: None,
                    refs: BTreeMap::new(),
                };
                let any = c.push(Node::Any)?;
                let root = c.push(Node::Object {
                    props: Vec::new(),
                    required: 0,
                    additional: Some(any),
                })?;
                Ok(Some(Schema {
                    nodes: c.nodes,
                    root,
                }))
            }
            ResponseFormat::JsonSchema(v) => {
                let defs = v
                    .get("$defs")
                    .or_else(|| v.get("definitions"))
                    .and_then(|d| d.as_object());
                let mut c = Compiler {
                    nodes: Vec::new(),
                    defs,
                    refs: BTreeMap::new(),
                };
                let root = c.compile(v, 0)?;
                if !matches!(c.nodes[root], Node::Object { .. }) {
                    return Err(
                        "response-format-unsupported:the root schema must be an object".into(),
                    );
                }
                Ok(Some(Schema {
                    nodes: c.nodes,
                    root,
                }))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Esc {
    No,
    Backslash,
    Hex(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObjPhase {
    Open,
    AfterKey,
    AwaitValue,
    AfterValue,
    AfterComma,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArrPhase {
    Open,
    AfterValue,
    AfterComma,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NumSt {
    Minus,
    Zero,
    Int,
    Dot,
    Frac,
    E,
    ESign,
    Exp,
}

#[derive(Debug, Clone)]
enum Frame {
    /// Expecting a value of the node.
    Value(usize),
    Obj {
        node: usize,
        phase: ObjPhase,
        seen: u64,
        extra: Vec<Vec<u8>>,
        pending: usize,
    },
    Key {
        buf: Vec<u8>,
    },
    Arr {
        items: usize,
        min: usize,
        max: usize,
        phase: ArrPhase,
        count: usize,
    },
    Str {
        choices: Option<usize>,
        buf: Vec<u8>,
        esc: Esc,
        len: usize,
        max_len: usize,
    },
    Num {
        integer: bool,
        st: NumSt,
        len: usize,
    },
    Lit {
        word: &'static [u8],
        pos: usize,
    },
}

/// The byte-level recognizer: a valid-prefix check for one JSON value under a schema.
#[derive(Debug, Clone)]
pub struct JsonMachine {
    schema: Arc<Schema>,
    stack: Vec<Frame>,
    ws_run: usize,
    complete: bool,
}

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

impl JsonMachine {
    /// A machine expecting the schema's root value.
    pub fn new(schema: Arc<Schema>) -> Self {
        let root = schema.root;
        Self {
            schema,
            stack: vec![Frame::Value(root)],
            ws_run: 0,
            complete: false,
        }
    }

    /// Whether one whole value has been written.
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// The machine after `bytes`, or `None` when any byte would make the answer invalid.
    /// Bytes after the value completes are refused (the answer ends there).
    pub fn accepts(&self, bytes: &[u8]) -> Option<Self> {
        let mut m = self.clone();
        for &b in bytes {
            if !m.feed(b) {
                return None;
            }
        }
        Some(m)
    }

    fn ws(&mut self) -> bool {
        self.ws_run += 1;
        // SECURITY: a model must not pad with whitespace forever (CWE-400).
        self.ws_run <= MAX_WS_RUN
    }

    fn resolve(&self, node: usize, kind: Kind) -> Option<usize> {
        match &self.schema.nodes[node] {
            Node::Union(m) => m.iter().find_map(|&x| self.resolve(x, kind)),
            Node::Any => Some(node),
            Node::Object { .. } if kind == Kind::Object => Some(node),
            Node::Array { .. } if kind == Kind::Array => Some(node),
            Node::Str { .. } if kind == Kind::Str => Some(node),
            Node::Num { .. } if kind == Kind::Num => Some(node),
            Node::Bool if kind == Kind::Bool => Some(node),
            Node::Null if kind == Kind::Null => Some(node),
            _ => None,
        }
    }

    /// The frame that starts a value of `node` with byte `b` (which it has consumed).
    fn start_value(&self, node: usize, b: u8) -> Option<Frame> {
        let kind = kind_of_start(b)?;
        let n = self.resolve(node, kind)?;
        let any = matches!(self.schema.nodes[n], Node::Any);
        Some(match kind {
            Kind::Object => Frame::Obj {
                node: n,
                phase: ObjPhase::Open,
                seen: 0,
                extra: Vec::new(),
                pending: n,
            },
            Kind::Array => {
                let (items, min, max) = match &self.schema.nodes[n] {
                    Node::Array { items, min, max } => (*items, *min, *max),
                    _ => (n, 0, usize::MAX), // Any: items are Any too
                };
                Frame::Arr {
                    items,
                    min,
                    max,
                    phase: ArrPhase::Open,
                    count: 0,
                }
            }
            Kind::Str => {
                let (choices, max_len) = match &self.schema.nodes[n] {
                    Node::Str { choices, max_len } => (choices.as_ref().map(|_| n), *max_len),
                    _ => (None, MAX_STRING_BYTES),
                };
                Frame::Str {
                    choices,
                    buf: Vec::new(),
                    esc: Esc::No,
                    len: 0,
                    max_len,
                }
            }
            Kind::Num => {
                let integer = !any && matches!(self.schema.nodes[n], Node::Num { integer: true });
                let st = if b == b'-' {
                    NumSt::Minus
                } else if b == b'0' {
                    NumSt::Zero
                } else {
                    NumSt::Int
                };
                Frame::Num {
                    integer,
                    st,
                    len: 1,
                }
            }
            Kind::Bool => Frame::Lit {
                word: if b == b't' { b"true" } else { b"false" },
                pos: 1,
            },
            Kind::Null => Frame::Lit {
                word: b"null",
                pos: 1,
            },
        })
    }

    fn obj_parts(&self, node: usize) -> (&[(Vec<u8>, usize)], u64, Option<usize>) {
        match &self.schema.nodes[node] {
            Node::Object {
                props,
                required,
                additional,
            } => (props.as_slice(), *required, *additional),
            // Any object: no declared keys, every key allowed with Any values.
            _ => (&[], 0, Some(node)),
        }
    }

    fn can_add_key(&self, node: usize, seen: u64) -> bool {
        let (props, _, additional) = self.obj_parts(node);
        additional.is_some() || (0..props.len()).any(|i| seen & (1u64 << i) == 0)
    }

    /// A value just ended: tell the frame below it.
    fn child_done(&mut self) {
        match self.stack.last_mut() {
            None => self.complete = true,
            Some(Frame::Obj { phase, .. }) => *phase = ObjPhase::AfterValue,
            Some(Frame::Arr { phase, count, .. }) => {
                *count += 1;
                *phase = ArrPhase::AfterValue;
            }
            Some(_) => {}
        }
    }

    /// Feeds one byte; `false` = the byte makes the answer invalid.
    pub fn feed(&mut self, b: u8) -> bool {
        if self.complete {
            return false;
        }
        loop {
            let depth = self.stack.len();
            let Some(top) = self.stack.last_mut() else {
                return false;
            };
            match top {
                Frame::Value(n) => {
                    if is_ws(b) {
                        return self.ws();
                    }
                    let n = *n;
                    let Some(f) = self.start_value(n, b) else {
                        return false;
                    };
                    // SECURITY: bounded nesting of the generated value (CWE-674).
                    if depth > MAX_STACK {
                        return false;
                    }
                    self.ws_run = 0;
                    *self.stack.last_mut().expect("non-empty") = f;
                    return true;
                }
                Frame::Lit { word, pos } => {
                    if word.get(*pos) != Some(&b) {
                        return false;
                    }
                    *pos += 1;
                    if *pos == word.len() {
                        self.stack.pop();
                        self.child_done();
                    }
                    return true;
                }
                Frame::Num { integer, st, len } => {
                    let next = match (*st, b) {
                        (NumSt::Minus, b'0') => Some(NumSt::Zero),
                        (NumSt::Minus, b'1'..=b'9') => Some(NumSt::Int),
                        (NumSt::Int, b'0'..=b'9') => Some(NumSt::Int),
                        (NumSt::Zero | NumSt::Int, b'.') if !*integer => Some(NumSt::Dot),
                        (NumSt::Zero | NumSt::Int | NumSt::Frac, b'e' | b'E') if !*integer => {
                            Some(NumSt::E)
                        }
                        (NumSt::Dot | NumSt::Frac, b'0'..=b'9') => Some(NumSt::Frac),
                        (NumSt::E, b'+' | b'-') => Some(NumSt::ESign),
                        (NumSt::E | NumSt::ESign | NumSt::Exp, b'0'..=b'9') => Some(NumSt::Exp),
                        _ => None,
                    };
                    if let Some(s) = next {
                        *len += 1;
                        *st = s;
                        return *len <= MAX_NUMBER_BYTES;
                    }
                    // The number ends here if it is complete; the byte then belongs to the frame below.
                    if !matches!(*st, NumSt::Zero | NumSt::Int | NumSt::Frac | NumSt::Exp) {
                        return false;
                    }
                    self.stack.pop();
                    self.child_done();
                    if self.complete {
                        return false;
                    }
                    continue;
                }
                Frame::Str {
                    choices,
                    buf,
                    esc,
                    len,
                    max_len,
                } => {
                    match *esc {
                        Esc::Backslash => {
                            *esc = match b {
                                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => Esc::No,
                                b'u' => Esc::Hex(4),
                                _ => return false,
                            };
                            *len += 1;
                            return *len <= *max_len;
                        }
                        Esc::Hex(k) => {
                            if !b.is_ascii_hexdigit() {
                                return false;
                            }
                            *esc = if k == 1 { Esc::No } else { Esc::Hex(k - 1) };
                            return true;
                        }
                        Esc::No => {}
                    }
                    if b == b'"' {
                        if let Some(n) = *choices {
                            let ok = match &self.schema.nodes[n] {
                                Node::Str {
                                    choices: Some(c), ..
                                } => c.iter().any(|x| x == buf),
                                _ => false,
                            };
                            if !ok {
                                return false;
                            }
                        }
                        self.stack.pop();
                        self.child_done();
                        return true;
                    }
                    if b < 0x20 {
                        return false;
                    }
                    if let Some(n) = *choices {
                        if b == b'\\' {
                            return false;
                        }
                        buf.push(b);
                        let ok = match &self.schema.nodes[n] {
                            Node::Str {
                                choices: Some(c), ..
                            } => c.iter().any(|x| x.starts_with(buf)),
                            _ => false,
                        };
                        return ok;
                    }
                    if b == b'\\' {
                        *esc = Esc::Backslash;
                    }
                    *len += 1;
                    return *len <= *max_len;
                }
                Frame::Key { buf } => {
                    let key_done = b == b'"';
                    if !key_done {
                        if b < 0x20 || b == b'\\' || buf.len() >= MAX_NAME_BYTES {
                            return false;
                        }
                        buf.push(b);
                    }
                    let key = buf.clone();
                    // The object frame is right below the key.
                    let n = self.stack.len();
                    let (node, seen, extra) = match &self.stack[n - 2] {
                        Frame::Obj {
                            node, seen, extra, ..
                        } => (*node, *seen, extra.clone()),
                        _ => return false,
                    };
                    let (props, _, additional) = self.obj_parts(node);
                    let unseen = |i: usize| seen & (1u64 << i) == 0;
                    if !key_done {
                        // A valid prefix of an unseen declared key, or any key when extra keys are allowed.
                        return additional.is_some()
                            || props
                                .iter()
                                .enumerate()
                                .any(|(i, (p, _))| unseen(i) && p.starts_with(&key));
                    }
                    let hit = props.iter().position(|(p, _)| *p == key);
                    let (bit, value_node) = match hit {
                        Some(i) if unseen(i) => (1u64 << i, props[i].1),
                        Some(_) => return false, // duplicate key
                        None => match additional {
                            Some(a) if !extra.contains(&key) => (0, a),
                            _ => return false,
                        },
                    };
                    self.stack.pop();
                    if let Some(Frame::Obj {
                        seen,
                        extra,
                        phase,
                        pending,
                        ..
                    }) = self.stack.last_mut()
                    {
                        *seen |= bit;
                        if bit == 0 {
                            extra.push(key);
                        }
                        *pending = value_node;
                        *phase = ObjPhase::AfterKey;
                    }
                    return true;
                }
                Frame::Obj {
                    node,
                    phase,
                    seen,
                    pending,
                    ..
                } => {
                    let (node, seen_v, pending_v) = (*node, *seen, *pending);
                    match *phase {
                        ObjPhase::AwaitValue => return false,
                        ObjPhase::AfterKey => {
                            if is_ws(b) {
                                return self.ws();
                            }
                            if b != b':' {
                                return false;
                            }
                            self.ws_run = 0;
                            *phase = ObjPhase::AwaitValue;
                            self.stack.push(Frame::Value(pending_v));
                            return true;
                        }
                        ObjPhase::Open | ObjPhase::AfterValue | ObjPhase::AfterComma => {
                            if is_ws(b) {
                                return self.ws();
                            }
                            let p = *phase;
                            self.ws_run = 0;
                            if b == b'"' && p != ObjPhase::AfterValue {
                                if !self.can_add_key(node, seen_v) {
                                    return false;
                                }
                                self.stack.push(Frame::Key { buf: Vec::new() });
                                return true;
                            }
                            if b == b',' && p == ObjPhase::AfterValue {
                                if !self.can_add_key(node, seen_v) {
                                    return false;
                                }
                                if let Some(Frame::Obj { phase, .. }) = self.stack.last_mut() {
                                    *phase = ObjPhase::AfterComma;
                                }
                                return true;
                            }
                            if b == b'}' && p != ObjPhase::AfterComma {
                                let (_, required, _) = self.obj_parts(node);
                                if required & !seen_v != 0 {
                                    return false;
                                }
                                self.stack.pop();
                                self.child_done();
                                return true;
                            }
                            return false;
                        }
                    }
                }
                Frame::Arr {
                    items,
                    min,
                    max,
                    phase,
                    count,
                } => {
                    if is_ws(b) {
                        return self.ws();
                    }
                    self.ws_run = 0;
                    match *phase {
                        ArrPhase::Open | ArrPhase::AfterComma => {
                            if b == b']' && *phase == ArrPhase::Open {
                                if *min > 0 {
                                    return false;
                                }
                                self.stack.pop();
                                self.child_done();
                                return true;
                            }
                            if *count >= *max {
                                return false;
                            }
                            let it = *items;
                            self.stack.push(Frame::Value(it));
                            continue;
                        }
                        ArrPhase::AfterValue => {
                            if b == b',' {
                                if *count >= *max {
                                    return false;
                                }
                                *phase = ArrPhase::AfterComma;
                                return true;
                            }
                            if b == b']' {
                                if *count < *min {
                                    return false;
                                }
                                self.stack.pop();
                                self.child_done();
                                return true;
                            }
                            return false;
                        }
                    }
                }
            }
        }
    }
}

/// The vocabulary as raw bytes for constrained decoding: `None` for tokens the JSON may never
/// contain (BOS, stop tokens, chat control markers, empty pieces).
pub type VocabBytes = Arc<Vec<Option<Box<[u8]>>>>;

/// A compiled constraint attached to one generation session.
#[derive(Debug, Clone)]
pub struct JsonGuide {
    /// The recognizer state after the tokens written so far.
    pub machine: JsonMachine,
    /// Raw bytes per token id.
    pub vocab: VocabBytes,
}

impl JsonGuide {
    /// Whether token `id` keeps the answer a valid prefix.
    pub fn allows(&self, id: u32) -> bool {
        match self.vocab.get(id as usize) {
            Some(Some(bytes)) => self.machine.accepts(bytes).is_some(),
            _ => false,
        }
    }

    /// Advances past an allowed token (no-op for a refused one, which callers never pass).
    pub fn advance(&mut self, id: u32) {
        if let Some(Some(bytes)) = self.vocab.get(id as usize) {
            if let Some(m) = self.machine.accepts(bytes) {
                self.machine = m;
            }
        }
    }

    /// Masks `logits` to the allowed tokens: the best `first` candidates are tried first, and
    /// the whole vocabulary only when none of them fits. Returns `false` when no token fits.
    pub fn mask(&self, logits: &mut [f32], first: usize) -> bool {
        const OFF: f32 = -1.0e30;
        let n = logits.len().min(self.vocab.len());
        let mut order: Vec<u32> = (0..n as u32).collect();
        let k = first.min(n);
        if k > 0 && k < n {
            order.select_nth_unstable_by(k - 1, |&a, &b| {
                logits[b as usize]
                    .partial_cmp(&logits[a as usize])
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
        }
        let mut keep = vec![false; logits.len()];
        let mut any = false;
        for &id in &order[..k] {
            if self.allows(id) {
                keep[id as usize] = true;
                any = true;
            }
        }
        if !any {
            for &id in &order[k..] {
                if self.allows(id) {
                    keep[id as usize] = true;
                    any = true;
                }
            }
        }
        for (i, v) in logits.iter_mut().enumerate() {
            if !keep[i] {
                *v = OFF;
            }
        }
        any
    }
}

thread_local! {
    static INSTALLED: RefCell<Option<Arc<Schema>>> = const { RefCell::new(None) };
}

/// Request-scoped constraint: while the guard lives, the next generation session started on this
/// thread is constrained (and runs outside the batching scheduler, whose sessions live on its own
/// thread). Same pattern as `adapter_library::RequestAdapterGuard`.
pub struct ConstraintGuard;

impl ConstraintGuard {
    /// Installs `schema` for this thread (`None` = no constraint).
    pub fn set(schema: Option<Arc<Schema>>) -> Self {
        INSTALLED.with(|c| *c.borrow_mut() = schema);
        ConstraintGuard
    }
}

impl Drop for ConstraintGuard {
    fn drop(&mut self) {
        INSTALLED.with(|c| *c.borrow_mut() = None);
    }
}

/// Whether a constraint is installed on this thread.
pub fn installed() -> bool {
    INSTALLED.with(|c| c.borrow().is_some())
}

/// The installed schema, if any (the guard stays installed for later sessions of the request).
pub fn installed_schema() -> Option<Arc<Schema>> {
    INSTALLED.with(|c| c.borrow().clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn machine(v: serde_json::Value) -> JsonMachine {
        let s = Schema::from_format(&ResponseFormat::JsonSchema(v))
            .unwrap()
            .unwrap();
        JsonMachine::new(Arc::new(s))
    }

    fn whole(m: &JsonMachine, s: &str) -> bool {
        m.accepts(s.as_bytes())
            .map(|x| x.is_complete())
            .unwrap_or(false)
    }

    #[test]
    fn json_object_accepts_objects_only() {
        let s = Schema::from_format(&ResponseFormat::JsonObject)
            .unwrap()
            .unwrap();
        let m = JsonMachine::new(Arc::new(s));
        assert!(whole(
            &m,
            r#"{"a": [1, -2.5e3, true, null, {"b": "x\"é"}]}"#
        ));
        assert!(whole(&m, "{}"));
        assert!(m.accepts(b"[1]").is_none());
        assert!(m.accepts(b"\"x\"").is_none());
        assert!(m.accepts(br#"{"a": 01}"#).is_none());
        assert!(m.accepts(br#"{"a": 1,}"#).is_none());
        // Nothing may follow the closing brace.
        assert!(m.accepts(b"{} ").is_none());
        // A valid prefix is accepted without being complete.
        let p = m.accepts(br#"{"a": [1, 2"#).unwrap();
        assert!(!p.is_complete());
    }

    #[test]
    fn schema_keys_types_required_and_enum() {
        let m = machine(json!({
            "type": "object",
            "properties": {
                "name": {"type": "string", "maxLength": 5},
                "age": {"type": "integer"},
                "mood": {"enum": ["happy", "sad"]},
                "tags": {"type": "array", "items": {"type": "string"}, "maxItems": 2}
            },
            "required": ["name", "age"],
            "additionalProperties": false
        }));
        assert!(whole(&m, r#"{"name": "Ann", "age": 41}"#));
        assert!(whole(
            &m,
            r#"{"age":3,"name":"Bo","mood":"sad","tags":["a","b"]}"#
        ));
        assert!(
            m.accepts(br#"{"name": "Ann"}"#).is_none(),
            "age is required"
        );
        assert!(m.accepts(br#"{"nam"#).is_some());
        assert!(m.accepts(br#"{"nick"#).is_none(), "undeclared key");
        assert!(m.accepts(br#"{"age": 4.5"#).is_none(), "integer");
        assert!(m.accepts(br#"{"name": "toolong"#).is_none(), "maxLength");
        assert!(m.accepts(br#"{"mood": "ha"#).is_some());
        assert!(m.accepts(br#"{"mood": "hx"#).is_none());
        assert!(m.accepts(br#"{"tags": ["a","b","c""#).is_none(), "maxItems");
        assert!(m.accepts(br#"{"age": 1, "age"#).is_none(), "duplicate");
    }

    #[test]
    fn refs_unions_and_refusals() {
        let m = machine(json!({
            "type": "object",
            "properties": {"node": {"$ref": "#/$defs/N"}, "note": {"type": ["string", "null"]}},
            "required": ["node"],
            "$defs": {"N": {"type": "object", "properties": {"v": {"type": "number"}, "next": {"anyOf": [{"$ref": "#/$defs/N"}, {"type": "null"}]}}, "required": ["v"], "additionalProperties": false}}
        }));
        assert!(whole(
            &m,
            r#"{"node": {"v": 1, "next": {"v": 2, "next": null}}, "note": null}"#
        ));
        assert!(m.accepts(br#"{"node": {"x"#).is_none());
        for bad in [
            json!({"type": "object", "properties": {"a": {"type": "string", "pattern": "x+"}}}),
            json!({"type": "array"}),
            json!({"type": "object", "properties": {"a": {"anyOf": [{"type": "string"}, {"enum": ["x"]}]}}}),
            json!({"type": "object", "required": ["missing"]}),
        ] {
            assert!(Schema::from_format(&ResponseFormat::JsonSchema(bad)).is_err());
        }
    }

    #[test]
    fn caps_hold() {
        let s = Schema::from_format(&ResponseFormat::JsonObject)
            .unwrap()
            .unwrap();
        let m = JsonMachine::new(Arc::new(s));
        let deep = "{\"a\":".repeat(40);
        assert!(m.accepts(deep.as_bytes()).is_none(), "nesting cap");
        let ws = format!("{{{}", " ".repeat(MAX_WS_RUN + 1));
        assert!(m.accepts(ws.as_bytes()).is_none(), "whitespace cap");
        assert!(
            m.accepts(b"{\"a\": \"x\ny\"}").is_none(),
            "raw control byte in a string"
        );
    }

    #[test]
    fn guide_masks_to_allowed_tokens() {
        let s = Schema::from_format(&ResponseFormat::JsonObject)
            .unwrap()
            .unwrap();
        let vocab: Vec<Option<Box<[u8]>>> = vec![
            Some(b"Hello".to_vec().into_boxed_slice()),
            Some(b"{\"".to_vec().into_boxed_slice()),
            None,
            Some(b"{}".to_vec().into_boxed_slice()),
        ];
        let g = JsonGuide {
            machine: JsonMachine::new(Arc::new(s)),
            vocab: Arc::new(vocab),
        };
        let mut logits = vec![9.0, 1.0, 8.0, 0.5];
        assert!(g.mask(&mut logits, 2));
        assert!(logits[0] < -1e29 && logits[2] < -1e29);
        assert!(logits[1] == 1.0 && logits[3] == 0.5);
        assert!(!g.allows(0) && g.allows(1) && !g.allows(2));
    }

    #[test]
    fn parse_shapes() {
        assert_eq!(
            parse_response_format(&json!({"type": "text"})).unwrap(),
            ResponseFormat::Text
        );
        assert_eq!(
            parse_response_format(&json!({"type": "json_object"})).unwrap(),
            ResponseFormat::JsonObject
        );
        assert!(matches!(
            parse_response_format(
                &json!({"type": "json_schema", "json_schema": {"name": "x", "schema": {"type": "object"}}})
            ),
            Ok(ResponseFormat::JsonSchema(_))
        ));
        assert!(parse_response_format(&json!({"type": "xml"})).is_err());
        assert!(parse_response_format(&json!("json")).is_err());
    }
}
