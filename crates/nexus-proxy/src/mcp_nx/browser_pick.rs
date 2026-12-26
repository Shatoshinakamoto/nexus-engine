// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/browser_pick.rs
// Purpose: SHP-7: a person points at a place on a web page and an agent gets it as data. `nexus-browse --pick-pipe`
//          shows a page of the CAP-306 broker's private headless browser as a picture; the parent program (NEXUS
//          Desktop) sends back where the person clicked or which area was marked, and gets the element's selector
//          path, role, text, a short piece of HTML and a cut-out picture. A page served by this computer may also
//          offer one result for the agent. No model takes part and nothing is sent to an agent from here.
// Inputs:  one JSON command per line (`Command`) from the parent; page content (untrusted).
// Outputs: one JSON answer per command (`view`, `pick` or `error`), all sizes capped.
// Trust boundaries: page <-> this program <-> the parent, which cleans the text again before anybody reads it.
// Security controls:
//   - The write gate is on for the whole session and never opened, downloads are refused: looking at a page cannot
//     change anything on a site (NIST AC-6, OWASP LLM06). There is no command that clicks or types.
//   - Page functions are compile-time constants in the agent's isolated world; numbers and addresses enter as JSON
//     (CWE-94). Addresses are checked against the broker's allow-list, which the proxy enforces again (CWE-918).
//   - Contents of form fields, hidden values, nonces and scripts are left out of the HTML (CWE-200, CWE-522).
//   - A page's own result counts only when the page comes from a loopback address that the person allowed; it is
//     capped at 300 characters and 8 KiB and refused when it has any other shape (CWE-20, CWE-400, OWASP LLM01).
// Attribution: idea after Sheprd (Apache-2.0, CREDITS.md); no code copied.
// Dependencies: std, serde, serde_json; browser.rs.
// =============================================================================

use super::browser::BrowserSession;
use super::{McpNxError, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{BufRead, Read, Write};
use std::time::Duration;

/// Size of the page area a person sees, in CSS pixels.
pub const VIEW: (u32, u32) = (1280, 800);
/// Longest side of a cut-out picture, in pixels (what the vision runtime reads).
const MAX_CROP_SIDE: f64 = 896.0;
/// Longest command line read.
const MAX_COMMAND: u64 = 4096;
/// Longest one-line summary and largest data (as JSON) of a page's own result.
pub const MAX_SUMMARY_CHARS: usize = 300;
pub const MAX_RESULT_BYTES: usize = 8 * 1024;

/// What the page looks like now, and the result it offers. `raw` is cut one over its cap, so that too long is seen.
const VIEW_FN: &str = r##"(a) => {
  const r = document.querySelector('script[type="application/nexus-result+json"]');
  return { url: location.href.slice(0, 2048), title: String(document.title || '').slice(0, 300),
    y: Math.round(scrollY), height: Math.round(document.documentElement.scrollHeight),
    raw: r ? String(r.textContent).slice(0, a.max + 1) : null };
}"##;

/// Scrolls what lies under the middle of the view: the nearest box that scrolls, else the page.
const SCROLL_FN: &str = r##"(a) => {
  for (let e = document.elementFromPoint(innerWidth / 2, innerHeight / 2); e && e !== document.body && e !== document.documentElement; e = e.parentElement) {
    if (e.scrollHeight > e.clientHeight + 1 && /auto|scroll/.test(getComputedStyle(e).overflowY)) { e.scrollBy({ top: a.dy, behavior: 'instant' }); return true; }
  }
  scrollBy({ top: a.dy, behavior: 'instant' });
  return true;
}"##;

/// The element at a point, or the smallest one that holds what lies in an area.
const PICK_FN: &str = r##"(a) => {
  const clean = (s, n) => String(s == null ? '' : s).replace(/\s+/g, ' ').trim().slice(0, n);
  let e = null;
  if (a.w > 0) {
    for (let i = 0; i < 5; i++) for (let j = 0; j < 5; j++) {
      const h = document.elementFromPoint(a.x + a.w * (i + 0.5) / 5, a.y + a.h * (j + 0.5) / 5);
      if (!h) continue;
      if (!e) e = h;
      while (e && !e.contains(h)) e = e.parentElement;
    }
  } else e = document.elementFromPoint(a.x, a.y);
  if (!e) return null;
  const parts = [];
  for (let n = e; n && n.nodeType === 1; n = n.parentElement) {
    if (n.id && document.querySelectorAll('#' + CSS.escape(n.id)).length === 1) { parts.unshift('#' + CSS.escape(n.id)); break; }
    const tag = CSS.escape(n.localName);
    const same = n.parentElement ? Array.from(n.parentElement.children).filter(c => c.localName === n.localName) : [n];
    parts.unshift(same.length > 1 ? tag + ':nth-of-type(' + (same.indexOf(n) + 1) + ')' : tag);
  }
  const selector = parts.join(' > ');
  let found = false;
  try { found = selector.length <= 600 && document.querySelector(selector) === e; } catch (_) { found = false; }
  const big = e.getElementsByTagName('*').length > 2000;
  const c = e.cloneNode(!big);
  for (const x of c.querySelectorAll('script,style,noscript,template,iframe[srcdoc]')) x.remove();
  for (const x of [c, ...c.querySelectorAll('*')]) {
    for (const n of Array.from(x.attributes)) {
      if (n.name === 'nonce' || n.name === 'srcdoc' || (n.name === 'value' && x.localName === 'input')) x.removeAttribute(n.name);
      else if (n.value.length > 200) x.setAttribute(n.name, n.value.slice(0, 80) + '...');
    }
    if (x.localName === 'textarea') x.textContent = '';
  }
  const r = e.getBoundingClientRect();
  const editable = e.localName === 'textarea' || e.isContentEditable;
  return { url: location.href.slice(0, 2048), title: clean(document.title, 300), selector: found ? selector : '',
    tag: e.localName, role: clean(e.getAttribute('role'), 40),
    name: clean(e.getAttribute('aria-label') || e.getAttribute('alt') || e.getAttribute('title') || e.getAttribute('placeholder') || '', 200),
    text: editable ? '' : clean(e.innerText, 500), html: c.outerHTML.slice(0, 1500),
    x: r.x, y: r.y, w: r.width, h: r.height, sx: scrollX, sy: scrollY };
}"##;

/// One command of the parent. Unknown names and fields are refused whole (CWE-20).
#[derive(Deserialize, Debug, PartialEq)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Command {
    /// The page as it is now.
    View { n: u64 },
    /// Another page of an allowed site.
    Open { n: u64, url: String },
    /// Down (or up, below zero) by so many pixels.
    Scroll { n: u64, dy: i32 },
    /// The element at a point of the picture.
    Point { n: u64, x: f64, y: f64 },
    /// What lies in an area of the picture.
    Region {
        n: u64,
        x: f64,
        y: f64,
        w: f64,
        h: f64,
    },
}

/// Checks a page's own result: `{"summary": text, "data": anything}`. `None` for any other shape or size.
///
/// # Security
/// The text comes from a page: it is only offered to the person, never acted on (OWASP LLM01).
fn page_result(raw: &str) -> Option<Value> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Offer {
        summary: String,
        #[serde(default)]
        data: Value,
    }
    let o: Offer = serde_json::from_str(raw).ok()?;
    let n = o.summary.trim().chars().count();
    let small = o.data.to_string().len() <= MAX_RESULT_BYTES;
    ((1..=MAX_SUMMARY_CHARS).contains(&n) && small)
        .then(|| json!({"summary": o.summary.trim(), "data": o.data}))
}

/// The host of an address as the browser writes it (lower case, no port).
fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or("", |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    authority.rsplit_once(':').map_or(authority, |(h, _)| h)
}

/// A point or area inside the picture.
fn inside(x: f64, y: f64, w: f64, h: f64) -> bool {
    let (vw, vh) = (f64::from(VIEW.0), f64::from(VIEW.1));
    [x, y, w, h].iter().all(|v| v.is_finite() && *v >= 0.0) && x + w <= vw && y + h <= vh
}

struct Picker<'a> {
    session: &'a mut BrowserSession,
    /// Hosts that the person allowed at a loopback address.
    local: &'a [String],
}

impl Picker<'_> {
    fn open(&mut self, url: &str) -> Result<()> {
        self.session.navigate(url)?;
        self.session
            .wait_rendered(Duration::from_millis(400), Duration::from_secs(6))
    }

    fn view(&mut self, n: u64) -> Result<Value> {
        let max = MAX_RESULT_BYTES + 2 * MAX_SUMMARY_CHARS;
        let v = self.session.call_fn(VIEW_FN, &json!({ "max": max }))?;
        let url = v["url"].as_str().unwrap_or("");
        // SECURITY: only a page of this computer may offer a result; any site could otherwise talk to the agent.
        let result = v["raw"]
            .as_str()
            .filter(|_| self.local.iter().any(|h| h == host_of(url)))
            .and_then(page_result);
        let image = self.session.capture("jpeg", None)?;
        Ok(
            json!({"type": "view", "n": n, "url": url, "title": v["title"], "image": image,
            "width": VIEW.0, "height": VIEW.1, "scrollY": v["y"], "pageHeight": v["height"], "result": result}),
        )
    }

    fn pick(&mut self, n: u64, x: f64, y: f64, w: f64, h: f64) -> Result<Value> {
        if !inside(x, y, w, h) {
            return Err(McpNxError::Invalid("outside the picture".into()));
        }
        let p = self
            .session
            .call_fn(PICK_FN, &json!({"x": x, "y": y, "w": w, "h": h}))?;
        if p.is_null() {
            return Err(McpNxError::Invalid("nothing there".into()));
        }
        let num = |k: &str| p[k].as_f64().unwrap_or(0.0);
        // The cut-out: the marked area, else the element with a little of what is around it, inside the view.
        let (x0, y0, x1, y1) = if w > 0.0 {
            (x, y, x + w, y + h)
        } else {
            (
                num("x") - 8.0,
                num("y") - 8.0,
                num("x") + num("w") + 8.0,
                num("y") + num("h") + 8.0,
            )
        };
        let (x0, y0) = (x0.max(0.0), y0.max(0.0));
        let (cw, ch) = (
            x1.min(f64::from(VIEW.0)) - x0,
            y1.min(f64::from(VIEW.1)) - y0,
        );
        let crop = if cw >= 1.0 && ch >= 1.0 {
            let scale = (MAX_CROP_SIDE / cw.max(ch)).min(1.0);
            let clip = json!({"x": x0 + num("sx"), "y": y0 + num("sy"), "width": cw, "height": ch, "scale": scale});
            self.session.capture("png", Some(clip))?
        } else {
            String::new()
        };
        Ok(
            json!({"type": "pick", "n": n, "url": p["url"], "title": p["title"], "selector": p["selector"],
            "tag": p["tag"], "role": p["role"], "name": p["name"], "text": p["text"], "html": p["html"],
            "rect": {"x": num("x"), "y": num("y"), "w": num("w"), "h": num("h")}, "crop": crop}),
        )
    }

    fn answer(&mut self, c: Command) -> (u64, Result<Value>) {
        match c {
            Command::View { n } => (n, self.view(n)),
            Command::Open { n, url } => (n, self.open(&url).and_then(|()| self.view(n))),
            Command::Scroll { n, dy } => {
                let dy = dy.clamp(-20_000, 20_000);
                let r = self.session.call_fn(SCROLL_FN, &json!({ "dy": dy }));
                (n, r.and_then(|_| self.view(n)))
            }
            Command::Point { n, x, y } => (n, self.pick(n, x, y, 0.0, 0.0)),
            Command::Region { n, x, y, w, h } if w >= 1.0 && h >= 1.0 => {
                (n, self.pick(n, x, y, w, h))
            }
            Command::Region { n, .. } => (n, Err(McpNxError::Invalid("empty area".into()))),
        }
    }
}

/// Opens `start` and answers commands until `input` ends. `local`: hosts pinned to a loopback address.
///
/// # Errors
/// The gate could not be set, the browser ended, or `output` closed. A page that does not load and a refused
/// address are answers (`error` with a fixed code), not errors.
///
/// # Security
/// The write gate goes on before the first page loads, so also the first page's scripts can only read (NIST AC-6).
pub fn serve(
    session: &mut BrowserSession,
    start: &str,
    local: &[String],
    mut input: impl BufRead,
    mut output: impl Write,
) -> Result<()> {
    session.enable_write_gate()?;
    session.set_downloads(None)?;
    session.set_view(VIEW.0, VIEW.1)?;
    let mut p = Picker { session, local };
    let mut next = Some(Command::Open {
        n: 0,
        url: start.to_string(),
    });
    loop {
        let (n, r) = match next.take() {
            Some(c) => p.answer(c),
            None => {
                let mut line = String::new();
                let read = input
                    .by_ref()
                    .take(MAX_COMMAND)
                    .read_line(&mut line)
                    .map_err(|_| McpNxError::Io("command pipe".into()))?;
                if read == 0 {
                    return Ok(());
                }
                // SECURITY: a line over the cap leaves its rest behind as the next command, so the session ends here.
                if !line.ends_with('\n') && read as u64 == MAX_COMMAND {
                    return Err(McpNxError::Limit("command too long".into()));
                }
                match serde_json::from_str(&line) {
                    Ok(c) => p.answer(c),
                    Err(_) => (0, Err(McpNxError::Invalid("command".into()))),
                }
            }
        };
        let v = match r {
            Ok(v) => v,
            Err(e @ McpNxError::Io(_)) => return Err(e),
            // SECURITY: fixed words only; the reasons of a site stay here (CWE-209).
            Err(McpNxError::Refused(_)) => {
                json!({"type": "error", "n": n, "code": "refused"})
            }
            Err(McpNxError::Limit(_)) => json!({"type": "error", "n": n, "code": "slow"}),
            Err(_) => json!({"type": "error", "n": n, "code": "nothing"}),
        };
        writeln!(output, "{v}")
            .and_then(|()| output.flush())
            .map_err(|_| McpNxError::Io("answer pipe".into()))?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CWE-20, CWE-400: only the one shape, and only up to the caps.
    #[test]
    fn a_page_result_has_one_shape_and_a_size() {
        let ok = page_result(r#"{"summary": " 3 rows chosen ", "data": [1, 2]}"#).unwrap();
        assert_eq!(ok, json!({"summary": "3 rows chosen", "data": [1, 2]}));
        assert!(page_result(r#"{"summary": "x"}"#).is_some());
        let long = json!({"summary": "x".repeat(MAX_SUMMARY_CHARS + 1)}).to_string();
        let big = json!({"summary": "x", "data": "y".repeat(MAX_RESULT_BYTES)}).to_string();
        for bad in [
            "",
            "[]",
            r#"{"summary": ""}"#,
            r#"{"summary": 1}"#,
            r#"{"data": 1}"#,
            r#"{"summary": "x", "run": "rm"}"#,
            &long,
            &big,
        ] {
            assert!(page_result(bad).is_none(), "{}", &bad[..bad.len().min(60)]);
        }
    }

    #[test]
    fn commands_and_places_are_checked() {
        let c = |s: &str| serde_json::from_str::<Command>(s);
        assert_eq!(
            c(r#"{"op":"scroll","n":2,"dy":-5}"#).unwrap(),
            Command::Scroll { n: 2, dy: -5 }
        );
        for bad in [
            r#"{"op":"click","n":1,"x":1,"y":1}"#,
            r#"{"op":"view"}"#,
            r#"{"op":"point","n":1,"x":"1","y":1}"#,
            r#"{"op":"point","n":1,"x":1,"y":1,"js":"x"}"#,
        ] {
            assert!(c(bad).is_err(), "{bad}");
        }
        assert!(inside(0.0, 0.0, 1280.0, 800.0) && inside(5.0, 5.0, 0.0, 0.0));
        for (x, y, w, h) in [
            (-1.0, 0.0, 0.0, 0.0),
            (f64::NAN, 0.0, 0.0, 0.0),
            (1200.0, 0.0, 100.0, 1.0),
        ] {
            assert!(!inside(x, y, w, h));
        }
    }

    #[test]
    fn hosts_of_addresses() {
        for (u, h) in [
            ("http://localhost:5173/a:b", "localhost"),
            ("https://a.test?x=//b", "a.test"),
            ("about:blank", ""),
        ] {
            assert_eq!(host_of(u), h);
        }
    }
}
