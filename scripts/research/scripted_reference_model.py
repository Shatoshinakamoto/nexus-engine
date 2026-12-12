"""File: scripts/research/scripted_reference_model.py

Purpose: a MOCK OpenAI-compatible model for plumbing tests only (NTI-40, docs/features/fast-anything.md). Its first and
only kind of answer writes a fixed reference file as src/lib.rs and says DONE, the way a good agent run would. Results
from it say nothing about model quality; they only show that the pieces hand work to each other correctly.

Inputs: argv REFERENCE_FILE PORT_FILE LOG_FILE [TARGET]. Serves POST /v1/chat/completions on 127.0.0.1 only (SECURITY: loopback
bind, never reachable from other machines, CWE-1327). Request bodies over 4 MiB are refused (CWE-400). The log keeps
only counts, a yes/no for "the user turn held fast-anything's TASK.md text" and its SHA-256, never the text itself.

Dependencies: the Python standard library only. Run with `python3 -I` (isolated mode, no user site or cwd imports).
"""
import hashlib
import http.server
import json
import sys

REF = open(sys.argv[1], encoding="utf-8").read()
PORT_FILE, LOG_FILE = sys.argv[2], sys.argv[3]
# NTI-44: optional 4th argument, the crate file the reference belongs in (src/lib.rs for Python/Node, src/port.rs for
# the C-ABI languages). Allow-listed so the scripted answer can never name another path (CWE-22).
TARGET = sys.argv[4] if len(sys.argv) > 4 else "src/lib.rs"
if TARGET not in ("src/lib.rs", "src/port.rs"):
    sys.exit("target must be src/lib.rs or src/port.rs")
SEEN = []


class Handler(http.server.BaseHTTPRequestHandler):
    """Answers chat completions with the scripted reference port."""

    def log_message(self, *args):  # keep stderr quiet; evidence goes to LOG_FILE
        pass

    def do_POST(self):
        if self.path != "/v1/chat/completions":
            self.send_error(404)
            return
        n = int(self.headers.get("content-length", "0"))
        # SECURITY: bound the body before reading it (CWE-400).
        if n < 0 or n > 4 << 20:
            self.send_error(413)
            return
        body = json.loads(self.rfile.read(n))
        user = next((m.get("content", "") for m in body.get("messages", []) if m.get("role") == "user"), "")
        SEEN.append({
            "n": len(SEEN) + 1,
            "model": body.get("model"),
            "user_chars": len(user),
            "has_task_md": "TASK" in user or TARGET in user,
            "user_sha256": hashlib.sha256(user.encode()).hexdigest(),
        })
        with open(LOG_FILE, "w", encoding="utf-8") as f:
            json.dump(SEEN, f, indent=1)
        answer = "FILE: " + TARGET + "\n```rust\n" + REF + "\n```\nDONE: wrote the Rust port of find_duplicates"
        out = json.dumps({
            "choices": [{"message": {"role": "assistant", "content": answer}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0},
        }).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


SRV = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(PORT_FILE, "w", encoding="utf-8") as f:
    f.write(str(SRV.server_address[1]))
SRV.serve_forever()
