#!/usr/bin/env python3
"""NTI-76 study: role-routing pickers scored on the held-out task set.

Purpose
    Scores the pickers declared in crates/nexus-catdb/tests/fixtures/nti76/DECLARED.md (before any held-out score)
    on a labelled task file ({"task", "division"} per line):
      L1  BM25 over each role's name, description, vibe and persona (stop words removed); top-5 1/rank vote
      L2  L1 + a division-description pass (division doc = label + member names/descriptions)
      L3  L1 with a "prior" on the short fields (full-text score + name/description/vibe score)
      M1  a local LLM picks one of the 18 division ids from a catalogue (label + member agent names)
      M2  L1 shortlists 3 divisions; the LLM picks among them (same catalogue prefix)
    The catalogue is the shared prompt prefix, and each request resumes the previous one's KV on nexus-runtime
    (nexus_linger_secs / nexus_resume), so only the task text is prefilled per request; answers are the same as cold.

Usage
    python3 -I scripts/research/nti76_llm_picker.py --roster ROSTER.json --divisions DIVISIONS.json \
        --tasks TASKS.jsonl --pickers L1,L2,L3[,M1,M2] [--endpoint http://127.0.0.1:PORT --model NAME] [--out OUT.json]

Inputs / trust boundaries
    The roster (nexus-roster-v1 from `nexus-catdb roles import --out`), divisions.json and the task file are local
    files read as data. Model answers are untrusted text: only an exact division id found in them is used.
Security
    Endpoint must be plain http on a loopback address (no proxy: urllib opener without ProxyHandler) - CWE-918.
    Responses are size-capped (1 MiB) and parsed as JSON only (CWE-400, CWE-502). Runs with -I (no site/user paths).
Dependencies
    Python standard library only.
"""
import argparse
import collections
import ipaddress
import json
import math
import re
import sys
import time
import urllib.parse
import urllib.request

STOP = set(
    "a an the and or of to for in on with my our we i you is are be it this that how what can me us at by from as do "
    "does need help want please into about your their".split()
)
MAX_RESPONSE = 1 << 20


def tok(s):
    """Lower-case alphanumeric tokens, stop words and 1-char tokens removed."""
    return [w for w in re.findall(r"[a-z0-9]+", s.lower()) if w not in STOP and len(w) > 1]


class BM25:
    """Plain Okapi BM25 (k1 1.2, b 0.75) over token lists."""

    def __init__(self, docs, k1=1.2, b=0.75):
        self.d = [collections.Counter(x) for x in docs]
        self.l = [len(x) for x in docs]
        self.avg = sum(self.l) / max(1, len(self.l))
        df = collections.Counter()
        for x in docs:
            df.update(set(x))
        n = len(docs)
        self.idf = {w: math.log(1 + (n - c + 0.5) / (c + 0.5)) for w, c in df.items()}
        self.k1, self.b = k1, b

    def score(self, q):
        out = []
        for c, ln in zip(self.d, self.l):
            sc = 0.0
            for w in set(q):
                f = c.get(w, 0)
                if f:
                    sc += self.idf[w] * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * ln / self.avg))
            out.append(sc)
        return out


def loopback_url(u):
    """Returns the base URL if it is plain http on a loopback address, else exits (CWE-918)."""
    p = urllib.parse.urlparse(u)
    host = p.hostname or ""
    try:
        ok = p.scheme == "http" and (host == "localhost" or ipaddress.ip_address(host).is_loopback)
    except ValueError:
        ok = False
    if not ok:
        sys.exit("endpoint must be http on a loopback address")
    return u.rstrip("/")


class Lexical:
    def __init__(self, roster, divisions):
        self.p = roster["profiles"]
        self.full = BM25([tok(" ".join([x["name"], x["description"], x["vibe"], x["persona"]])) for x in self.p])
        self.short = BM25([tok(" ".join([x["name"], x["description"], x["vibe"]])) for x in self.p])
        self.dl = sorted(divisions)
        self.ddoc = BM25(
            [
                tok(divisions[d]["label"] + " " + " ".join(x["name"] + " " + x["description"] for x in self.p if x["division"] == d))
                for d in self.dl
            ]
        )

    def vote(self, scores, k=5):
        idx = sorted(range(len(self.p)), key=lambda i: -scores[i])[:k]
        v = collections.defaultdict(float)
        for r, i in enumerate(idx):
            if scores[i] > 0:
                v[self.p[i]["division"]] += 1 / (r + 1)
        return v

    @staticmethod
    def norm(v):
        m = max(v.values()) if v else 0
        return {k: x / m for k, x in v.items()} if m > 0 else {}

    @staticmethod
    def ranked(v):
        return [k for k, _ in sorted(v.items(), key=lambda kv: -kv[1])]

    def l1(self, q):
        return self.vote(self.full.score(q))

    def l2(self, q):
        a = self.norm(self.l1(q))
        b = self.norm(dict(zip(self.dl, self.ddoc.score(q))))
        return {d: a.get(d, 0) + 0.5 * b.get(d, 0) for d in set(a) | set(b)}

    def l3(self, q):
        a, b = self.full.score(q), self.short.score(q)
        ma, mb = (max(a) or 1), (max(b) or 1)
        return self.vote([x / ma + y / mb for x, y in zip(a, b)])


class Llm:
    """Asks a loopback OpenAI-compatible endpoint, chaining nexus_resume so the catalogue prefix is prefilled once."""

    def __init__(self, base, model, roster, divisions):
        self.base, self.model = base, model
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        lines = []
        for d in sorted(divisions):
            names = sorted(x["name"] for x in roster["profiles"] if x["division"] == d)
            lines.append(f"- {d} ({divisions[d]['label']}): {', '.join(names)}")
        self.ids = sorted(divisions)
        self.system = (
            "You route a person's task to the one team (division) of specialist agents that should handle it. "
            "Reply with the division id only, exactly as written in the list, and nothing else."
        )
        self.catalogue = "Divisions and their agents:\n" + "\n".join(lines) + "\n\n"
        self.resume = None
        self.seconds = 0.0
        self.calls = 0

    def ask(self, task, options=None):
        opts = options or self.ids
        user = self.catalogue + f"Task: {task}\nAnswer with one of: {', '.join(opts)}\nDivision id:"
        body = {
            "model": self.model,
            "temperature": 0,
            "max_tokens": 12,
            "messages": [{"role": "system", "content": self.system}, {"role": "user", "content": user}],
            "nexus_linger_secs": 600,
        }
        if self.resume:
            body["nexus_resume"] = self.resume
        req = urllib.request.Request(
            self.base + "/v1/chat/completions", data=json.dumps(body).encode(), headers={"content-type": "application/json"}
        )
        t0 = time.time()
        with self.opener.open(req, timeout=600) as r:
            raw = r.read(MAX_RESPONSE + 1)
        self.seconds += time.time() - t0
        self.calls += 1
        if len(raw) > MAX_RESPONSE:
            raise RuntimeError("response too large")
        v = json.loads(raw)
        lid = (v.get("nexus_linger") or {}).get("id")
        self.resume = lid if isinstance(lid, str) and re.fullmatch(r"[0-9a-f]{32}", lid) else None
        text = ((v.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
        low = text.lower()
        # Longest id first, so "paid-media" is not read as "media"-anything and "game-development" wins over others.
        hits = [(low.find(d), d) for d in sorted(opts, key=len, reverse=True) if d in low]
        return (min(hits)[1] if hits else ""), text[:80]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--roster", required=True)
    ap.add_argument("--divisions", required=True)
    ap.add_argument("--tasks", required=True)
    ap.add_argument("--pickers", default="L1,L2,L3")
    ap.add_argument("--endpoint")
    ap.add_argument("--model")
    ap.add_argument("--out")
    a = ap.parse_args()
    roster = json.load(open(a.roster, encoding="utf-8"))
    divisions = json.load(open(a.divisions, encoding="utf-8"))["divisions"]
    tasks = [json.loads(x) for x in open(a.tasks, encoding="utf-8") if x.strip()]
    lex = Lexical(roster, divisions)
    pickers = a.pickers.split(",")
    llm = None
    if any(p.startswith("M") for p in pickers):
        if not (a.endpoint and a.model):
            sys.exit("M pickers need --endpoint and --model")
        llm = Llm(loopback_url(a.endpoint), a.model, roster, divisions)
    res = {"tasks": a.tasks, "n": len(tasks), "model": a.model, "pickers": {}}
    for name in pickers:
        correct, rows = 0, []
        for t in tasks:
            q = tok(t["task"])
            raw = ""
            if name == "L1":
                pick = (lex.ranked(lex.l1(q)) or [""])[0]
            elif name == "L2":
                pick = (lex.ranked(lex.l2(q)) or [""])[0]
            elif name == "L3":
                pick = (lex.ranked(lex.l3(q)) or [""])[0]
            elif name == "M1":
                pick, raw = llm.ask(t["task"])
            elif name == "M2":
                short = lex.ranked(lex.l1(q))[:3]
                if len(short) < 2:
                    pick = (short or [""])[0]
                else:
                    pick, raw = llm.ask(t["task"], short)
                    if not pick:
                        pick = short[0]
            else:
                sys.exit(f"unknown picker {name}")
            ok = pick == t["division"]
            correct += ok
            rows.append({"task": t["task"], "want": t["division"], "got": pick, "ok": ok, "raw": raw})
            print(f"{name}\t{len(rows)}/{len(tasks)}\t{'ok ' if ok else 'MISS'}\t{t['division']}\t{pick}", file=sys.stderr, flush=True)
        res["pickers"][name] = {"correct": correct, "accuracy": round(correct / len(tasks), 4), "rows": rows}
        print(f"{name}\t{correct}/{len(tasks)}\t{correct / len(tasks):.3f}", flush=True)
    if llm:
        res["llm_seconds"] = round(llm.seconds, 1)
        res["llm_calls"] = llm.calls
    if a.out:
        with open(a.out, "x", encoding="utf-8") as f:
            json.dump(res, f, indent=1)


if __name__ == "__main__":
    main()
