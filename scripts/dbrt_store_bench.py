#!/usr/bin/env python3
"""Benchmark database engines as the storage and retrieval layer of a `.dbrt` category database.

Purpose
    Answers one question with measurements instead of opinion: which database engine should hold the
    categorized passages, postings and vectors that a `.dbrt` / nexus-catdb model reads for each prompt?
    It also measures the core `.dbrt` idea itself: does routing a prompt to its predicted categories
    (and reading only those partitions) keep quality while cutting the work and memory a query touches?
    Design and results: docs/research/dbrt-store-benchmark.md. Plan: docs/roadmap/DBRT-ARCHITECTURE-PLAN.md.

How it works
    1. `prepare`: reads the 20 Newsgroups "by-date" archive (SHA-256 pinned), splits training posts into
       ~120-word passages labelled with a 3-level category path, builds LSA vectors (TF-IDF + truncated SVD,
       128-d), a naive-Bayes category router, and two query sets:
         * known-item: a noisy 16-word window of a stored passage; the passage itself is the answer;
         * topical: the first 160 words of an unseen test post; passages of the same leaf are relevant.
    2. `engine NAME`: in a fresh process, builds that engine's store, then re-opens it in another fresh
       process and runs every query set in each mode (full search, routed top-1, routed top-2), measuring
       latency, process memory, disk and quality. Each engine runs alone so memory numbers do not mix.
    3. `report`: merges the JSON results into one Markdown table.

Inputs and trust boundaries
    * The archive is untrusted input: its SHA-256 is checked before use (fail closed), tar members are read
      as regular files only with size and count caps (CWE-22, CWE-59, CWE-400). Text never reaches a shell.
    * All SQL is parameterized; the only identifiers formatted into SQL are fixed table names chosen here,
      validated against an allow-list pattern (CWE-89).
    * Stores and results are written under a caller-chosen work directory with mode 0700 (AC-3).
    * PostgreSQL runs as the unprivileged `postgres` OS user on a Unix socket only (listen_addresses='')
      in a throw-away cluster under the work directory (least privilege, SC-7, CIS PostgreSQL 3.x/6.x).

Security controls: CWE-20 input checks, CWE-89 parameterized SQL, CWE-400 bounded reads, NIST SI-7 integrity pin,
NIST AU-3 every run writes a self-describing JSON result. No network access except optional DuckDB extension
install (from the DuckDB extension repository, signed by DuckDB) and the pinned dataset download.

Dependencies (benchmark only, never shipped): numpy, scipy, scikit-learn (LSA + router), duckdb, rocksdict,
lmdb, lancedb, pyarrow, tantivy, sqlite-vec, psycopg, psutil; PostgreSQL 16 + pgvector from the OS. Versions are
recorded into every result file.
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import json
import math
import os
import pwd
import random
import re
import resource
import shutil
import statistics
import struct
import subprocess
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

DATA_URL = "http://qwone.com/~jason/20Newsgroups/20news-bydate.tar.gz"
# SECURITY: integrity pin, fail closed on mismatch (NIST SI-7). Same pin as arena-nexus-engine dbrt/data.py.
DATA_SHA256 = "8f1b2514ca22a5ade8fbb9cfa5727df95fa587f4c87b786e15c759fa66d95610"
MAX_ARCHIVE_BYTES = 64 << 20
MAX_MEMBER_BYTES = 2 << 20
MAX_MEMBERS = 40_000

PASSAGE_WORDS = 120
KNOWN_ITEM_QUERIES = 400
TOPICAL_QUERIES = 400
TOP_K = 10
DIM = 128
SEED = 20261208

# Same 6 > 11 > 20 taxonomy as CatDB / dbrt (arena-nexus-engine dbrt/data.py).
TAXONOMY = {
    "computers": {"hardware": {"pc-hardware": "comp.sys.ibm.pc.hardware", "mac-hardware": "comp.sys.mac.hardware"},
                  "software": {"graphics": "comp.graphics", "ms-windows": "comp.os.ms-windows.misc",
                               "x-window": "comp.windows.x"}},
    "recreation": {"vehicles": {"autos": "rec.autos", "motorcycles": "rec.motorcycles"},
                   "sport": {"baseball": "rec.sport.baseball", "hockey": "rec.sport.hockey"}},
    "science": {"engineering": {"cryptography": "sci.crypt", "electronics": "sci.electronics"},
                "natural": {"medicine": "sci.med", "space": "sci.space"}},
    "religion": {"belief": {"atheism": "alt.atheism", "christianity": "soc.religion.christian",
                            "religion-misc": "talk.religion.misc"}},
    "politics": {"debate": {"guns": "talk.politics.guns", "mideast": "talk.politics.mideast",
                            "politics-misc": "talk.politics.misc"}},
    "marketplace": {"classifieds": {"for-sale": "misc.forsale"}},
}
LEAVES = [f"{c}/{s}/{l}" for c, subs in TAXONOMY.items() for s, ls in subs.items() for l in ls]
GROUP_TO_LEAF = {g: f"{c}/{s}/{l}" for c, subs in TAXONOMY.items() for s, ls in subs.items() for l, g in ls.items()}

WORD_RE = re.compile(r"[a-z][a-z0-9']{1,30}")
STOP = set("""the a an and or of to in is it that for on with as was be this are by not but have at from they you he
i we his her she their them there what which who all would can will if one so no do about more my me any been has
had were out up said its than then also just like some our your into how when could only other these those such
very may should does did get got well even much many most""".split())
SAFE_IDENT = re.compile(r"^[a-z_][a-z0-9_]{0,40}$")


def ident(name: str) -> str:
    """Return a fixed SQL identifier after an allow-list check.

    Security: identifiers cannot be bound as parameters, so every one formatted into SQL comes from this
    script's constants and must match SAFE_IDENT (CWE-89).
    """
    if not SAFE_IDENT.match(name):
        raise ValueError("unsafe identifier")
    return name


def tokens(text: str) -> list[str]:
    """Lowercase word tokens without stop words; the same tokenizer feeds every engine that we score ourselves."""
    return [w for w in WORD_RE.findall(text.lower()) if w not in STOP]


# --------------------------------------------------------------------------------------------- data preparation

def fetch(cache: Path) -> Path:
    """Download the archive once (bounded), verify SHA-256, and return its path. Raises ValueError on mismatch."""
    cache.mkdir(parents=True, exist_ok=True, mode=0o700)
    dest = cache / "20news-bydate.tar.gz"
    if not dest.exists():
        tmp = dest.with_suffix(".part")
        total = 0
        with urllib.request.urlopen(DATA_URL, timeout=60) as resp, tmp.open("wb") as out:  # noqa: S310 pinned hash
            while chunk := resp.read(1 << 20):
                total += len(chunk)
                if total > MAX_ARCHIVE_BYTES:  # SECURITY: bounded download (CWE-400)
                    raise ValueError("archive larger than expected")
                out.write(chunk)
        tmp.replace(dest)
    if hashlib.sha256(dest.read_bytes()).hexdigest() != DATA_SHA256:  # SECURITY: fail closed (SI-7)
        raise ValueError("20news archive hash mismatch")
    return dest


def clean_post(raw: str) -> str:
    """Drop the mail header block and quoted lines, keeping the author's own words."""
    body = raw.split("\n\n", 1)[1] if "\n\n" in raw else raw
    return "\n".join(l for l in body.splitlines() if not l.lstrip().startswith((">", "|")))


def load_posts(archive: Path) -> dict[str, list[tuple[str, str]]]:
    """Read (leaf, text) for train and test straight from the verified tarball (no extraction to disk)."""
    out: dict[str, list[tuple[str, str]]] = {"train": [], "test": []}
    with tarfile.open(archive, "r:gz") as tar:
        for n, m in enumerate(tar):
            if n > MAX_MEMBERS:
                raise ValueError("too many archive members")
            # SECURITY: regular files only, bounded size; nothing is written to disk (CWE-22, CWE-59, CWE-400).
            if not m.isfile() or m.size > MAX_MEMBER_BYTES:
                continue
            parts = m.name.split("/")
            if len(parts) != 3:
                continue
            split = "train" if parts[0].endswith("train") else "test"
            leaf = GROUP_TO_LEAF.get(parts[1])
            f = tar.extractfile(m)
            if leaf is None or f is None:
                continue
            out[split].append((leaf, clean_post(f.read().decode("latin-1"))))
    return out


def prepare(work: Path, archive: Path, scale: int = 1) -> None:
    """Build passages, LSA vectors, the category router and the query sets; save them under work/data."""
    import numpy as np
    from sklearn.decomposition import TruncatedSVD
    from sklearn.feature_extraction.text import TfidfVectorizer

    rng = random.Random(SEED)
    posts = load_posts(archive)
    passages: list[dict] = []
    for leaf, text in posts["train"]:
        words = text.split()
        for i in range(0, len(words), PASSAGE_WORDS):
            chunk = words[i:i + PASSAGE_WORDS]
            if len(tokens(" ".join(chunk))) >= 12:
                passages.append({"id": len(passages), "leaf": leaf, "text": " ".join(chunk)})
    base_n = len(passages)
    for copy in range(1, scale):
        # Scale-out copies: each copy drops a random 30% of words, giving near-duplicate distractors. Only the
        # cost columns (latency, RAM, disk, build) are meaningful at scale; quality is measured at scale 1.
        for p in passages[:base_n]:
            w = [x for x in p["text"].split() if rng.random() > 0.3]
            passages.append({"id": len(passages), "leaf": p["leaf"], "text": " ".join(w)})
    texts = [p["text"] for p in passages]
    vec = TfidfVectorizer(tokenizer=tokens, lowercase=False, token_pattern=None, min_df=2, sublinear_tf=True,
                          dtype=np.float32)
    X = vec.fit_transform(texts)
    svd = TruncatedSVD(n_components=DIM, random_state=SEED, algorithm="randomized", n_iter=5)
    E = svd.fit_transform(X).astype(np.float32)
    E /= np.maximum(np.linalg.norm(E, axis=1, keepdims=True), 1e-9)

    def embed(qs: list[str]):
        Q = svd.transform(vec.transform(qs)).astype(np.float32)
        return Q / np.maximum(np.linalg.norm(Q, axis=1, keepdims=True), 1e-9)

    # Multinomial naive Bayes router over passage token counts: the nexus-catdb routing method (count experts).
    vocab: dict[str, int] = {}
    counts = np.zeros((len(LEAVES), 0), dtype=np.float64)
    rows: list[dict[int, int]] = [dict() for _ in LEAVES]
    for p in passages:
        r = rows[LEAVES.index(p["leaf"])]
        for t in tokens(p["text"]):
            j = vocab.setdefault(t, len(vocab))
            r[j] = r.get(j, 0) + 1
    counts = np.zeros((len(LEAVES), len(vocab)), dtype=np.float32)
    for i, r in enumerate(rows):
        for j, c in r.items():
            counts[i, j] = c
    logp = np.log((counts + 0.1) / (counts.sum(1, keepdims=True) + 0.1 * len(vocab))).astype(np.float32)
    prior = np.log(np.bincount([LEAVES.index(p["leaf"]) for p in passages], minlength=len(LEAVES)) / len(passages))

    # Known-item queries: a 16-token window of a stored passage, 25% of tokens dropped and order shuffled.
    known = []
    for p in rng.sample(passages, KNOWN_ITEM_QUERIES):
        toks = tokens(p["text"])
        s = rng.randrange(0, max(1, len(toks) - 16))
        win = [t for t in toks[s:s + 16] if rng.random() > 0.25] or toks[:4]
        rng.shuffle(win)
        known.append({"q": " ".join(win), "target": p["id"], "leaf": p["leaf"]})
    # Topical queries: first 160 words of unseen test posts; relevance = same leaf category.
    test = [t for t in posts["test"] if len(tokens(t[1])) >= 20]
    topical = [{"q": " ".join(t[1].split()[:160]), "leaf": t[0]} for t in rng.sample(test, TOPICAL_QUERIES)]

    def route(qs: list[str]) -> list[tuple[list[str], float]]:
        """Top-2 leaves plus a per-token log-score margin (top1 - top2) / tokens as the router's confidence."""
        out = []
        for q in qs:
            idx = [vocab[t] for t in tokens(q) if t in vocab]
            score = prior + (logp[:, idx].sum(1) if idx else 0)
            order = np.argsort(-score)
            margin = float(score[order[0]] - score[order[1]]) / max(1, len(idx))
            out.append(([LEAVES[i] for i in order[:2]], margin))
        return out

    for qs in (known, topical):
        for q, (r, m), v in zip(qs, route([x["q"] for x in qs]), embed([x["q"] for x in qs])):
            q["route"], q["margin"] = r, m
            q["vec"] = v.tolist()
    # Gate threshold from a SEPARATE calibration set (other test posts, never scored): the smallest margin at
    # which the router's top-1 is right >= 95% of the time. Queries below it search everything instead.
    calib_src = rng.sample([t for t in test if " ".join(t[1].split()[:160]) not in {x["q"] for x in topical}], 400)
    calib = [(t[0], r, m) for t, (r, m) in zip(calib_src, route([" ".join(t[1].split()[:160]) for t in calib_src]))]
    calib.sort(key=lambda c: -c[2])
    gate, right = float("inf"), 0
    for i, (leaf, r, m) in enumerate(calib, 1):
        right += r[0] == leaf
        if right / i >= 0.95:
            gate = m
    data = work / "data"
    data.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (data / "passages.jsonl").open("w") as f:
        for p in passages:
            f.write(json.dumps(p) + "\n")
    np.save(data / "vectors.npy", E)
    (data / "queries.json").write_text(json.dumps({"known": known, "topical": topical}))
    route_acc = {
        "known_top1": sum(q["route"][0] == q["leaf"] for q in known) / len(known),
        "known_top2": sum(q["leaf"] in q["route"] for q in known) / len(known),
        "topical_top1": sum(q["route"][0] == q["leaf"] for q in topical) / len(topical),
        "topical_top2": sum(q["leaf"] in q["route"] for q in topical) / len(topical),
    }
    (data / "gate.json").write_text(json.dumps({"margin": gate}))
    route_acc["gate_margin"] = gate
    route_acc["known_gated_share"] = sum(q["margin"] >= gate for q in known) / len(known)
    route_acc["topical_gated_share"] = sum(q["margin"] >= gate for q in topical) / len(topical)
    (data / "meta.json").write_text(json.dumps({
        "passages": len(passages), "train_posts": len(posts["train"]), "test_posts": len(posts["test"]),
        "vocab": len(vocab), "dim": DIM, "scale": scale, "router_accuracy": route_acc,
        "leaf_sizes": {l: sum(p["leaf"] == l for p in passages) for l in LEAVES}}, indent=1))
    print(json.dumps({"passages": len(passages), "router_accuracy": route_acc}))


# -------------------------------------------------------------------------------------------- shared BM25 scorer

class Bm25Postings:
    """BM25 over postings fetched from any key-value store (RocksDB, LMDB) or from mmap'd arrays.

    Postings are stored per (partition, term) as packed little-endian (doc_id u32, tf u16). Scoring is the same
    numpy code for every store, so the difference between stores is the cost of the reads.
    """
    K1, B = 1.2, 0.75

    @staticmethod
    def build(passages, put) -> dict:
        """Group postings per partition and hand each packed list to `put(key, bytes)`; return the stats."""
        import numpy as np
        post: dict[tuple[str, str], list[tuple[int, int]]] = {}
        lens = np.zeros(len(passages), dtype=np.float32)
        df: dict[str, int] = {}
        for p in passages:
            toks = tokens(p["text"])
            lens[p["id"]] = len(toks)
            tf: dict[str, int] = {}
            for t in toks:
                tf[t] = tf.get(t, 0) + 1
            for t, c in tf.items():
                df[t] = df.get(t, 0) + 1
                for part in ("*", p["leaf"]):
                    post.setdefault((part, t), []).append((p["id"], min(c, 65535)))
        for (part, t), lst in post.items():
            put(f"{part}\x00{t}".encode(), b"".join(struct.pack("<IH", d, c) for d, c in lst))
        return {"n": len(passages), "avgdl": float(lens.mean()), "df": df, "lens": lens}

    def __init__(self, get, stats):
        import numpy as np
        self.np, self.get, self.n, self.avgdl = np, get, stats["n"], stats["avgdl"]
        self.df, self.lens = stats["df"], stats["lens"]
        self.dt = np.dtype([("d", "<u4"), ("c", "<u2")])

    def search(self, q: str, k: int, parts: list[str] | None):
        """Score the query against the postings of the given partitions ("*" = everything)."""
        np = self.np
        ids_all, sc_all = [], []
        for part in parts or ["*"]:
            for t in set(tokens(q)):
                raw = self.get(f"{part}\x00{t}".encode())
                if not raw:
                    continue
                arr = np.frombuffer(raw, dtype=self.dt)
                idf = math.log(1 + (self.n - self.df[t] + 0.5) / (self.df[t] + 0.5))
                c = arr["c"].astype(np.float32)
                dl = self.lens[arr["d"]]
                ids_all.append(arr["d"])
                sc_all.append(idf * c * (self.K1 + 1) / (c + self.K1 * (1 - self.B + self.B * dl / self.avgdl)))
        if not ids_all:
            return []
        ids = np.concatenate(ids_all)
        sc = np.concatenate(sc_all)
        uniq, inv = np.unique(ids, return_inverse=True)
        tot = np.bincount(inv, weights=sc)
        top = np.argsort(-tot)[:k]
        return uniq[top].tolist()


# ------------------------------------------------------------------------------------------------------ engines
# Each engine implements build(work, passages, vectors) and open(work) -> searcher with
# text(q, k, parts) and vec(v, k, parts). `parts` is None (search all) or a list of leaf categories (routed).

class SqliteFts5:
    """SQLite FTS5 (BM25) in one file, category as an UNINDEXED column filtered at query time."""
    name, kinds = "sqlite-fts5", ("text",)

    def build(self, d, P, V):
        import sqlite3
        c = sqlite3.connect(d / "store.db")
        c.execute("PRAGMA journal_mode=OFF")
        c.execute("CREATE VIRTUAL TABLE p USING fts5(body, leaf UNINDEXED, tokenize='unicode61')")
        c.executemany("INSERT INTO p(rowid, body, leaf) VALUES (?,?,?)",
                      [(x["id"], " ".join(tokens(x["text"])), x["leaf"]) for x in P])
        c.execute("INSERT INTO p(p) VALUES ('optimize')")
        c.commit()
        c.close()

    def open(self, d):
        import sqlite3
        c = sqlite3.connect(f"file:{d / 'store.db'}?mode=ro", uri=True)

        def text(q, k, parts):
            m = " OR ".join(f'"{t}"' for t in set(tokens(q)))  # SECURITY: tokens are [a-z0-9'] only, quoted
            if not m:
                return []
            m = m.replace("'", "")
            if parts:
                qs = ",".join("?" * len(parts))
                sql = f"SELECT rowid FROM p WHERE p MATCH ? AND leaf IN ({qs}) ORDER BY bm25(p) LIMIT ?"
                return [r[0] for r in c.execute(sql, (m, *parts, k))]
            return [r[0] for r in c.execute("SELECT rowid FROM p WHERE p MATCH ? ORDER BY bm25(p) LIMIT ?", (m, k))]
        return text, None


class SqlitePartitioned(SqliteFts5):
    """Ledger-SQLite style: one SQLite FTS5 file per leaf category; routed queries open only those files.

    This is the owner's ledger-sqlite idea (split tables/files that can be pruned, archived and attached on
    demand) applied to categories instead of age tiers.
    """
    name = "sqlite-fts5-partitioned"

    def build(self, d, P, V):
        import sqlite3
        for i, leaf in enumerate(LEAVES):
            c = sqlite3.connect(d / f"part{i:02d}.db")
            c.execute("PRAGMA journal_mode=OFF")
            c.execute("CREATE VIRTUAL TABLE p USING fts5(body, tokenize='unicode61')")
            c.executemany("INSERT INTO p(rowid, body) VALUES (?,?)",
                          [(x["id"], " ".join(tokens(x["text"]))) for x in P if x["leaf"] == leaf])
            c.execute("INSERT INTO p(p) VALUES ('optimize')")
            c.commit()
            c.close()

    def open(self, d):
        import sqlite3
        conns: dict[str, sqlite3.Connection] = {}

        def conn(leaf):
            # Lazily opened: a routed query never touches the files of other categories (cold-start benefit).
            if leaf not in conns:
                conns[leaf] = sqlite3.connect(f"file:{d / f'part{LEAVES.index(leaf):02d}.db'}?mode=ro", uri=True)
            return conns[leaf]

        def text(q, k, parts):
            m = " OR ".join(f'"{t}"' for t in set(tokens(q))).replace("'", "")
            if not m:
                return []
            hits = []
            for leaf in parts or LEAVES:
                hits += conn(leaf).execute("SELECT rowid, bm25(p) FROM p WHERE p MATCH ? ORDER BY bm25(p) LIMIT ?",
                                           (m, k)).fetchall()
            # bm25() values are per-file statistics; merging across files is approximate (documented limitation).
            return [h[0] for h in sorted(hits, key=lambda h: h[1])[:k]]
        return text, None


class SqliteVec:
    """sqlite-vec `vec0` virtual table, cosine KNN, leaf as a partition key (exact brute-force scan)."""
    name, kinds = "sqlite-vec", ("vec",)

    def build(self, d, P, V):
        import sqlite3
        import sqlite_vec
        c = sqlite3.connect(d / "store.db")
        c.enable_load_extension(True)
        sqlite_vec.load(c)
        c.enable_load_extension(False)  # SECURITY: no further extension loading (CWE-829)
        c.execute(f"CREATE VIRTUAL TABLE v USING vec0(leaf TEXT partition key, e float[{DIM}] distance_metric=cosine)")
        c.executemany("INSERT INTO v(rowid, leaf, e) VALUES (?,?,?)",
                      [(x["id"], x["leaf"], V[x["id"]].tobytes()) for x in P])
        c.commit()
        c.close()

    def open(self, d):
        import sqlite3
        import numpy as np
        import sqlite_vec
        c = sqlite3.connect(f"file:{d / 'store.db'}?mode=ro", uri=True)
        c.enable_load_extension(True)
        sqlite_vec.load(c)
        c.enable_load_extension(False)

        def vec(v, k, parts):
            b = np.asarray(v, dtype=np.float32).tobytes()
            if not parts:
                return [r[0] for r in c.execute("SELECT rowid FROM v WHERE e MATCH ? AND k = ? ORDER BY distance",
                                                (b, k))]
            hits = []
            for leaf in parts:
                hits += c.execute("SELECT rowid, distance FROM v WHERE e MATCH ? AND k = ? AND leaf = ? "
                                  "ORDER BY distance", (b, k, leaf)).fetchall()
            return [h[0] for h in sorted(hits, key=lambda h: h[1])[:k]]
        return None, vec


class DuckDb:
    """DuckDB: `fts` extension (BM25 via match_bm25) and exact cosine over a FLOAT[128] column."""
    name, kinds = "duckdb", ("text", "vec")

    def build(self, d, P, V):
        import duckdb
        c = duckdb.connect(str(d / "store.duckdb"))
        c.execute("INSTALL fts; LOAD fts")
        c.execute(f"CREATE TABLE p (id INTEGER PRIMARY KEY, leaf VARCHAR, body VARCHAR, e FLOAT[{DIM}])")
        c.executemany("INSERT INTO p VALUES (?,?,?,?)",
                      [(x["id"], x["leaf"], " ".join(tokens(x["text"])), V[x["id"]].tolist()) for x in P])
        c.execute("PRAGMA create_fts_index('p', 'id', 'body', stemmer='none', stopwords='none', lower=0)")
        c.close()

    def open(self, d):
        import duckdb
        c = duckdb.connect(str(d / "store.duckdb"), read_only=True)
        c.execute("LOAD fts")

        def text(q, k, parts):
            qq = " ".join(set(tokens(q)))
            if parts:
                qs = ",".join("?" * len(parts))
                sql = (f"SELECT id FROM (SELECT id, leaf, fts_main_p.match_bm25(id, ?) AS s FROM p) "
                       f"WHERE s IS NOT NULL AND leaf IN ({qs}) ORDER BY s DESC LIMIT ?")
                return [r[0] for r in c.execute(sql, (qq, *parts, k)).fetchall()]
            return [r[0] for r in c.execute("SELECT id FROM (SELECT id, fts_main_p.match_bm25(id, ?) AS s FROM p) "
                                            "WHERE s IS NOT NULL ORDER BY s DESC LIMIT ?", (qq, k)).fetchall()]

        def vec(v, k, parts):
            if parts:
                qs = ",".join("?" * len(parts))
                sql = (f"SELECT id FROM p WHERE leaf IN ({qs}) "
                       f"ORDER BY array_cosine_distance(e, ?::FLOAT[{DIM}]) LIMIT ?")
                return [r[0] for r in c.execute(sql, (*parts, v, k)).fetchall()]
            return [r[0] for r in c.execute(f"SELECT id FROM p ORDER BY array_cosine_distance(e, ?::FLOAT[{DIM}]) "
                                            "LIMIT ?", (v, k)).fetchall()]
        return text, vec


class KvPostings:
    """Shared base: BM25 postings in a key-value store + vectors stored per partition as one blob."""
    kinds = ("text", "vec")

    def _vec_blobs(self, P, V, put):
        import numpy as np
        for part in ["*", *LEAVES]:
            ids = np.array([x["id"] for x in P if part == "*" or x["leaf"] == part], dtype=np.uint32)
            put(f"v\x00{part}".encode(), ids.tobytes() + V[ids].tobytes())

    def _searchers(self, d, get):
        import numpy as np
        import pickle  # noqa: S403 - only reads the stats file this script wrote into its own 0700 work dir
        with (d / "stats.pkl").open("rb") as f:
            stats = pickle.load(f)  # noqa: S301 - trusted, self-written benchmark artifact (never user input)
        bm = Bm25Postings(get, stats)

        def vec(v, k, parts):
            q = np.asarray(v, dtype=np.float32)
            ids_all, sc_all = [], []
            for part in parts or ["*"]:
                raw = get(f"v\x00{part}".encode())
                n = len(raw) // (4 + 4 * DIM)
                ids = np.frombuffer(raw, dtype=np.uint32, count=n)
                M = np.frombuffer(raw, dtype=np.float32, offset=4 * n).reshape(n, DIM)
                ids_all.append(ids)
                sc_all.append(M @ q)
            ids, sc = np.concatenate(ids_all), np.concatenate(sc_all)
            top = np.argpartition(-sc, min(k, len(sc) - 1))[:k]
            return ids[top[np.argsort(-sc[top])]].tolist()
        return (lambda q, k, parts: bm.search(q, k, parts)), vec

    def _save_stats(self, d, stats):
        import pickle  # noqa: S403
        with (d / "stats.pkl").open("wb") as f:
            pickle.dump(stats, f)


class RocksDb(KvPostings):
    """RocksDB (LSM tree) via rocksdict: postings and vector blocks as values, read-only open for queries."""
    name = "rocksdb"

    def build(self, d, P, V):
        from rocksdict import Options, Rdict
        db = Rdict(str(d / "rocks"), Options(raw_mode=True))
        stats = Bm25Postings.build(P, db.put)
        self._vec_blobs(P, V, db.put)
        db.flush()
        db.compact_range(None, None)
        db.close()
        self._save_stats(d, stats)

    def open(self, d):
        from rocksdict import AccessType, Options, Rdict
        db = Rdict(str(d / "rocks"), Options(raw_mode=True), access_type=AccessType.read_only())
        return self._searchers(d, lambda key: db.get(key))


class Lmdb(KvPostings):
    """LMDB (copy-on-write B+tree over mmap): zero-copy reads inside one read transaction."""
    name = "lmdb"

    def build(self, d, P, V):
        import lmdb
        env = lmdb.open(str(d / "lmdb"), map_size=4 << 30, subdir=True)
        with env.begin(write=True) as txn:
            stats = Bm25Postings.build(P, txn.put)
            self._vec_blobs(P, V, txn.put)
        env.close()
        self._save_stats(d, stats)

    def open(self, d):
        import lmdb
        env = lmdb.open(str(d / "lmdb"), readonly=True, lock=False, subdir=True)
        txn = env.begin(buffers=True)
        return self._searchers(d, lambda key: txn.get(key))


class MmapArrays(KvPostings):
    """NEXUS-native style: one flat file of page-aligned extents + an in-RAM key index, read via mmap.

    This mirrors how `.nexus` / `.dbrt` already store tensors (aligned extents, read in place), applied to
    postings and per-category vector blocks.
    """
    name = "mmap-extents"

    def build(self, d, P, V):
        items: list[tuple[bytes, bytes]] = []
        stats = Bm25Postings.build(P, lambda k, v: items.append((k, v)))
        self._vec_blobs(P, V, lambda k, v: items.append((k, v)))
        index = {}
        with (d / "extents.bin").open("wb") as f:
            for k, v in items:
                off = f.tell()
                f.write(v)
                pad = (-f.tell()) % 64  # 64-byte alignment keeps vector blocks SIMD-aligned
                f.write(b"\0" * pad)
                index[k] = (off, len(v))
        self._save_stats(d, stats)
        import pickle  # noqa: S403
        with (d / "index.pkl").open("wb") as f:
            pickle.dump(index, f)

    def open(self, d):
        import mmap
        import pickle  # noqa: S403
        with (d / "index.pkl").open("rb") as f:
            index = pickle.load(f)  # noqa: S301 - self-written benchmark artifact
        fh = (d / "extents.bin").open("rb")
        mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        mv = memoryview(mm)

        def get(key):
            e = index.get(key)
            return None if e is None else mv[e[0]:e[0] + e[1]]
        return self._searchers(d, get)


class Tantivy:
    """Tantivy (Lucene-style Rust search library): BM25 with the leaf as an indexed facet-like field."""
    name, kinds = "tantivy", ("text",)

    def _schema(self):
        import tantivy
        sb = tantivy.SchemaBuilder()
        sb.add_integer_field("id", stored=True, indexed=True, fast=True)
        sb.add_text_field("leaf", stored=False, tokenizer_name="raw")
        sb.add_text_field("body", stored=False)
        return sb.build()

    def build(self, d, P, V):
        import tantivy
        (d / "idx").mkdir()
        ix = tantivy.Index(self._schema(), path=str(d / "idx"))
        w = ix.writer(heap_size=256 << 20, num_threads=1)
        for x in P:
            w.add_document(tantivy.Document(id=x["id"], leaf=x["leaf"], body=" ".join(tokens(x["text"]))))
        w.commit()
        w.wait_merging_threads()

    def open(self, d):
        import tantivy
        ix = tantivy.Index(self._schema(), path=str(d / "idx"))
        s = ix.searcher()

        def text(q, k, parts):
            terms = [tantivy.Query.term_query(ix.schema, "body", t) for t in set(tokens(q))]
            if not terms:
                return []
            body = tantivy.Query.boolean_query([(tantivy.Occur.Should, t) for t in terms])
            if parts:
                leafq = tantivy.Query.boolean_query(
                    [(tantivy.Occur.Should, tantivy.Query.term_query(ix.schema, "leaf", p)) for p in parts])
                body = tantivy.Query.boolean_query([(tantivy.Occur.Must, body), (tantivy.Occur.Must, leafq)])
            res = s.search(body, k)
            return [s.doc(a)["id"][0] for _, a in res.hits]
        return text, None


class LanceDb:
    """LanceDB (Lance columnar files): exact vector search with a prefilter on leaf, and Tantivy-free native FTS."""
    name, kinds = "lancedb", ("text", "vec")

    def build(self, d, P, V):
        import lancedb
        import pyarrow as pa
        db = lancedb.connect(str(d / "lance"))
        tbl = pa.table({"id": pa.array([x["id"] for x in P], pa.int32()),
                        "leaf": [x["leaf"] for x in P],
                        "body": [" ".join(tokens(x["text"])) for x in P],
                        "e": pa.FixedSizeListArray.from_arrays(pa.array(V.reshape(-1), pa.float32()), DIM)})
        t = db.create_table("p", tbl)
        t.create_fts_index("body", with_position=False, stem=False, remove_stop_words=False, lower_case=False)
        t.create_scalar_index("leaf", index_type="BITMAP")

    def open(self, d):
        import lancedb
        t = lancedb.connect(str(d / "lance")).open_table("p")

        def where(parts):
            # SECURITY: leaf names come from the fixed LEAVES list, never from the query text (CWE-89 analogue).
            assert all(p in LEAVES for p in parts)
            return "leaf IN (" + ",".join(f"'{p}'" for p in parts) + ")"

        def text(q, k, parts):
            qq = " ".join(set(tokens(q)))
            if not qq:
                return []
            s = t.search(qq, query_type="fts")
            if parts:
                s = s.where(where(parts), prefilter=True)
            return s.select(["id"]).limit(k).to_arrow()["id"].to_pylist()

        def vec(v, k, parts):
            s = t.search(v, query_type="vector").distance_type("cosine")
            if parts:
                s = s.where(where(parts), prefilter=True)
            return s.select(["id"]).limit(k).to_arrow()["id"].to_pylist()
        return text, vec


class Postgres:
    """PostgreSQL 16: tsvector + GIN (ts_rank) for text, pgvector HNSW for vectors, leaf column + b-tree."""
    name, kinds = "postgres-pgvector", ("text", "vec")

    def _pg(self, d, *args):
        return subprocess.run(["runuser", "-u", "postgres", "--", *args], check=True, capture_output=True, text=True)

    def start(self, d):
        """Start a throw-away cluster on a Unix socket only (no TCP listener) as the unprivileged postgres user."""
        pgd, sock = d / "pg", d / "sock"
        binp = "/usr/lib/postgresql/16/bin"
        if not pgd.exists():
            for p in (pgd, sock):
                p.mkdir(mode=0o700)
                shutil.chown(p, "postgres", "postgres")
            # The postgres user must traverse (not list) the work dirs to reach its own 0700 cluster dir.
            for parent in (d.parent.parent, d.parent, d):
                os.chmod(parent, 0o711)  # SECURITY: execute-only for others: no listing, no reading (AC-3)
            self._pg(d, f"{binp}/initdb", "-D", str(pgd), "-A", "peer", "--no-instructions")
            fresh = True
        else:
            fresh = False
        # SECURITY: listen_addresses='' -> Unix socket only; shared_buffers fixed so RAM numbers are comparable.
        self._pg(d, f"{binp}/pg_ctl", "-D", str(pgd), "-w", "-l", str(sock / "pg.log"), "-o",
                 f"-c listen_addresses='' -c unix_socket_directories={sock} -c shared_buffers=128MB "
                 "-c fsync=off -c synchronous_commit=off", "start")
        if fresh:
            # SECURITY: the benchmark client gets a NON-superuser role (peer auth maps the OS user) that owns
            # only the `bench` database; the superuser installs pgvector there once (least privilege, AC-6).
            me = pwd.getpwuid(os.getuid()).pw_name
            self._pg(d, "/usr/lib/postgresql/16/bin/psql", "-h", str(sock), "-q", "-v", "ON_ERROR_STOP=1",
                     "-c", f'CREATE ROLE "{ident(me)}" LOGIN', "-c", f'CREATE DATABASE bench OWNER "{ident(me)}"')
            self._pg(d, "/usr/lib/postgresql/16/bin/psql", "-h", str(sock), "-q", "-d", "bench",
                     "-c", "CREATE EXTENSION vector")
        return sock

    def stop(self, d):
        self._pg(d, "/usr/lib/postgresql/16/bin/pg_ctl", "-D", str(d / "pg"), "-m", "fast", "-w", "stop")

    def connect(self, sock):
        import psycopg
        return psycopg.connect(host=str(sock), dbname="bench", autocommit=True)

    def build(self, d, P, V):
        sock = self.start(d)
        try:
            with self.connect(sock) as c:
                c.execute(f"CREATE TABLE p (id int PRIMARY KEY, leaf text, body tsvector, e vector({DIM}))")
                with c.cursor() as cur:
                    with cur.copy("COPY p (id, leaf, body, e) FROM STDIN") as cp:
                        for x in P:
                            cp.write_row((x["id"], x["leaf"], " ".join(sorted(set(tokens(x["text"])))),
                                          "[" + ",".join(f"{a:.6f}" for a in V[x["id"]]) + "]"))
                c.execute("CREATE INDEX ON p USING gin (body)")
                c.execute("CREATE INDEX ON p (leaf)")
                c.execute("CREATE INDEX ON p USING hnsw (e vector_cosine_ops)")
                c.execute("VACUUM ANALYZE p")
        finally:
            self.stop(d)

    def open(self, d):
        sock = self.start(d)
        c = self.connect(sock)
        c.execute("SET hnsw.ef_search = 100")

        def text(q, k, parts):
            ts = " | ".join(set(tokens(q))).replace("'", "")  # tokens are [a-z0-9]; bound as a parameter anyway
            if not ts:
                return []
            if parts:
                return [r[0] for r in c.execute(
                    "SELECT id FROM p WHERE body @@ to_tsquery('simple', %s) AND leaf = ANY(%s) "
                    "ORDER BY ts_rank(body, to_tsquery('simple', %s)) DESC LIMIT %s", (ts, parts, ts, k))]
            return [r[0] for r in c.execute(
                "SELECT id FROM p WHERE body @@ to_tsquery('simple', %s) "
                "ORDER BY ts_rank(body, to_tsquery('simple', %s)) DESC LIMIT %s", (ts, ts, k))]

        def vec(v, k, parts):
            lit = "[" + ",".join(f"{a:.6f}" for a in v) + "]"
            if parts:
                return [r[0] for r in c.execute("SELECT id FROM p WHERE leaf = ANY(%s) ORDER BY e <=> %s::vector "
                                                "LIMIT %s", (parts, lit, k))]
            return [r[0] for r in c.execute("SELECT id FROM p ORDER BY e <=> %s::vector LIMIT %s", (lit, k))]
        self._conn = c
        return text, vec

    def server_rss(self):
        """Unique RAM (USS) of every postgres server process plus the largest shared mapping, in bytes."""
        import psutil
        uss, shared = 0, 0
        for p in psutil.process_iter(["name", "username"]):
            if p.info["username"] == "postgres":
                try:
                    m = p.memory_full_info()
                    uss += m.uss
                    shared = max(shared, m.shared)
                except psutil.Error:
                    pass
        return uss + shared


ENGINES = {e.name: e for e in (SqliteFts5, SqlitePartitioned, SqliteVec, DuckDb, RocksDb, Lmdb, MmapArrays, Tantivy,
                               LanceDb, Postgres)}


# ------------------------------------------------------------------------------------------------- measurement

def du(path: Path) -> int:
    """Total bytes of regular files under path (apparent size)."""
    return sum(f.stat().st_size for f in path.rglob("*") if f.is_file() and not f.is_symlink())


def drop_file_cache(path: Path) -> None:
    """Ask the kernel to evict this store's pages (POSIX_FADV_DONTNEED) so the next query is a cold read."""
    for f in path.rglob("*"):
        if f.is_file() and not f.is_symlink():
            try:
                fd = os.open(f, os.O_RDONLY)
                os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
                os.close(fd)
            except OSError:
                pass


def rss() -> int:
    import psutil
    return psutil.Process().memory_info().rss


def run_build(name: str, work: Path) -> dict:
    """Build one engine's store in this (fresh) process; return build time and disk size."""
    import numpy as np
    eng = ENGINES[name]()
    d = work / "stores" / name
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True, mode=0o700)
    P = [json.loads(l) for l in (work / "data" / "passages.jsonl").open()]
    V = np.load(work / "data" / "vectors.npy")
    t = time.perf_counter()
    eng.build(d, P, V)
    secs = time.perf_counter() - t
    store = d if name != "postgres-pgvector" else d / "pg" / "base"
    return {"build_s": round(secs, 2), "disk_bytes": du(store),
            "build_peak_rss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)}


def recall(hits: list[int], target: int) -> tuple[int, int]:
    return int(hits[:1] == [target]), int(target in hits[:TOP_K])


def run_query(name: str, work: Path) -> dict:
    """Open the store cold in this fresh process and run every query set in each routing mode."""
    import numpy as np
    eng = ENGINES[name]()
    d = work / "stores" / name
    Q = json.loads((work / "data" / "queries.json").read_text())
    gate = json.loads((work / "data" / "gate.json").read_text())["margin"]
    leaf_of = {}
    for l in (work / "data" / "passages.jsonl").open():
        x = json.loads(l)
        leaf_of[x["id"]] = x["leaf"]
    gc.collect()
    base = rss()
    drop_file_cache(d)
    t = time.perf_counter()
    text, vec = eng.open(d)
    open_ms = (time.perf_counter() - t) * 1000
    first = Q["known"][0]
    t = time.perf_counter()
    (text or (lambda q, k, p: vec(first["vec"], k, p)))(first["q"], TOP_K, None)
    cold_ms = (time.perf_counter() - t) * 1000
    out: dict = {"open_ms": round(open_ms, 1), "cold_first_query_ms": round(cold_ms, 2), "modes": {}}
    for kind, fn in (("text", text), ("vec", vec)):
        if fn is None:
            continue
        for mode in ("full", "route1", "route2", "gated"):
            lat, r1, r10, prec = [], 0, 0, 0.0
            for qs in ("known", "topical"):
                for q in Q[qs]:
                    if mode == "full" or (mode == "gated" and q["margin"] < gate):
                        parts = None
                    else:
                        parts = q["route"][:2 if mode == "route2" else 1]
                    arg = q["q"] if kind == "text" else q["vec"]
                    t = time.perf_counter()
                    hits = fn(arg, TOP_K, parts)
                    lat.append((time.perf_counter() - t) * 1000)
                    if qs == "known":
                        a, b = recall(hits, q["target"])
                        r1, r10 = r1 + a, r10 + b
                    else:
                        prec += sum(leaf_of[h] == q["leaf"] for h in hits[:TOP_K]) / TOP_K
            lat.sort()
            out["modes"][f"{kind}/{mode}"] = {
                "p50_ms": round(statistics.median(lat), 3), "p95_ms": round(lat[int(0.95 * len(lat)) - 1], 3),
                "known_recall@1": round(r1 / len(Q["known"]), 3), "known_recall@10": round(r10 / len(Q["known"]), 3),
                "topical_precision@10": round(prec / len(Q["topical"]), 3)}
    proc_rss = rss() - base
    out["query_rss_delta_mb"] = round(proc_rss / (1 << 20), 1)
    if isinstance(eng, Postgres):
        out["server_rss_mb"] = round(eng.server_rss() / (1 << 20), 1)
        eng._conn.close()
        eng.stop(d)
    return out


def versions() -> dict:
    """Record every library version for reproducibility (CLAUDE.md section 9)."""
    import importlib.metadata as md
    import sqlite3
    v = {"python": sys.version.split()[0], "sqlite": sqlite3.sqlite_version}
    for p in ("numpy", "scikit-learn", "duckdb", "rocksdict", "lmdb", "lancedb", "pyarrow", "tantivy", "sqlite-vec",
              "psycopg", "psutil"):
        try:
            v[p] = md.version(p)
        except md.PackageNotFoundError:
            v[p] = "missing"
    try:
        v["postgres"] = subprocess.run(["/usr/lib/postgresql/16/bin/postgres", "--version"], capture_output=True,
                                       text=True).stdout.strip()
        v["pgvector"] = Path("/usr/share/postgresql/16/extension/vector.control").read_text().split(
            "default_version = '")[1].split("'")[0]
    except (OSError, IndexError):
        pass
    v["cpus"] = os.cpu_count()
    return v


def report(work: Path) -> str:
    """Merge results/*.json into a Markdown table (one row per engine x kind x mode)."""
    meta = json.loads((work / "data" / "meta.json").read_text())
    lines = [f"Passages: {meta['passages']}; router accuracy {meta['router_accuracy']}", "",
             "| Engine | Kind/mode | p50 ms | p95 ms | recall@1 | recall@10 | topical P@10 | disk MB | build s | "
             "query RAM MB | cold 1st ms |", "|---|---|---|---|---|---|---|---|---|---|---|"]
    for f in sorted((work / "results").glob("*.json")):
        r = json.loads(f.read_text())
        if "error" in r:
            lines.append(f"| {r['engine']} | error: {r['error'][:80]} |||||||||")
            continue
        ram = r["query"].get("server_rss_mb", 0) + r["query"]["query_rss_delta_mb"]
        for mode, m in r["query"]["modes"].items():
            lines.append(f"| {r['engine']} | {mode} | {m['p50_ms']} | {m['p95_ms']} | {m['known_recall@1']} | "
                         f"{m['known_recall@10']} | {m['topical_precision@10']} | "
                         f"{r['build']['disk_bytes'] / (1 << 20):.1f} | {r['build']['build_s']} | {ram:.1f} | "
                         f"{r['query']['cold_first_query_ms']} |")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("command", choices=["prepare", "engine", "all", "report", "_build", "_query"])
    ap.add_argument("name", nargs="?", help="engine name for engine/_build/_query")
    ap.add_argument("--work", type=Path, required=True, help="work directory (created 0700)")
    ap.add_argument("--scale", type=int, default=1, choices=range(1, 65), metavar="1..64",
                    help="prepare only: copies of the corpus (near-duplicates) for cost-at-scale runs")
    ap.add_argument("--engines", default="", help="all only: comma-separated subset of engines")
    ap.add_argument("--cache", type=Path, default=Path.home() / ".cache" / "dbrt", help="dataset cache dir")
    a = ap.parse_args()
    a.work.mkdir(parents=True, exist_ok=True, mode=0o700)
    if a.name is not None and a.name not in ENGINES:  # SECURITY: allow-list engine names (CWE-20)
        ap.error(f"unknown engine; choose from {sorted(ENGINES)}")
    if a.command == "prepare":
        prepare(a.work, fetch(a.cache), a.scale)
    elif a.command in ("_build", "_query"):
        res = run_build(a.name, a.work) if a.command == "_build" else run_query(a.name, a.work)
        print(json.dumps(res))
    elif a.command in ("engine", "all"):
        names = [a.name] if a.command == "engine" else [n for n in (a.engines.split(",") if a.engines else ENGINES)]
        if any(n not in ENGINES for n in names):  # SECURITY: allow-list (CWE-20)
            ap.error("unknown engine in --engines")
        (a.work / "results").mkdir(exist_ok=True, mode=0o700)
        for n in names:
            rec: dict = {"engine": n, "versions": versions()}
            try:
                for phase in ("_build", "_query"):
                    p = subprocess.run([sys.executable, __file__, phase, n, "--work", str(a.work)],
                                       capture_output=True, text=True, timeout=3600)
                    if p.returncode != 0:
                        raise RuntimeError(p.stderr.strip().splitlines()[-1] if p.stderr.strip() else "failed")
                    rec[phase[1:]] = json.loads(p.stdout.strip().splitlines()[-1])
            except (RuntimeError, subprocess.TimeoutExpired, json.JSONDecodeError) as e:
                rec["error"] = str(e)[:400]
            (a.work / "results" / f"{n}.json").write_text(json.dumps(rec, indent=1))
            print(n, "error" if "error" in rec else "ok", flush=True)
        print(report(a.work))
    elif a.command == "report":
        print(report(a.work))
    return 0


if __name__ == "__main__":
    sys.exit(main())
