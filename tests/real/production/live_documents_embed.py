#!/usr/bin/env python3
"""tests/real/production/live_documents_embed.py -- automatic embedding + re-index (UNX-RUN-14 / UNX-RUN-26; TEST TOOLING).

Purpose: prove that documents and memories are embedded by the runtime's own embedder (no caller vectors), that a
  text query finds the right passage with a citation, that a changed embedder re-embeds everything as a visible
  re-index job, and that mixing embedding spaces is refused.
How: a throw-away server over a models folder holding an embedding model (`--embed-model`, e.g. MiniLM) and a second,
  different model (`--other-model`). Three short documents on distinct topics are ingested with `embed_model`; a
  memory is stored the same way; the embed jobs are awaited; text queries go to `POST /v1/nexus/documents/vector-search`
  with `query` + `model`. Then `POST /v1/nexus/documents/embed` with the other model must answer `reindex: true` and
  re-embed every text; the first model's queries and an unnamed caller vector are then refused.
Inputs: --bin <nexus-runtime>, --models-dir <folder with both models>, --embed-model, --other-model.
Trust boundary: loopback only (NIST SC-7); the models folder is read only. Dependencies: Python standard library.
"""
import argparse, json, os, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--bin", required=True)
ap.add_argument("--models-dir", required=True)
ap.add_argument("--embed-model", required=True)
ap.add_argument("--other-model", required=True)
ap.add_argument("--port", type=int, default=18798)
args = ap.parse_args()

DOCS = {
    "volcano.txt": "Volcanoes erupt when magma rises through the crust. Pressure from dissolved gas drives lava and ash "
                   "out of the vent. Mount Etna in Sicily is one of the most active volcanoes in Europe.",
    "bread.txt": "To bake bread, mix flour, water, salt and yeast into a dough. Knead it, let it rise for an hour, "
                 "shape the loaf and bake it in a hot oven until the crust is brown.",
    "tides.txt": "Ocean tides are caused mainly by the gravity of the Moon and, to a lesser degree, the Sun. Most "
                 "coasts see two high tides and two low tides every day.",
}
QUERIES = {"why does lava come out of a mountain": "volcano.txt",
           "how do I make a loaf at home": "bread.txt",
           "what makes the sea level rise and fall twice a day": "tides.txt"}


def wait(S, jid, secs=600):
    return S.wait_job(jid, secs=secs)


with H.Server(args.bin, args.port, models_dir=args.models_dir) as S:
    jobs = []
    for name, text in DOCS.items():
        st, j = S.call("POST", "/v1/nexus/documents/ingest", {"name": name, "text": text, "embed_model": args.embed_model},
                       timeout=300)
        jobs.append(((j.get("embedding") or {}).get("job") or {}).get("id"))
        H.check(f"DE-00{len(jobs)}", st == 200 and j.get("ok") and jobs[-1], {"status": st, "embedding": j.get("embedding")})
    st, j = S.call("POST", "/v1/nexus/documents/remember", {"text": "The user prefers green tea in the morning.",
                                                             "embed_model": args.embed_model}, timeout=300)
    jobs.append(((j.get("embedding") or {}).get("job") or {}).get("id"))
    recs = [wait(S, jid) for jid in jobs if jid]
    H.check("DE-010", len(recs) == 4 and all(r.get("state") == "completed" for r in recs),
            [(r.get("state"), r.get("progress_done"), r.get("error")) for r in recs])
    _, stats = S.call("GET", "/v1/nexus/documents/stats")
    space_a = (stats.get("embedding_space") or {}).get("space_id")
    H.check("DE-011", stats.get("pending_embeddings") == 0 and stats.get("vectors", 0) >= 4 and space_a,
            {"pending": stats.get("pending_embeddings"), "vectors": stats.get("vectors"), "space": space_a})
    hits = {}
    for q, want in QUERIES.items():
        st, j = S.call("POST", "/v1/nexus/documents/vector-search", {"query": q, "model": args.embed_model, "k": 3},
                       timeout=300)
        top = (j.get("citations") or [{}])[0]
        hits[q] = (top.get("name"), round(top.get("score", 0), 3), top.get("start"), top.get("end"))
    H.check("DE-020", all(hits[q][0] == want for q, want in QUERIES.items()), hits)
    st, j = S.call("POST", "/v1/nexus/documents/vector-search",
                   {"query": "what does the user drink", "model": args.embed_model, "k": 1, "scope": "memories"}, timeout=300)
    top = (j.get("citations") or [{}])[0]
    H.check("DE-021", "tea" in top.get("snippet", "") and top.get("source") == "memory", top)
    # A caller vector without the space id is refused once the runtime's embedder owns the index.
    st, j = S.call("POST", "/v1/nexus/documents/attach", {"doc_id": "x", "chunk": 0, "vector": [0.1, 0.2]})
    H.check("DE-030", j.get("ok") is False and str(j.get("refused", "")).startswith("embedding-space-mismatch"), j)
    # A different embedder: a visible re-index job that re-embeds every text.
    st, j = S.call("POST", "/v1/nexus/documents/embed", {"model": args.other_model, "scope": "all"}, timeout=600)
    rid = (j.get("job") or {}).get("id")
    H.check("DE-040", st == 202 and j.get("reindex") is True and (j.get("previous_space") or {}).get("space_id") == space_a,
            {k: j.get(k) for k in ("reindex", "note")})
    rec = wait(S, rid, secs=900) if rid else {}
    _, stats2 = S.call("GET", "/v1/nexus/documents/stats")
    space_b = (stats2.get("embedding_space") or {}).get("space_id")
    H.check("DE-041", rec.get("state") == "completed" and rec.get("progress_done") == stats.get("vectors")
            and stats2.get("pending_embeddings") == 0 and space_b and space_b != space_a,
            {"job": (rec.get("state"), rec.get("progress_done"), rec.get("progress_total"), rec.get("error")),
             "vectors_before": stats.get("vectors"), "vectors_after": stats2.get("vectors")})
    # Queries from the old embedder are now refused (mixed spaces).
    st, j = S.call("POST", "/v1/nexus/documents/vector-search", {"query": "volcano", "model": args.embed_model}, timeout=300)
    H.check("DE-042", j.get("ok") is False and "embedding-space-mismatch" in str(j.get("refused")), j)
    # Same model again: not a re-index.
    st, j = S.call("POST", "/v1/nexus/documents/embed", {"model": args.other_model}, timeout=300)
    H.check("DE-043", st == 202 and j.get("reindex") is False, {k: j.get(k) for k in ("reindex",)})
    st, j = S.call("POST", "/v1/nexus/documents/embed", {"model": args.other_model, "scope": "secrets; rm -rf /"})
    H.check("DE-050", st in (400, 422), {"status": st})
H.finish("live_documents_embed")
