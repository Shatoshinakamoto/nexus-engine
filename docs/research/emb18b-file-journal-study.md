# EMB-18b study: exact undo of real file and settings actions

**Date:** 2026-12-12. **Run:** [`2026-12-12_121247Z_embodb-study_673435f`](../../HistoryTest/runs/2026-12-12_121247Z_embodb-study_673435f/RUN.md). **Tool:** `nexus-embodb journal-bench`.

## Question

The EMB-18 saga journal (`saga.rs`) records actions and returns a rollback *plan*; something else has to carry it
out. Can a journal that performs the file and settings actions itself undo them exactly, and keep the person's own
later changes safe?

## Method

Each run generates a tree of 40 files (100 B to 64 KiB) in 5 folders plus 3 JSON settings files, inside a fresh empty
scratch folder. It then performs 300 scripted actions through the journal: write, create, mkdir, move, delete, and
set a settings key, picked at random. After that it undoes the saga and compares the tree with the start: files byte
for byte, settings files as JSON. A second run does the same, but the person edits a file the agent wrote halfway
through. Undo must keep that edit and stop at the agent's write of that file, leaving every older step in place.
Seeds 18, 7 and 42, debug build, cloud container.

## Results

| Seed | Actions undone exactly | Tree identical | Person's edit kept | Stopped at the right step | Journal copies / tree bytes | Journal time per action | Undo of 300 |
|---|---|---|---|---|---|---|---|
| 18 | 300/300 | yes | yes | yes | 1.35 MB / 1.36 MB | 1.15 ms | 173 ms |
| 7 | 300/300 | yes | yes | yes | 1.44 MB / 1.43 MB | 1.10 ms | 148 ms |
| 42 | 300/300 | yes | yes | yes | 1.11 MB / 1.21 MB | 1.10 ms | 179 ms |

For comparison, the record-only journal (EMB-18) restores 0 of these actions by itself: it lists what to do. Copies
are about the size of the tree here because the script deletes or rewrites most files. A task that touches a few
files keeps only those.

## Verdict

Built as EMB-18b (`saga_fs.rs`), next to EMB-18. Undo was 900/900 exact, and 3/3 conflict runs kept the person's
edit. Settings undo is per key, so other keys the person changed stay as they are. Settings files are rewritten
pretty-printed, so they are equal as JSON, not byte for byte.
