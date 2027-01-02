"""Two more wordings of each OMS-E6 task. The first round gave byte-identical files on every repeat, so repeats
say nothing; other wordings are the only way here to get further samples. Same fixtures and checks as study.py."""
import json, sys
sys.path.insert(0, "/tmp/e6")
import study

A = {
 "nxs-row": "@disk.nxs needs one more model in its Models table: medium, size 8 GB, count 2.",
 "nxs-col": "Please extend the Models sheet of @disk.nxs with a calculated column named Spare (Budget minus Total, unit GB).",
 "nxs-result": "The Result sheet of @disk.nxs should also show a Model count row, the sum of all counts in Models.",
 "nxs-budget": "Two edits to @disk.nxs: Budget becomes 250 GB, and the small model now has count 5.",
 "json-key": "The limits object in @config.json needs a timeout of 30.",
 "json-list": "Turn debug off in @config.json and append \"c\" to its tags.",
 "json-move": "Restructure @config.json: replace the top-level port with a server object holding port 8080 and host 127.0.0.1.",
 "ret-mode": "Edit @retrieval-settings.json: the mode must be incremental and confirm must be false.",
 "ret-cycles": "I want @retrieval-settings.json to use cycles mode, four cycles.",
 "ret-until": "Change @retrieval-settings.json so that it sweeps until answered, using 5 slices in each cycle.",
 "yaml-step": "The test job in @ci.yml should run make lint after make test, as a separate step.",
 "yaml-job": "@ci.yml needs a second job, docs, on ubuntu-latest, whose only step runs make docs.",
}
B = {
 "nxs-row": "Edit @disk.nxs. Insert a table row for the model medium (Size 8, Count 2).",
 "nxs-col": "Edit @disk.nxs. Add Spare : Number GB to Models, with the formula Budget - Total.",
 "nxs-result": "Edit @disk.nxs. Add the row Model count to Result with the value Models.Count.sum().",
 "nxs-budget": "Edit @disk.nxs. Set const Budget to 250GB. Set Count of small to 5.",
 "json-key": "Edit @config.json. Set limits.timeout to 30. Keep everything else.",
 "json-list": "Edit @config.json. tags must be [\"a\", \"b\", \"c\"] and debug must be false.",
 "json-move": "Edit @config.json. Delete port. Add \"server\": {\"port\": 8080, \"host\": \"127.0.0.1\"}.",
 "ret-mode": "Edit @retrieval-settings.json. Set profile.mode to incremental and profile.confirm to false.",
 "ret-cycles": "Edit @retrieval-settings.json. Set profile.mode to cycles and profile.cycles to 4.",
 "ret-until": "Edit @retrieval-settings.json. Set profile.mode to until_answered and profile.slices_per_cycle to 5.",
 "yaml-step": "Edit @ci.yml. Append the step - run: make lint to jobs.test.steps.",
 "yaml-job": "Edit @ci.yml. Add jobs.docs with runs-on: ubuntu-latest and steps: - run: make docs.",
}
for run, words in (("A", A), ("B", B)):
    for tid, name, start, _, good in study.TASKS:
        for arm in ("on", "off"):
            r = study.one("/tmp/e6/nexus", "http://127.0.0.1:11536", "qwen2.5-coder-1.5b-instruct-q8_0",
                          (tid, name, start, words[tid], good), arm, run)
            open("/tmp/e6/variants.jsonl", "a").write(json.dumps(r) + "\n")
            print(run, tid, arm, "broken" if r["broken"] else "ok", "correct" if r["correct"] else "-", r["seconds"], flush=True)
