# Notes for 2026-11-25_002542Z_nexus-detect_171ede9

## 2026-11-25 00:25 UTC

The validator script lived in the session scratch folder, so its full text is kept here for reproduction. Run 'cargo test -p nexus-detect --test tag_records' first to write the samples, then run this script from the repository root with python3 -I:

```python
import json,glob,sys,jsonschema
s=json.load(open('registry/schemas/unx-tag-record.schema.json'))
v=jsonschema.Draft202012Validator(s)
files=sorted(glob.glob('target/tmp/tag-record-samples/*.json'))
bad=0
for f in files:
    errs=list(v.iter_errors(json.load(open(f))))
    bad+=bool(errs)
    print(f.split('/')[-1], 'valid' if not errs else [e.message for e in errs])
print(f"passed {len(files)-bad}, failed {bad}")
sys.exit(1 if bad or not files else 0)
```
