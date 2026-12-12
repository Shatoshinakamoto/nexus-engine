"""File: scripts/research/nti45_make_fixtures.py

Purpose: build the NTI-45 document-conversion fixtures (crates/nexus-runtime/tests/fixtures/docconv/) from one
self-written Markdown source, so the recall test compares converter output with a known text. Also writes the
hostile fixtures (honest and lying-size zip bombs, deep XML nesting, entity expansion, external entity) used by
the isolation tests. Development/test tooling only; nothing here ships.

Inputs: argv OUT_DIR (created if missing). Uses pandoc and LibreOffice (soffice) from PATH when present.
Outputs: fixture files plus MANIFEST.json (name, bytes, SHA-256, how it was made).
Security: the text is self-written (no third-party content, no personal data); external tools get fixed argv lists
(no shell, CWE-78); LibreOffice runs headless with a throwaway profile directory under OUT_DIR's temp sibling.
The hostile fixtures are inert data: they are only ever parsed inside the imprisoned nexus-docconv helper.
Dependencies: Python 3.11+ standard library (zipfile, zlib, json, hashlib, subprocess, tempfile, shutil).
Run with: python3 -I scripts/research/nti45_make_fixtures.py crates/nexus-runtime/tests/fixtures/docconv
"""
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib

SOURCE = """# Willow Lane Garden Cooperative: Autumn Report

The cooperative finished its third season with forty two active members and a new rainwater tank.

## Harvest

Members picked tomatoes, runner beans, squash and late raspberries. The squash bed produced more than the
tomato beds for the first time, mostly because the new compost bays kept the soil warm into October.

- Tomatoes: early blight returned in August
- Runner beans: strong crop on the north fence
- Raspberries: second flush lasted until the first frost

## Budget

| Item | Planned | Spent |
|------|---------|-------|
| Seeds | 320 | 295 |
| Rainwater tank | 900 | 948 |
| Tools | 150 | 120 |

## Next steps

1. Rotate the tomato beds away from the blight area.
2. Add a second compost bay before March.
3. Run the seed swap on the last Saturday of February.

Contact the coordinator through the noticeboard by the shed.
"""

SLIDES = """# Willow Lane Garden Cooperative

## Harvest highlights

- Squash beat tomatoes for the first time
- Runner beans thrived on the north fence

## Budget summary

The rainwater tank cost slightly more than planned while seeds and tools came in under budget.

## Next steps

- Rotate tomato beds
- Build a second compost bay
- Seed swap in February
"""

CSV = "Item,Planned,Spent\nSeeds,320,295\nRainwater tank,900,948\nTools,150,120\n"

CONTENT_TYPES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/word/document.xml" '
    'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
    "</Types>"
)
RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" '
    'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
    'Target="word/document.xml"/></Relationships>'
)
W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'


def run(argv, cwd=None):
    """Runs a fixed argv list (no shell) and fails loudly on error."""
    subprocess.run(argv, cwd=cwd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300)


def docx_with_body(path, body_xml, prolog=""):
    """Writes a minimal DOCX whose document.xml holds body_xml (optionally after a DOCTYPE prolog)."""
    doc = f'<?xml version="1.0" encoding="UTF-8"?>{prolog}<w:document {W}><w:body>{body_xml}</w:body></w:document>'
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", CONTENT_TYPES)
        z.writestr("_rels/.rels", RELS)
        z.writestr("word/document.xml", doc)


def honest_bomb(path, size):
    """A DOCX whose document.xml truly inflates to `size` bytes (sizes recorded honestly in the zip)."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        z.writestr("[Content_Types].xml", CONTENT_TYPES)
        z.writestr("_rels/.rels", RELS)
        with z.open("word/document.xml", "w", force_zip64=True) as f:
            f.write(f'<?xml version="1.0"?><w:document {W}><w:body><w:p><w:r><w:t>'.encode())
            chunk = b"a" * (1 << 20)
            for _ in range(size >> 20):
                f.write(chunk)
            f.write(b"</w:t></w:r></w:p></w:body></w:document>")


def lying_bomb(src, dst, fake_size=4096):
    """Copies an honest bomb and rewrites document.xml's declared uncompressed size to `fake_size`."""
    data = bytearray(open(src, "rb").read())
    name = b"word/document.xml"
    # Local headers (PK\x03\x04) and central directory entries (PK\x01\x02) both declare the size.
    i = 0
    while True:
        i = data.find(b"PK\x03\x04", i)
        if i < 0:
            break
        n = struct.unpack_from("<H", data, i + 26)[0]
        if bytes(data[i + 30:i + 30 + n]) == name:
            if struct.unpack_from("<I", data, i + 22)[0] != 0xFFFFFFFF:
                struct.pack_into("<I", data, i + 22, fake_size)
        i += 4
    i = 0
    while True:
        i = data.find(b"PK\x01\x02", i)
        if i < 0:
            break
        n = struct.unpack_from("<H", data, i + 28)[0]
        if bytes(data[i + 46:i + 46 + n]) == name:
            if struct.unpack_from("<I", data, i + 24)[0] != 0xFFFFFFFF:
                struct.pack_into("<I", data, i + 24, fake_size)
        i += 4
    open(dst, "wb").write(bytes(data))


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: nti45_make_fixtures.py OUT_DIR", file=sys.stderr)
        return 2
    out = os.path.abspath(sys.argv[1])
    os.makedirs(out, exist_ok=True)
    made = {}
    with open(os.path.join(out, "source.md"), "w") as f:
        f.write(SOURCE)
    made["source.md"] = "self-written ground truth"
    with open(os.path.join(out, "slides.md"), "w") as f:
        f.write(SLIDES)
    made["slides.md"] = "self-written ground truth for slides.pptx"
    with open(os.path.join(out, "table.csv"), "w") as f:
        f.write(CSV)
    made["table.csv"] = "self-written"
    if shutil.which("pandoc"):
        for ext in ("docx", "odt", "epub", "rtf"):
            argv = ["pandoc", "source.md", "-o", f"report.{ext}"]
            if ext == "rtf":
                argv.insert(1, "-s")
            if ext == "epub":
                argv += ["--metadata", "title=Willow Lane"]
            run(argv, cwd=out)
            made[f"report.{ext}"] = "pandoc " + " ".join(argv[1:])
        run(["pandoc", "slides.md", "-o", "slides.pptx"], cwd=out)
        made["slides.pptx"] = "pandoc slides.md -o slides.pptx"
    if shutil.which("soffice"):
        prof = tempfile.mkdtemp(prefix="nti45-lo-")
        try:
            base = ["soffice", f"-env:UserInstallation=file://{prof}", "--headless", "--norestore"]
            run(base + ["--convert-to", "pdf", "report.docx"], cwd=out)
            made["report.pdf"] = "soffice --convert-to pdf report.docx"
            for ext in ("xlsx", "ods", "xls"):
                run(base + ["--convert-to", ext, "table.csv"], cwd=out)
                made[f"table.{ext}"] = f"soffice --convert-to {ext} table.csv"
            run(base + ["--convert-to", "doc", "report.docx"], cwd=out)
            made["report.doc"] = "soffice --convert-to doc report.docx"
            # Legacy .ppt is not generated: LibreOffice writes ~500 KB for three slides, too big for the repo.
        finally:
            shutil.rmtree(prof, ignore_errors=True)
    hostile = os.path.join(out, "hostile")
    os.makedirs(hostile, exist_ok=True)
    honest_bomb(os.path.join(hostile, "bomb-honest.docx"), 150 << 20)
    made["hostile/bomb-honest.docx"] = "document.xml inflates to 150 MiB (anydoc per-entry cap is 128 MiB)"
    lying_bomb(os.path.join(hostile, "bomb-honest.docx"), os.path.join(hostile, "bomb-lying.docx"))
    made["hostile/bomb-lying.docx"] = "same bomb with the declared size rewritten to 4096 bytes"
    deep = "<w:p>" * 100_000 + "</w:p>" * 100_000
    docx_with_body(os.path.join(hostile, "deep-xml.docx"), deep)
    made["hostile/deep-xml.docx"] = "XML nested 100,000 deep (anydoc depth cap 256)"
    laughs = ('<!DOCTYPE d [<!ENTITY a "aaaaaaaaaa">' +
              "".join(f'<!ENTITY {chr(98 + i)} "{("&" + chr(97 + i) + ";") * 10}">' for i in range(9)) + "]>")
    docx_with_body(os.path.join(hostile, "entities.docx"), "<w:p><w:r><w:t>&j;</w:t></w:r></w:p>", laughs)
    made["hostile/entities.docx"] = "billion-laughs entity chain (10^10 bytes if expanded)"
    xxe = '<!DOCTYPE d [<!ENTITY x SYSTEM "file:///etc/hostname">]>'
    docx_with_body(os.path.join(hostile, "xxe.docx"), "<w:p><w:r><w:t>start &x; end</w:t></w:r></w:p>", xxe)
    made["hostile/xxe.docx"] = "external entity pointing at a local file (CWE-611)"
    manifest = []
    for name in sorted(made):
        p = os.path.join(out, name)
        b = open(p, "rb").read()
        manifest.append({"name": name, "bytes": len(b), "sha256": hashlib.sha256(b).hexdigest(), "made_by": made[name]})
    with open(os.path.join(out, "MANIFEST.json"), "w") as f:
        json.dump(manifest, f, indent=1)
        f.write("\n")
    print(f"{len(manifest)} fixtures written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
