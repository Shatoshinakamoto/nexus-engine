#!/usr/bin/env python3
# =============================================================================
# File: crates/nexus-runtime/tests/fixtures/pdf/make_datasheet.py
# Purpose: Regenerates datasheet.pdf, the CAP-448 test fixture (fourth-mode PDF spatial layout
#          indexer): a 2-page technical datasheet made by a real PDF producer (ReportLab) with a
#          two-column page, a pin table and a placed raster figure.
# Inputs:  none. Output: datasheet.pdf next to this script (deterministic: invariant=1).
# Security: writes one file in this folder only; no network, no untrusted input.
# Dependencies: reportlab 5.0.1 (test-time only, not shipped).
# Usage: python3 -I make_datasheet.py
# =============================================================================
import os
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from reportlab.lib.utils import ImageReader
from PIL import Image

HERE = os.path.dirname(os.path.abspath(__file__))
out = os.path.join(HERE, "datasheet.pdf")
c = canvas.Canvas(out, pagesize=A4, invariant=1)  # invariant: fixed dates/ids -> same bytes
c.setTitle("NX-42 Sensor Datasheet")
# Page 1: title + two text columns.
c.setFont("Helvetica-Bold", 18)
c.drawString(56, 780, "NX-42 Temperature Sensor")
c.setFont("Helvetica", 10)
left = ["The NX-42 is a digital temperature sensor", "with an I2C interface and a 12-bit ADC.", "Accuracy is 0.25 C from -20 C to 85 C."]
right = ["Supply voltage ranges from 1.8 V to 3.6 V.", "Quiescent current is 4 uA at 3.3 V.", "The package is a 2 x 2 mm DFN-6."]
for i, (a, b) in enumerate(zip(left, right)):
    c.drawString(56, 740 - 14 * i, a)
    c.drawString(310, 740 - 14 * i, b)
img = Image.new("RGB", (64, 32), (30, 120, 200))
c.drawImage(ImageReader(img), 56, 560, width=200, height=100)
c.showPage()
# Page 2: pin table.
c.setFont("Helvetica-Bold", 14)
c.drawString(56, 780, "Pin description")
c.setFont("Helvetica", 10)
rows = [("Pin", "Name", "Function"), ("1", "SDA", "I2C data"), ("2", "SCL", "I2C clock"), ("3", "GND", "Ground"), ("4", "VDD", "Supply (1.8-3.6 V)")]
for i, r in enumerate(rows):
    for x, cell in zip((56, 120, 220), r):
        c.drawString(x, 740 - 16 * i, cell)
c.showPage()
c.save()
print(out)
