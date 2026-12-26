# Notes for 2026-11-28_165251Z_w5-live_media_image_e7d57a4

## 2026-12-26 17:25 UTC

What this run tested (added 2026-12-26, because RUN.md says 'Not described'; the text comes from the header of the script, logs/output.log and docs/features/real-media-production.md, not from the person who ran it): tests/real/production/live_media_image.py started the release build of nexus-runtime with the real SD-Turbo image model and the real picture and text safety models, and checked text-to-image on /v1/nexus/image/generate and /v1/images/generations, the PNG file and its signed mark (a forged mark is read and reported invalid), equal pictures for equal seeds, the prompt and output checks, the refusal when a picture classifier is missing or broken, consent records with quarantine of their pictures, and refused parameters. The log counts 49 checks, 0 failed.
