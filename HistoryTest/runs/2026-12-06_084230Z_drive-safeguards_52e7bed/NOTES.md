# Notes for 2026-12-06_084230Z_drive-safeguards_52e7bed

## 2026-12-06 08:43 UTC

One failure: the test a_compute_bound_writer_is_not_throttled gave the throttle only 100 s of busy work after 600 s of idle; with a 120 s usage window and a 60 s sustained time it needs about 130 s. The test window was lengthened to 200 s (behaviour unchanged) and re-run in the next run.
