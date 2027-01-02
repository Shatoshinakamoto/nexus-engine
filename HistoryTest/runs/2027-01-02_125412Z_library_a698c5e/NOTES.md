# Notes for 2027-01-02_125412Z_library_a698c5e

## 2027-01-02 12:56 UTC

Run with /mnt/project-files/nti-backup/joint-base-setup-host-fix.patch applied (not committed here; it lands through the joint branch).

## 2027-01-02 12:57 UTC

Desktop UI 959 of 962 passed with 0 failures, claude-rust core 918 passed with 0 failures, coverage audit OK (669 routes). The exit code 1 is scripts/docs-tests.py master_roadmap_index_check: 23 unlinked pages, the same count and failure on main 73e5b939a, none from the library. The script stopped there; E2E validate-suite (234 tests, passed), mend --check (0 markers) and the F-20 scans T2-F20-01..04 (passed; 05 needs release binaries) were run separately in this session.
