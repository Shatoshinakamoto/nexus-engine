# Notes for 2026-11-24_063230Z_claude-electron_36c8a98

## 2026-11-24 06:36 UTC

2026-11-24: test setup fault. The cloud machine had no rpmbuild, which electron-builder's fpm needs for rpm (the workflow installs the rpm package that provides it). The rerun with deb only was refused by the clean-tree check (2026-11-24_063501Z_claude-electron_36c8a98), because docs were being edited at the time. Not repeated: the owner froze the Electron variant on 2026-11-24 (plan section 11.2). The earlier local test build of the same package script passed the 18-check package-check.
