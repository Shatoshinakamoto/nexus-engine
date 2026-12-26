// =============================================================================
// @security CWE-22, CWE-400, CWE-20.
// File: crates/nexus-ollama/src/memory_limit.rs
// Purpose: BML-15 (docs/research/tpu-big-model-lessons.md). How much of the computer's memory this process may use. A
//          container (`podman run --memory 16g`, a limit in Kubernetes) or a service (`MemoryMax=` of systemd) often gets
//          only a part, but `/proc/meminfo` shows all of it there too. Decisions such as "does a copy of this model
//          fit?" then came out wrong, and the kernel ended the process.
//
//          Linux keeps such limits in control groups. A process belongs to one group. The limits of all groups above
//          it count as well, so the smallest one decides. This module reads version 1 and version 2 of them.
// Inputs:  `/proc/self/cgroup` (which group this process is in) and small number files below `/sys/fs/cgroup`.
// Outputs: two sizes in bytes. Nothing is written.
// Trust boundaries: the files come from the kernel, but whoever starts a container or a service names its group.
// Security controls:
//   - CWE-22: a group name with `..` is never used as a path; then only the top of the mount is read.
//   - CWE-400: every file is read up to a fixed size, and at most `MOST_LEVELS` groups are visited.
//   - CWE-20: whatever is not a usable number counts as "no limit", so a strange file changes nothing.
// Dependencies: std only.
// =============================================================================

use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Where Linux shows the control groups.
const MOUNT: &str = "/sys/fs/cgroup";

/// Most groups visited on the way to the top. Kubernetes and systemd nest fewer than ten.
const MOST_LEVELS: usize = 32;

/// Version 1 writes a number just below 2^63 when a group has no limit. No computer has 2^60 bytes of memory.
const NO_LIMIT: u64 = 1 << 60;

/// File names of one version of the control groups.
struct Names {
    limits: &'static [&'static str],
    used: &'static str,
    /// Lines of `memory.stat` that count pages of files. The kernel can drop these pages when memory runs short.
    file_pages: [&'static str; 2],
}

const V1: Names = Names {
    limits: &["memory.limit_in_bytes"],
    used: "memory.usage_in_bytes",
    file_pages: ["total_active_file", "total_inactive_file"],
};

/// `memory.high` counts too: above it the kernel slows the process down until it uses less.
const V2: Names = Names {
    limits: &["memory.max", "memory.high"],
    used: "memory.current",
    file_pages: ["active_file", "inactive_file"],
};

/// What the control groups allow, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GroupMemory {
    /// The smallest limit of the group and of the groups above it.
    limit: u64,
    /// How much of a limit is left where it is tightest. Pages of files count as free. Never 0, because 0 means
    /// "unknown" to the callers.
    free: u64,
}

impl GroupMemory {
    /// `(total, available)` of the computer, lowered to this limit. 0 stands for an unknown amount.
    fn lower(self, total: u64, available: u64) -> (u64, u64) {
        let least = |known: u64, cap: u64| if known == 0 { cap } else { known.min(cap) };
        (least(total, self.limit), least(available, self.free))
    }
}

/// Lowers `(total, available)` memory of the computer to what this process may use, when its container or service has a
/// limit. Without a limit, and on every system but Linux, both numbers come back unchanged.
///
/// The limit is read again at every call, because it can change while a container runs. A call reads a handful of small
/// files, so do not make one per token.
///
/// # Security
/// Keeps a model from being planned larger than its container, which would end the process (CWE-400, NIST SC-5). The
/// result is never larger than the input, so a wrong file can make NEXUS more careful but not less.
pub fn within_limits(total: u64, available: u64) -> (u64, u64) {
    if !cfg!(target_os = "linux") {
        return (total, available);
    }
    small_file(Path::new("/proc/self/cgroup"), 16 * 1024)
        .and_then(|groups| tightest(&groups, Path::new(MOUNT)))
        .map_or((total, available), |g| g.lower(total, available))
}

/// The tightest limit for a process whose `/proc/self/cgroup` reads `groups`. `None` when nothing limits it.
fn tightest(groups: &str, mount: &Path) -> Option<GroupMemory> {
    let (top, names, group) = memory_group(groups, mount)?;
    let mut dir = top.join(group);
    let mut found: Option<GroupMemory> = None;
    // A group whose folder is not there (a version 1 container shows only its own part of the tree) is skipped by
    // itself, because its files cannot be opened.
    for _ in 0..MOST_LEVELS {
        if let Some(level) = one_level(&dir, names) {
            found = Some(found.map_or(level, |f| GroupMemory {
                limit: f.limit.min(level.limit),
                free: f.free.min(level.free),
            }));
        }
        if dir == top || !dir.pop() {
            break;
        }
    }
    found
}

/// Finds the group that counts this process's memory: the top folder, the file names of its version, and the group's path
/// below the top. Version 1 wins when both are there, because then version 2 does not count memory.
fn memory_group(groups: &str, mount: &Path) -> Option<(PathBuf, &'static Names, PathBuf)> {
    let mut second = None;
    for line in groups.lines() {
        // `4:memory:/a/b` in version 1, `0::/a/b` in version 2.
        let mut parts = line.splitn(3, ':');
        let (Some(id), Some(kinds), Some(path)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if kinds.split(',').any(|k| k == "memory") {
            return Some((mount.join("memory"), &V1, below_top(path)));
        }
        if id == "0" && kinds.is_empty() {
            second = Some(path);
        }
    }
    second.map(|path| (mount.to_path_buf(), &V2, below_top(path)))
}

/// A group's name as a path below the top folder, or the top folder itself when the name cannot be one.
fn below_top(name: &str) -> PathBuf {
    let path = Path::new(name.trim_start_matches('/'));
    // SECURITY: a process outside its container's view of the tree has a name such as `/../other`. It must not lead
    // out of the mount (CWE-22).
    if path.components().all(|c| matches!(c, Component::Normal(_))) {
        path.to_path_buf()
    } else {
        PathBuf::new()
    }
}

/// Limit and free part of the group in `dir`, or `None` when it has no limit.
fn one_level(dir: &Path, names: &Names) -> Option<GroupMemory> {
    let limit = names
        .limits
        .iter()
        .filter_map(|name| number(&dir.join(name)))
        .filter(|&bytes| bytes > 0 && bytes < NO_LIMIT)
        .min()?;
    let used = number(&dir.join(names.used)).unwrap_or(0);
    let stat = small_file(&dir.join("memory.stat"), 32 * 1024).unwrap_or_default();
    let file_pages = stat
        .lines()
        .filter_map(|line| line.split_once(' '))
        .filter(|(key, _)| names.file_pages.contains(key))
        .filter_map(|(_, value)| value.trim().parse::<u64>().ok())
        .fold(0, u64::saturating_add);
    Some(GroupMemory {
        limit,
        free: limit.saturating_sub(used.saturating_sub(file_pages)).max(1),
    })
}

/// The number in a small file. `max` (version 2 for "no limit") and anything else that is not a number give `None`.
fn number(path: &Path) -> Option<u64> {
    small_file(path, 64)?.trim().parse().ok()
}

/// The first `most` bytes of a text file.
fn small_file(path: &Path, most: u64) -> Option<String> {
    let mut text = String::new();
    // SECURITY: bounded read, whatever is behind the path (CWE-400).
    std::fs::File::open(path)
        .ok()?
        .take(most)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    /// A folder that looks like `/sys/fs/cgroup` and is deleted at the end of the test.
    struct Mount(PathBuf);

    impl Mount {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("nexus-memory-limit-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("mount")).unwrap();
            Self(dir)
        }

        fn top(&self) -> PathBuf {
            self.0.join("mount")
        }

        fn put(&self, file: &str, text: &str) {
            let path = self.top().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
    }

    impl Drop for Mount {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn gib(limit: u64, free: u64) -> Option<GroupMemory> {
        Some(GroupMemory {
            limit: limit * GIB,
            free: free * GIB,
        })
    }

    #[test]
    fn a_container_of_version_2_sees_its_limit_and_what_is_left() {
        let m = Mount::new("v2");
        m.put("memory.max", &format!("{}\n", 16 * GIB));
        m.put("memory.high", "max\n");
        m.put("memory.current", &format!("{}\n", 10 * GIB));
        m.put(
            "memory.stat",
            &format!(
                "anon {}\nactive_file {}\ninactive_file {}\nfile_mapped 1\n",
                3 * GIB,
                6 * GIB,
                GIB
            ),
        );
        // 10 GiB are used, but 7 GiB of them are pages of files that the kernel can drop.
        assert_eq!(tightest("0::/\n", &m.top()), gib(16, 13));
        // The group next to the limit that slows a process down.
        m.put("memory.high", &format!("{}\n", 12 * GIB));
        assert_eq!(tightest("0::/\n", &m.top()), gib(12, 9));
    }

    #[test]
    fn the_tightest_group_on_the_way_to_the_top_decides() {
        let m = Mount::new("nested");
        m.put("system.slice/memory.max", &format!("{}", 8 * GIB));
        m.put("system.slice/memory.current", &format!("{}", 7 * GIB));
        m.put(
            "system.slice/nexus.service/memory.max",
            &format!("{}", 12 * GIB),
        );
        m.put(
            "system.slice/nexus.service/memory.current",
            &format!("{}", 2 * GIB),
        );
        let groups = "0::/system.slice/nexus.service\n";
        // The slice has the smaller limit, and its other services leave 1 GiB.
        assert_eq!(tightest(groups, &m.top()), gib(8, 1));
        // A process of another slice is not affected.
        assert_eq!(tightest("0::/user.slice\n", &m.top()), None);
    }

    #[test]
    fn version_1_is_read_where_its_folder_is() {
        let m = Mount::new("v1");
        m.put("memory/memory.limit_in_bytes", "9223372036854771712\n");
        m.put(
            "memory/box/run/memory.limit_in_bytes",
            &format!("{}\n", 14 * GIB),
        );
        m.put(
            "memory/box/run/memory.usage_in_bytes",
            &format!("{}\n", 6 * GIB),
        );
        m.put(
            "memory/box/run/memory.stat",
            &format!(
                "active_file 1\ntotal_active_file {}\ntotal_inactive_file {}\n",
                3 * GIB,
                GIB
            ),
        );
        let groups = "9:name=systemd:/\n4:memory:/box/run\n1:cpu:/\n0::/\n";
        assert_eq!(tightest(groups, &m.top()), gib(14, 12));
        // No limit anywhere: the number near 2^63 is not one.
        assert_eq!(tightest("4:memory:/\n", &m.top()), None);
        // A container that sees only its own part of the tree: the folder with its name is missing, the top has the limit.
        m.put("memory/memory.limit_in_bytes", &format!("{}\n", 4 * GIB));
        assert_eq!(
            tightest("4:cpu,memory:/docker/0123abcd\n", &m.top()),
            gib(4, 4)
        );
    }

    #[test]
    fn a_name_cannot_lead_out_of_the_mount() {
        let m = Mount::new("escape");
        // A smaller limit beside the mount, where only a name with `..` would find it.
        std::fs::create_dir_all(m.0.join("other")).unwrap();
        std::fs::write(m.0.join("other/memory.max"), "4096").unwrap();
        for name in ["/../other", "/a/../../other", "../other"] {
            assert_eq!(tightest(&format!("0::{name}\n"), &m.top()), None, "{name}");
            assert_eq!(below_top(name), PathBuf::new());
        }
        m.put("memory.max", &format!("{}", 2 * GIB));
        assert_eq!(tightest("0::/../other\n", &m.top()), gib(2, 2));
    }

    #[test]
    fn strange_files_count_as_no_limit() {
        let m = Mount::new("strange");
        for text in [
            "",
            "max",
            "0",
            "-5",
            "12 GiB",
            "99999999999999999999999",
            "\0\0",
        ] {
            m.put("memory.max", text);
            assert_eq!(tightest("0::/\n", &m.top()), None, "{text:?}");
        }
        // Lines that are not three fields, and a file that is not there.
        assert_eq!(tightest("", &m.top()), None);
        assert_eq!(tightest("memory\n::\n0:memory\n", &m.top()), None);
        assert_eq!(tightest("0::/\n", &m.top().join("missing")), None);
        // More nested than anything real: the walk ends.
        let deep = "/x".repeat(500);
        assert_eq!(tightest(&format!("0::{deep}\n"), &m.top()), None);
    }

    #[test]
    fn a_full_group_has_almost_nothing_left_instead_of_an_unknown_amount() {
        let m = Mount::new("full");
        m.put("memory.max", &format!("{GIB}"));
        m.put("memory.current", &format!("{}", 2 * GIB));
        let full = tightest("0::/\n", &m.top()).unwrap();
        assert_eq!((full.limit, full.free), (GIB, 1));
    }

    #[test]
    fn limits_only_lower_what_the_computer_has() {
        let g = GroupMemory { limit: 8, free: 5 };
        assert_eq!(g.lower(64, 40), (8, 5));
        assert_eq!(g.lower(4, 3), (4, 3));
        // An unknown amount becomes the limit.
        assert_eq!(g.lower(0, 0), (8, 5));
        // And on this computer, whatever its limits are.
        let (total, available) = within_limits(64 * GIB, 32 * GIB);
        assert!(total > 0 && total <= 64 * GIB);
        assert!(available > 0 && available <= 32 * GIB);
    }
}
