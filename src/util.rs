// SPDX-License-Identifier: MIT
// Copyright (C) 2025-2026 Shane Fagan

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// ASCII case-insensitive glob with `*` (any run) and `?` (any byte).
/// Works on bytes and allocates nothing; process names are short and the
/// patterns are plain ASCII.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// First pattern in `patterns` matching any of `names`.
pub fn first_match<'a>(patterns: &'a [String], names: &[&str]) -> Option<&'a str> {
    patterns.iter().find_map(|p| {
        names
            .iter()
            .any(|n| !n.is_empty() && glob_match(p, n))
            .then_some(p.as_str())
    })
}

/// "2026-10-29_19-28-31" in local time for a Unix time (for file names).
pub fn local_stamp(unix: i64) -> String {
    let t = unix as libc::time_t;
    // SAFETY: localtime_r only writes the tm we hand it.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return unix.to_string();
    }
    format!(
        "{:04}-{:02}-{:02}_{:02}-{:02}-{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

/// The most of a process's command line or environment that's read. A
/// normal one is a few KiB; the kernel allows megabytes, and any program
/// can ask for them.
pub const PROC_MAX: usize = 1024 * 1024;

/// A `/proc/<pid>` file of NUL-ended strings (cmdline, environ), up to
/// `max` bytes: a longer one ends after its last whole string, so half a
/// Steam app id is never taken for one.
pub fn read_strings(path: impl AsRef<Path>, max: usize) -> io::Result<Vec<u8>> {
    let mut b = Vec::new();
    fs::File::open(path)?
        .take(max as u64 + 1)
        .read_to_end(&mut b)?;
    if b.len() > max {
        b.truncate(max);
        let whole = b.iter().rposition(|c| *c == 0).map_or(0, |i| i + 1);
        b.truncate(whole);
    }
    Ok(b)
}

pub fn read_trim(path: impl AsRef<Path>) -> io::Result<String> {
    Ok(fs::read_to_string(path)?.trim().to_string())
}

pub fn write_str(path: impl AsRef<Path>, value: &str) -> io::Result<()> {
    fs::write(path, value.as_bytes())
}

/// Collapse whitespace so "4096\t131072  6291456" == "4096 131072 6291456".
pub fn norm_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn sysctl_path(key: &str) -> Option<PathBuf> {
    let ok = !key.is_empty()
        && !key.contains("..")
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    ok.then(|| PathBuf::from("/proc/sys").join(key.replace('.', "/")))
}

pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_are_read_whole_or_not_at_all() {
        let p = std::env::temp_dir().join(format!("bpfrag-strings-{}", std::process::id()));
        fs::write(&p, b"ab\0cde\0fgh\0").unwrap();
        let read = |max| String::from_utf8(read_strings(&p, max).unwrap()).unwrap();
        assert_eq!(read(11), "ab\0cde\0fgh\0", "all of it fits");
        assert_eq!(read(10), "ab\0cde\0");
        assert_eq!(read(7), "ab\0cde\0");
        assert_eq!(read(2), "");
        fs::remove_file(&p).unwrap();
        assert!(read_strings(&p, 10).is_err());
    }

    #[test]
    fn globbing() {
        assert!(glob_match("steam", "Steam"));
        assert!(!glob_match("steam", "steamwebhelper"));
        assert!(glob_match("steam*", "steamwebhelper"));
        assert!(glob_match("*.exe", "eldenring.exe"));
        assert!(glob_match("pressure-vessel*", "pressure-vessel-wrap"));
        assert!(glob_match("chrom?um", "chromium"));
        assert!(!glob_match("discord", "discordo"));
        assert!(glob_match("*", ""));
        assert!(glob_match("ISOLATED WEB CO", "Isolated Web Co"));
        assert!(!glob_match("a*b", "acd"));
        assert!(glob_match("*.EXE", "Overwatch.exe"));
    }

    #[test]
    fn sysctl_paths() {
        assert_eq!(
            sysctl_path("net.core.rmem_max").unwrap(),
            PathBuf::from("/proc/sys/net/core/rmem_max")
        );
        assert!(sysctl_path("../../etc/shadow").is_none());
        assert!(sysctl_path("net core").is_none());
    }

    #[test]
    fn whitespace() {
        assert_eq!(norm_ws("4096\t131072  6291456\n"), "4096 131072 6291456");
    }
}
