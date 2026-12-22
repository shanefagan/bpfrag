// SPDX-License-Identifier: MIT
// Copyright (C) 2025-2026 Shane Fagan

//! `bpfrag --report`: everything useful for a bug report, as Markdown to
//! paste into a GitHub issue: the bpfrag sections below, the service, the
//! qdiscs (CAKE's tin counters), the restore journal and the log.
//!
//! The bpfrag sections (`--check`, `--selftest`, `--monitor`,
//! `--dump-config`) run this same binary as a child process, so a crash in
//! one of them (an illegal instruction, say) shows up in the report instead
//! of ending it. The hostname, user names in home paths, and IP and MAC
//! addresses are replaced before anything is printed.

use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

use crate::util::{is_root, read_trim};

/// Journal lines to include from the current boot.
const LOG_LINES: &str = "300";

/// Run `prog args`, returning its stdout and stderr together, plus a note
/// if it failed or couldn't be started.
fn run(prog: &Path, args: &[&str]) -> String {
    match Command::new(prog).args(args).output() {
        Ok(out) => {
            let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
            let err = String::from_utf8_lossy(&out.stderr);
            if !err.trim().is_empty() {
                if !s.is_empty() && !s.ends_with('\n') {
                    s.push('\n');
                }
                s += &err;
            }
            if !out.status.success() {
                let _ = write!(s, "\n(exited with {})", out.status);
            }
            s
        }
        Err(e) => format!("(could not run {}: {e})", prog.display()),
    }
}

fn section(out: &mut String, title: &str, body: &str) {
    let body = body.trim_end();
    let body = if body.is_empty() { "(nothing)" } else { body };
    let _ = write!(out, "### {title}\n\n```\n{body}\n```\n\n");
}

/// `PRETTY_NAME` from os-release.
fn os_name() -> String {
    ["/etc/os-release", "/usr/lib/os-release"]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| {
            t.lines().find_map(|l| {
                l.strip_prefix("PRETTY_NAME=")
                    .map(|v| v.trim_matches('"').to_string())
            })
        })
        .unwrap_or_else(|| "unknown".into())
}

fn cpu_model() -> String {
    std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|t| {
            t.lines().find_map(|l| {
                l.strip_prefix("model name")
                    .map(|v| v.trim_start_matches([' ', '\t', ':']).to_string())
            })
        })
        .unwrap_or_else(|| "unknown".into())
}

pub fn run_report(config: Option<&Path>, run_dir: &Path) -> String {
    let me = std::env::current_exe().unwrap_or_else(|_| "bpfrag".into());
    let cfg_args: Vec<&str> = match config.and_then(Path::to_str) {
        Some(c) => vec!["--config", c],
        None => vec![],
    };
    let with_cfg_args = |flags: &[&str]| -> String {
        let mut a = cfg_args.clone();
        a.extend_from_slice(flags);
        run(&me, &a)
    };
    let with_cfg = |flag: &str| with_cfg_args(&[flag]);

    let mut out = String::new();
    let _ = write!(
        out,
        "## bpfrag report\n\n\
         The hostname, user names, and IP and MAC addresses are replaced. \
         Read it through before posting.\n\n\
         - bpfrag: {}\n- OS: {}\n- kernel: {}\n- CPU: {}\n- run as root: {}\n\n",
        env!("CARGO_PKG_VERSION"),
        os_name(),
        read_trim("/proc/sys/kernel/osrelease").unwrap_or_default(),
        cpu_model(),
        if is_root() {
            "yes"
        } else {
            "no (some sections are incomplete)"
        },
    );

    section(&mut out, "bpfrag --check", &with_cfg("--check"));
    let selftest = if is_root() {
        with_cfg("--selftest")
    } else {
        "(skipped: needs root)".into()
    };
    section(&mut out, "bpfrag --selftest", &selftest);
    section(
        &mut out,
        "bpfrag --monitor 0",
        // with the config: its run_dir is where the stats are
        &with_cfg_args(&["--monitor", "0"]),
    );
    section(
        &mut out,
        "Effective configuration",
        &with_cfg("--dump-config"),
    );

    let service = run(
        Path::new("systemctl"),
        &[
            "show",
            "bpfrag.service",
            "--property=UnitFileState,ActiveState,SubState,Result,ExecMainStatus,NRestarts",
        ],
    );
    section(&mut out, "Service", &service);

    // qdiscs, with CAKE's per-tin counters if CAKE is in use (does LE
    // traffic land in the Bulk tin?)
    section(
        &mut out,
        "tc -s qdisc",
        &run(Path::new("tc"), &["-s", "qdisc", "show"]),
    );

    let journal = run_dir.join("journal.json");
    let journal = match std::fs::read_to_string(&journal) {
        Ok(t) => t,
        Err(_) => "(none: no settings are currently changed)".into(),
    };
    section(&mut out, "Restore journal", &journal);

    let logs = run(
        Path::new("journalctl"),
        &[
            "-u",
            "bpfrag.service",
            "-b",
            "--no-pager",
            "-o",
            "short-iso",
            "-n",
            LOG_LINES,
        ],
    );
    section(&mut out, "Log (this boot)", &logs);

    let host = read_trim("/proc/sys/kernel/hostname").unwrap_or_default();
    redact(&out, &host)
}

/// Replace what identifies the machine or its network: the hostname, with
/// or without its domain, the user part of `/home/<user>` and
/// `/run/media/<user>` paths, and IPv4, IPv6 and MAC addresses.
pub fn redact(text: &str, hostname: &str) -> String {
    let mut s = text.to_string();
    let short = hostname.split('.').next().unwrap_or("");
    let mut done: Vec<String> = Vec::new();
    for name in [hostname, short] {
        // As it is, and as mDNS and NetBIOS write it. Not in any case: a
        // host left at its distribution's default ("cachyos") would take
        // the report's "CachyOS" with it.
        for n in [
            name.to_string(),
            name.to_ascii_lowercase(),
            name.to_ascii_uppercase(),
        ] {
            if !done.contains(&n) {
                s = replace_host(&s, &n);
                done.push(n);
            }
        }
    }
    let s = redact_user(&redact_user(&s, "/home/"), "/media/");
    let s = redact_dashed_macs(&s);
    let mut out = String::with_capacity(s.len());
    let mut token = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '%' | '/') {
            token.push(c);
        } else {
            out += &redact_token(&token);
            token.clear();
            out.push(c);
        }
    }
    out += &redact_token(&token);
    out
}

/// The top of the sysctl tree: `vm.dirty_ratio` on a host called "vm" is
/// the sysctl, not the host with its domain.
const SYSCTL_ROOTS: &[&str] = &["abi", "debug", "dev", "fs", "kernel", "net", "user", "vm"];

/// Replace `word` where it isn't part of a longer name (so a host called
/// "arch" doesn't turn `x86_64-arch` into `x86_64-<host>`), together with
/// the domain after it: "shane-pc.lan", "shane-pc.local".
fn replace_host(s: &str, word: &str) -> String {
    if word.is_empty() {
        return s.to_string();
    }
    let is_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/');
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find(word) {
        let before = if i > 0 {
            rest[..i].chars().last()
        } else {
            out.chars().last()
        };
        let tail = &rest[i + word.len()..];
        out += &rest[..i];
        let domain = domain_len(tail);
        let after = tail[domain..].chars().next();
        let part_of_a_name = before.is_some_and(is_name)
            // a full stop after it is punctuation, not a name
            || after.is_some_and(|c| c != '.' && is_name(c))
            || (domain > 0 && SYSCTL_ROOTS.contains(&word));
        if part_of_a_name {
            out += word;
            rest = tail;
        } else {
            out += "<host>";
            rest = &tail[domain..];
        }
    }
    out + rest
}

/// The length of the domain a name goes on with (".lan", ".home.arpa"),
/// 0 if it doesn't.
fn domain_len(s: &str) -> usize {
    let mut len = 0;
    while let Some(label) = s[len..].strip_prefix('.') {
        let n = label
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
            .unwrap_or(label.len());
        if n == 0 {
            break;
        }
        len += 1 + n;
    }
    len
}

/// The directory after `root` is named after the user: /home/shane,
/// /run/media/shane (removable disks and game libraries on them).
fn redact_user(s: &str, root: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find(root) {
        out += &rest[..i + root.len()];
        rest = &rest[i + root.len()..];
        let end = rest
            .find(|c: char| c == '/' || c.is_whitespace() || c == '"' || c == '\'')
            .unwrap_or(rest.len());
        if end > 0 {
            out += "<user>";
        }
        rest = &rest[end..];
    }
    out + rest
}

/// MAC addresses written with dashes (aa-bb-cc-dd-ee-ff), which the tokens
/// below end at.
fn redact_dashed_macs(s: &str) -> String {
    const LEN: usize = 17;
    let b = s.as_bytes();
    let is_mac = |m: &[u8]| {
        m.iter().enumerate().all(|(i, c)| {
            if i % 3 == 2 {
                *c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
    };
    // part of something longer (a UUID, a version) if one of these is next
    let joined = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'-');
    let mut out = String::with_capacity(s.len());
    let (mut from, mut i) = (0, 0);
    while i + LEN <= b.len() {
        let alone = !joined(i.checked_sub(1).and_then(|p| b.get(p))) && !joined(b.get(i + LEN));
        if alone && is_mac(&b[i..i + LEN]) {
            out += &s[from..i];
            out += "<addr>";
            i += LEN;
            from = i;
        } else {
            i += 1;
        }
    }
    out + &s[from..]
}

/// systemd names a USB network adapter after its MAC address
/// (enx001122334455, wlx001122334455): its length if `t` starts with one.
fn mac_name_len(t: &str) -> Option<usize> {
    const LEN: usize = 15;
    let named = ["enx", "wlx", "wwx"].iter().any(|p| t.starts_with(p));
    let hex = t
        .get(3..LEN)
        .is_some_and(|m| m.bytes().all(|b| b.is_ascii_hexdigit()));
    let ends = t[LEN.min(t.len())..]
        .chars()
        .next()
        .is_none_or(|c| !c.is_ascii_alphanumeric());
    (named && hex && ends).then_some(LEN)
}

/// A token is an address if it is (an address followed by) a `/prefix`:
/// four dotted decimal octets, or hex groups joined by colons.
fn redact_token(t: &str) -> String {
    if let Some(n) = mac_name_len(t) {
        return format!("{}<addr>{}", &t[..3], &t[n..]);
    }
    // An IPv6 prefix ends in "::" (2001:db8:1::), which the punctuation
    // trim below would cut to a single colon and let through.
    let dotless = t.trim_end_matches('.');
    let v6 = dotless.split(['/', '%']).next().unwrap_or("");
    if v6.ends_with("::") && v6 != "::" && is_ipv6_or_mac(v6) {
        return format!("<addr>{}", &t[dotless.len()..]);
    }
    // Leading/trailing dots and colons are punctuation, not address.
    let core = t.trim_end_matches(['.', ':']);
    let tail = &t[core.len()..];
    let addr = core.split(['/', '%']).next().unwrap_or("");
    // 192.0.2.7:27015
    if let Some((ip, port)) = addr.rsplit_once(':') {
        if is_ipv4(ip) && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            return format!("<ip>:{port}{tail}");
        }
    }
    if is_ipv4(addr) {
        if addr == "127.0.0.1" || addr == "0.0.0.0" {
            return t.to_string();
        }
        return format!("<ip>{tail}");
    }
    if is_ipv6_or_mac(addr) {
        if addr == "::1" || addr == "::" {
            return t.to_string();
        }
        return format!("<addr>{tail}");
    }
    t.to_string()
}

fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u16>().is_ok_and(|n| n <= 255)
        })
}

/// IPv6 (`fe80::1`, `2001:db8:0:1::5`) or MAC (`aa:bb:cc:dd:ee:ff`). Clock
/// times like `19:02:43` have digits only and fewer groups, so they stay.
fn is_ipv6_or_mac(s: &str) -> bool {
    let colons = s.matches(':').count();
    if colons < 2
        || !s
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
    {
        return false;
    }
    let groups_ok = s.split(':').all(|g| g.len() <= 4 || is_ipv4(g));
    let has_letter = s.bytes().any(|b| b.is_ascii_alphabetic());
    groups_ok && (s.contains("::") || colons >= 5 || (has_letter && colons >= 3))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// xorshift64* for the property test below: reproducible by seed.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    fn some_address(r: &mut Rng) -> String {
        let h = |r: &mut Rng| format!("{:x}", r.below(0x10000));
        match r.below(7) {
            0 => format!(
                "{}.{}.{}.{}",
                1 + r.below(223),
                r.below(256),
                r.below(256),
                1 + r.below(254)
            ),
            1 => format!(
                "{}.{}.{}.{}:{}",
                1 + r.below(223),
                r.below(256),
                r.below(256),
                1 + r.below(254),
                r.below(65536)
            ),
            2 => (0..8).map(|_| h(r)).collect::<Vec<_>>().join(":"),
            3 => format!("2{:03x}:{}:{}::{}", r.below(0x1000), h(r), h(r), h(r)),
            4 => format!("fe80::{}:{}%eno1", h(r), h(r)),
            5 => format!("2{:03x}:{}:{}::", r.below(0x1000), h(r), h(r)),
            _ => (0..6)
                .map(|_| format!("{:02x}", r.below(256)))
                .collect::<Vec<_>>()
                .join(":"),
        }
    }

    #[test]
    fn no_address_survives_redaction() {
        let seps = [
            " ", ", ", "=", "\t", "(", ")", "[", "]", "/24 ", "/64\n", ". ", ": ", "\"", "'",
            " via ", "\n",
        ];
        let mut r = Rng(0x5eed_0fb9_f7a6);
        for round in 0..3000 {
            let mut text = String::new();
            let mut addrs = Vec::new();
            for _ in 0..1 + r.below(6) {
                text += seps[r.below(seps.len() as u64) as usize];
                let a = some_address(&mut r);
                text += &a;
                addrs.push(a);
                text += seps[r.below(seps.len() as u64) as usize];
            }
            let out = redact(&text, "myhost");
            for a in &addrs {
                // the address itself, without a port or zone after it
                let core = a.split(['%']).next().unwrap();
                let core = core
                    .rsplit_once(':')
                    .filter(|_| core.contains('.'))
                    .map_or(core, |(ip, _)| ip);
                assert!(
                    !out.contains(core),
                    "round {round}: {core} survived in {out:?} (from {text:?})"
                );
            }
        }
    }

    #[test]
    fn addresses_and_names_are_replaced() {
        let t = "gamer-pc bpfrag[812]: peer 192.168.1.20:27015, server 2a01:4f8:c0c:1::5/64 \
                 via fe80::1%eno1 mac aa:bb:cc:dd:ee:ff, file /home/shane/.config/x";
        let r = redact(t, "gamer-pc");
        assert_eq!(
            r,
            "<host> bpfrag[812]: peer <ip>:27015, server <addr> \
             via <addr> mac <addr>, file /home/<user>/.config/x"
        );
    }

    #[test]
    fn hostname_only_as_a_whole_name() {
        assert_eq!(
            redact("arch: x86_64-arch archive arch", "arch"),
            "<host>: x86_64-arch archive <host>"
        );
        assert_eq!(redact("vm vm.dirty_ratio", "vm"), "<host> vm.dirty_ratio");
    }

    #[test]
    fn a_hostname_goes_with_its_domain_and_in_capitals() {
        let r = |t| redact(t, "shane-pc");
        assert_eq!(r("shane-pc.lan is up"), "<host> is up");
        assert_eq!(r("at shane-pc.home.arpa: hi"), "at <host>: hi");
        assert_eq!(r("SHANE-PC and shane-pc.local."), "<host> and <host>.");
        assert_eq!(r("shane-pc."), "<host>.");
        // the hostname itself can have the domain
        assert_eq!(
            redact("pc1.example.org or pc1", "pc1.example.org"),
            "<host> or <host>"
        );
        assert_eq!(
            redact("- OS: CachyOS\ncachyos kernel", "cachyos"),
            "- OS: CachyOS\n<host> kernel"
        );
    }

    #[test]
    fn users_disks_and_other_spellings_of_a_mac_are_replaced() {
        let r = |t| redact(t, "myhost");
        assert_eq!(
            r("/run/media/shane/Games/steamapps and /media/shane"),
            "/run/media/<user>/Games/steamapps and /media/<user>"
        );
        assert_eq!(r("mac aa-BB-cc-00-11-22."), "mac <addr>.");
        assert_eq!(r("é aa-bb-cc-00-11-22 é"), "é <addr> é");
        assert_eq!(
            r("enx001122aabbcc: up, wlx001122aabbcc"),
            "enx<addr>: up, wlx<addr>"
        );
        // not MACs
        for t in ["2026-12-22 aa-bb-cc-dd-ee", "aa-bb-cc-dd-ee-ff-00", "enx0"] {
            assert_eq!(r(t), t);
        }
    }

    #[test]
    fn times_versions_and_loopback_stay() {
        let t = "2026-10-27T19:02:43+0000 at 19:02:43, libbpf 1.7.0, 127.0.0.1 and ::1, \
                 kernel 6.18.44-fc-v165, ratio 10:1";
        assert_eq!(redact(t, ""), t);
    }
}
