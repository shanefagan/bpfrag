// SPDX-License-Identifier: MIT
// Copyright (C) 2025-2026 Shane Fagan

//! "Is this process a game?"  Traffic alone can't answer that: a Discord call
//! is a steady 50 pkt/s UDP stream too. The original bpftune patches learned
//! this the hard way (QUIC bursts, torrents, voice chat), and grew launcher
//! lineage checks. Here every candidate is a specific process (the BPF side
//! counts per tgid), so we can look at who it really is.
//!
//! Signals, strongest first:
//!
//! ```text
//! BPFRAG_GAME=1/0 in the environment     explicit tag (Steam launch options)
//! allow / deny globs on comm + exe name   user + built-in lists
//! SteamAppId / SteamGameId                anything Steam launched
//! LD_PRELOAD with gamemode / MangoHud     people only use these on games
//! exe/cmdline inside a game library       steamapps/common, ~/Games, ...
//! Wine / Proton                           wine* binary, or argv[0] is an .exe
//! an ancestor that is a launcher          reaper, gamescope, lutris, umu...
//! ```
//!
//! [`ProcfsLookup`] wraps the classifier with a cache for the daemon.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use super::ProcessLookup;
use crate::config::Classify;
use crate::util::{PROC_MAX, first_match, read_strings};

/// Which end of a game stream a process is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    /// The game's picture arrives here (chiaki-ng, Moonlight).
    Client,
    /// The game runs here and its picture goes out (Sunshine).
    Host,
}

impl std::fmt::Display for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Stream::Client => "streaming client",
            Stream::Host => "streaming host",
        })
    }
}

/// The classifier's answer, with the signal that decided it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Game(String),
    /// A game streaming client or host: tuned like a game, though its
    /// traffic is video, not netcode.
    Stream(Stream, String),
    /// Ruled out on purpose: a deny list entry or BPFRAG_GAME=0.
    Excluded(String),
    /// No game signals found.
    NotGame(String),
}

impl Verdict {
    pub fn reason(&self) -> &str {
        match self {
            Verdict::Game(r)
            | Verdict::Stream(_, r)
            | Verdict::Excluded(r)
            | Verdict::NotGame(r) => r,
        }
    }

    /// `game: <why>` / `not a game: <why>`, for status output.
    pub fn describe(&self) -> String {
        match self {
            Verdict::Game(r) => format!("game: {r}"),
            Verdict::Stream(_, r) => format!("game stream: {r}"),
            Verdict::Excluded(r) | Verdict::NotGame(r) => format!("not a game: {r}"),
        }
    }

    #[cfg(test)]
    pub fn is_game(&self) -> bool {
        matches!(self, Verdict::Game(_))
    }
}

#[derive(Clone, Debug, Default)]
pub struct ProcInfo {
    pub ppid: u32,
    /// Real user id, from `/proc/<pid>/status`.
    pub uid: Option<u32>,
    pub comm: String,
    pub exe: String,
    pub cwd: String,
    pub cmdline: String,
    pub args: Vec<String>,
    pub environ: Vec<(String, String)>,
    pub start_time: u64,
}

impl ProcInfo {
    pub fn exe_name(&self) -> &str {
        self.exe.rsplit('/').next().unwrap_or("")
    }
    pub fn env(&self, key: &str) -> Option<&str> {
        self.environ
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
    /// The best human-readable name. A game's main thread is often called
    /// something like "MainThrd", so prefer, in order: the Steam title from
    /// the library's appmanifest, the Windows .exe a Wine process runs, the
    /// process name.
    pub fn display_name(&self) -> String {
        let raw = if let Some(t) = self.steam_title() {
            t
        } else if let Some(e) = self.wine_exe() {
            e
        } else if !self.comm.is_empty() {
            self.comm.clone()
        } else {
            self.exe_name().to_string()
        };
        clean_name(&raw)
    }

    /// Paths that may sit inside a Steam library: cwd, exe, and every
    /// argument (Windows paths under Proton are Z:\home\...).
    fn path_candidates(&self) -> impl Iterator<Item = String> + '_ {
        [self.cwd.clone(), self.exe.clone()]
            .into_iter()
            .chain(self.args.iter().map(|a| {
                let a = a.replace('\\', "/");
                match a.get(..2) {
                    Some(d) if d.eq_ignore_ascii_case("z:") => a[2..].to_string(),
                    _ => a,
                }
            }))
            .filter(|p| p.starts_with('/'))
    }

    /// See [`ProcfsLookup::app_id`].
    pub fn app_id(&self) -> u32 {
        ["SteamAppId", "SteamGameId"]
            .iter()
            .filter_map(|k| self.env(k))
            .find_map(|v| v.parse::<u32>().ok().filter(|n| *n != 0))
            .unwrap_or(0)
    }

    fn steam_title(&self) -> Option<String> {
        let id = ["SteamAppId", "SteamGameId"]
            .iter()
            .filter_map(|k| self.env(k))
            .find(|v| !v.is_empty() && *v != "0" && v.bytes().all(|b| b.is_ascii_digit()))?;
        for p in self.path_candidates() {
            // ASCII-only lowercasing keeps byte offsets valid for slicing `p`
            let lower = p.to_ascii_lowercase();
            let Some(i) = lower
                .find("/steamapps/")
                .or_else(|| lower.ends_with("/steamapps").then(|| lower.len() - 10))
            else {
                continue;
            };
            let manifest =
                Path::new(&p[..i + "/steamapps".len()]).join(format!("appmanifest_{id}.acf"));
            if let Some(name) = manifest_name(&manifest, self.uid) {
                return Some(name);
            }
        }
        None
    }

    /// Tagged `BPFRAG_OBSERVE=1`: its traffic is logged.
    pub fn observe_tagged(&self) -> bool {
        self.env(super::tagged::VAR).and_then(truthy) == Some(true)
    }

    /// The program itself: the Windows .exe a Wine process runs, or the
    /// process name. Tells a game apart from its launcher or helpers when
    /// they share a display name.
    pub fn program(&self) -> String {
        self.wine_exe().unwrap_or_else(|| {
            if self.comm.is_empty() {
                self.exe_name().to_string()
            } else {
                self.comm.clone()
            }
        })
    }

    /// The names lists are matched against: comm, the executable's name
    /// and, under Wine, the Windows program's (with and without .exe): a
    /// Wine process's comm and executable can be "wine64-preloader" or a
    /// thread's name, so a deny entry like "battle.net*" would miss it.
    fn list_names(&self) -> Vec<String> {
        let mut v = vec![self.comm.clone(), self.exe_name().to_string()];
        if let Some(w) = self.wine_exe() {
            v.push(format!("{w}.exe"));
            v.push(w);
        }
        v
    }

    fn wine_exe(&self) -> Option<String> {
        let a = self.args.iter().find(|a| is_exe(a))?;
        let base = a.rsplit(['/', '\\']).next()?;
        let stem = &base[..base.len() - 4];
        (!stem.is_empty()).then(|| stem.to_string())
    }
}

/// Longest name shown for a process.
const NAME_MAX: usize = 64;

/// A process's name made safe to log, publish and write to files. It comes
/// from the process's own command line or a manifest in its user's home,
/// so any local user can put anything in it: a newline would forge journal
/// lines ("settings restored"), terminal escapes would rewrite the screen
/// of whoever reads the log, bidirectional overrides would reorder what
/// they see. Those become spaces, runs of spaces one, and the whole is cut
/// to NAME_MAX characters.
pub fn clean_name(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(NAME_MAX * 4));
    let mut n = 0;
    for c in s.chars() {
        let bad = c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}');
        let c = if bad { ' ' } else { c };
        if c == ' ' && (out.is_empty() || out.ends_with(' ')) {
            continue;
        }
        if n == NAME_MAX {
            break;
        }
        out.push(c);
        n += 1;
    }
    let out = out.trim_end().to_string();
    if out.is_empty() { "game".into() } else { out }
}

fn is_exe(arg: &str) -> bool {
    arg.len() > 4 && arg.as_bytes()[arg.len() - 4..].eq_ignore_ascii_case(b".exe")
}

/// `"name"  "Deadlock"` from a Steam `appmanifest_<id>.acf`.
/// A Steam appmanifest is a few KiB; anything bigger isn't one.
const MANIFEST_MAX: u64 = 256 * 1024;

/// The game's title from a Steam appmanifest. The path comes from the
/// process's own arguments and working directory, so any user can point
/// it anywhere: only a small regular file is read, and opening doesn't
/// wait (a FIFO there would otherwise block the daemon, and /dev/zero
/// never ends). bpfrag can read any file, so it reads only one the
/// process's user owns or anyone may read: nothing it shows can come from
/// a file that user couldn't see.
fn manifest_name(path: &Path, uid: Option<u32>) -> Option<String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() || meta.len() > MANIFEST_MAX {
        return None;
    }
    if Some(meta.uid()) != uid && meta.mode() & 0o004 == 0 {
        return None;
    }
    let mut text = String::new();
    f.take(MANIFEST_MAX).read_to_string(&mut text).ok()?;
    text.lines().find_map(|l| {
        let parts: Vec<&str> = l.trim().split('"').collect();
        // ["", "name", "\t\t", "Deadlock", ""]
        (parts.len() >= 4 && parts[1] == "name" && !parts[3].is_empty())
            .then(|| parts[3].to_string())
    })
}

/// `/proc/<pid>/stat` field 22 (starttime), used to spot PID reuse.
pub fn start_time(root: &Path, pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(root.join(pid.to_string()).join("stat")).ok()?;
    let after = &stat[stat.rfind(')')? + 1..];
    // after ") " the fields start at #3 (state); starttime is #22
    after.split_whitespace().nth(19)?.parse().ok()
}

pub fn read_proc(root: &Path, pid: u32) -> Option<ProcInfo> {
    let dir = root.join(pid.to_string());
    let status = fs::read_to_string(dir.join("status")).ok()?;
    let mut info = ProcInfo::default();
    for line in status.lines() {
        if let Some(v) = line.strip_prefix("Name:") {
            info.comm = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("PPid:") {
            info.ppid = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("Uid:") {
            info.uid = v.split_whitespace().next().and_then(|u| u.parse().ok());
        }
    }
    info.exe = fs::read_link(dir.join("exe"))
        .map(|p| {
            p.to_string_lossy()
                .trim_end_matches(" (deleted)")
                .to_string()
        })
        .unwrap_or_default();
    info.cwd = fs::read_link(dir.join("cwd"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    info.args = read_strings(dir.join("cmdline"), PROC_MAX)
        .map(|b| {
            String::from_utf8_lossy(&b)
                .split('\0')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    info.cmdline = info.args.join(" ");
    info.environ = read_strings(dir.join("environ"), PROC_MAX)
        .map(|b| {
            b.split(|c| *c == 0)
                .filter_map(|kv| {
                    let kv = String::from_utf8_lossy(kv);
                    let (k, v) = kv.split_once('=')?;
                    Some((k.to_string(), v.to_string()))
                })
                .collect()
        })
        .unwrap_or_default();
    info.start_time = start_time(root, pid).unwrap_or(0);
    Some(info)
}

pub struct Classifier {
    root: std::path::PathBuf,
    allow: Vec<String>,
    deny: Vec<String>,
    /// The config's own deny entries: these rule out a streaming app too.
    own_deny: Vec<String>,
    launchers: Vec<String>,
    game_paths: Vec<String>,
    stream_clients: Vec<String>,
    stream_hosts: Vec<String>,
}

const MAX_LINEAGE: usize = 12;

pub(super) fn truthy(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "1" | "yes" | "true" | "on" => Some(true),
        "0" | "no" | "false" | "off" => Some(false),
        _ => None,
    }
}

impl Classifier {
    pub fn new(cfg: &Classify) -> Self {
        Self::with_root(cfg, "/proc")
    }

    pub fn with_root(cfg: &Classify, root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
            allow: cfg.allow.clone(),
            deny: cfg.deny_list(),
            own_deny: cfg.deny.clone(),
            launchers: cfg.launcher_list(),
            stream_clients: cfg.stream_client_list(),
            stream_hosts: cfg.stream_host_list(),
            game_paths: cfg
                .game_path_list()
                .iter()
                .map(|s| s.to_lowercase())
                .collect(),
        }
    }

    pub fn read(&self, pid: u32) -> Option<ProcInfo> {
        read_proc(&self.root, pid)
    }

    pub fn classify(&self, pid: u32) -> (Verdict, Option<ProcInfo>) {
        let Some(info) = self.read(pid) else {
            return (Verdict::NotGame("process gone".into()), None);
        };
        (self.classify_info(&info), Some(info))
    }

    pub fn classify_info(&self, p: &ProcInfo) -> Verdict {
        if p.exe.is_empty() && p.cmdline.is_empty() {
            return Verdict::NotGame("kernel thread".into());
        }
        let tagged = p.env("BPFRAG_GAME").and_then(truthy);
        if tagged == Some(false) {
            return Verdict::Excluded("tagged BPFRAG_GAME=0".into());
        }

        let owned = p.list_names();
        let names: Vec<&str> = owned.iter().map(String::as_str).collect();
        // Before the game signals: Steam's Remote Play client is launched
        // by Steam, and Sunshine and Parsec are on the deny list as games.
        let stream = first_match(&self.stream_clients, &names)
            .map(|pat| (Stream::Client, pat))
            .or_else(|| first_match(&self.stream_hosts, &names).map(|pat| (Stream::Host, pat)));
        if let Some((role, pat)) = stream {
            if let Some(d) = first_match(&self.own_deny, &names) {
                return Verdict::Excluded(format!("deny list '{d}'"));
            }
            return Verdict::Stream(role, format!("{role} '{pat}'"));
        }
        if tagged == Some(true) {
            return Verdict::Game("tagged BPFRAG_GAME=1".into());
        }
        if let Some(pat) = first_match(&self.allow, &names) {
            return Verdict::Game(format!("allow list '{pat}'"));
        }
        if let Some(pat) = first_match(&self.deny, &names) {
            return Verdict::Excluded(format!("deny list '{pat}'"));
        }

        for key in ["SteamGameId", "SteamAppId"] {
            if let Some(id) = p.env(key).filter(|id| !id.is_empty() && *id != "0") {
                return Verdict::Game(format!("Steam app {id}"));
            }
        }

        if let Some(preload) = p.env("LD_PRELOAD") {
            let pl = preload.to_lowercase();
            if pl.contains("gamemode") {
                return Verdict::Game("running under gamemode".into());
            }
            if pl.contains("mangohud") {
                return Verdict::Game("running with MangoHud".into());
            }
        }
        if p.env("MANGOHUD").and_then(truthy) == Some(true) {
            return Verdict::Game("running with MangoHud".into());
        }

        let exe_l = p.exe.to_lowercase();
        let cmd_l = p.cmdline.to_lowercase();
        if let Some(gp) = self
            .game_paths
            .iter()
            .find(|gp| exe_l.contains(gp.as_str()) || cmd_l.contains(gp.as_str()))
        {
            return Verdict::Game(format!("lives in a game library ({gp})"));
        }

        // Wine shows the Windows program as argv[0].
        if p.exe_name().starts_with("wine") || p.args.first().is_some_and(|a| is_exe(a)) {
            return Verdict::Game("Wine/Proton process".into());
        }

        // Walk up the family tree looking for a launcher.
        let mut ppid = p.ppid;
        for _ in 0..MAX_LINEAGE {
            if ppid <= 1 {
                break;
            }
            let Some(anc) = self.read(ppid) else { break };
            let anc_names = [anc.comm.as_str(), anc.exe_name()];
            if let Some(pat) = first_match(&self.launchers, &anc_names) {
                return Verdict::Game(format!("launched by {} ('{pat}')", anc.display_name()));
            }
            if anc.cmdline.contains("SteamLaunch") {
                return Verdict::Game("launched by Steam (SteamLaunch)".into());
            }
            ppid = anc.ppid;
        }

        Verdict::NotGame("no game signals".into())
    }
}

/// How long a verdict is reused before /proc is read again.
const VERDICT_TTL: Duration = Duration::from_secs(30);

/// One cached verdict. `start` (the process start time) tells a reused pid
/// apart from the process the verdict was for.
struct Cached {
    start: u64,
    verdict: Verdict,
    name: String,
    at: Instant,
}

/// The classifier over the real /proc, with a short-lived cache: the
/// daemon asks about the same handful of processes every second.
pub struct ProcfsLookup {
    classifier: Classifier,
    cache: HashMap<u32, Cached>,
}

impl ProcfsLookup {
    pub fn new(cfg: &Classify) -> Self {
        Self {
            classifier: Classifier::new(cfg),
            cache: HashMap::new(),
        }
    }

    /// Verdict and display name for `tgid`.
    pub fn lookup(&mut self, tgid: u32) -> (Verdict, String) {
        let start = start_time(Path::new("/proc"), tgid).unwrap_or(0);
        if let Some(c) = self
            .cache
            .get(&tgid)
            .filter(|c| c.start == start && c.at.elapsed() < VERDICT_TTL)
        {
            return (c.verdict.clone(), c.name.clone());
        }
        let (verdict, info) = self.classifier.classify(tgid);
        let name = info
            .map(|i| i.display_name())
            .unwrap_or_else(|| format!("pid {tgid}"));
        let cached = Cached {
            start,
            verdict: verdict.clone(),
            name: name.clone(),
            at: Instant::now(),
        };
        self.cache.insert(tgid, cached);
        if self.cache.len() > 512 {
            self.cache.retain(|_, c| c.at.elapsed() < VERDICT_TTL);
        }
        (verdict, name)
    }
}

impl ProcfsLookup {
    /// "Some Game (SomeGame-Win64, pid 4242)", or "randomd (pid
    /// 77)" when the program is what the process is called anyway.
    pub fn label(&self, tgid: u32) -> String {
        let Some(info) = self.classifier.read(tgid) else {
            return format!("pid {tgid}");
        };
        let (name, prog) = (info.display_name(), info.program());
        if prog.is_empty() || prog == name {
            format!("{name} (pid {tgid})")
        } else {
            format!("{name} ({prog}, pid {tgid})")
        }
    }

    /// The Steam app id from its environment (SteamAppId, else
    /// SteamGameId); 0 for anything Steam didn't launch, or a non-Steam
    /// game added to Steam (whose SteamGameId is a large shortcut id).
    pub fn app_id(&self, tgid: u32) -> u32 {
        self.classifier.read(tgid).map_or(0, |i| i.app_id())
    }

    /// Display name, and the names lists are matched against (comm, exe
    /// name). None if the process is gone.
    pub fn names(&self, tgid: u32) -> Option<(String, Vec<String>)> {
        let info = self.classifier.read(tgid)?;
        Some((info.display_name(), info.list_names()))
    }
}

impl ProcessLookup for ProcfsLookup {
    fn verdict(&mut self, tgid: u32) -> (Verdict, String) {
        self.lookup(tgid)
    }

    fn alive(&mut self, tgid: u32) -> bool {
        Path::new(&format!("/proc/{tgid}")).exists()
    }

    fn age_secs(&mut self, tgid: u32) -> Option<f64> {
        process_age(Path::new("/proc"), tgid)
    }
}

/// Seconds since the process started: its starttime (clock ticks since
/// boot) against the system's uptime.
pub fn process_age(root: &Path, pid: u32) -> Option<f64> {
    let start = start_time(root, pid)?;
    let uptime: f64 = fs::read_to_string(root.join("uptime"))
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    // SAFETY: sysconf has no preconditions
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    (hz > 0).then_some(uptime - start as f64 / hz as f64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    struct FakeProc {
        dir: std::path::PathBuf,
    }

    impl FakeProc {
        fn new(tag: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("bpfrag-test-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self { dir }
        }

        fn add(&self, pid: u32, ppid: u32, comm: &str, exe: &str, cmdline: &[&str], env: &[&str]) {
            let d = self.dir.join(pid.to_string());
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("status"), format!("Name:\t{comm}\nPPid:\t{ppid}\n")).unwrap();
            fs::write(
                d.join("stat"),
                format!("{pid} ({comm}) S {ppid} 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 4242 0 0"),
            )
            .unwrap();
            let mut f = fs::File::create(d.join("cmdline")).unwrap();
            for a in cmdline {
                f.write_all(a.as_bytes()).unwrap();
                f.write_all(&[0]).unwrap();
            }
            let mut f = fs::File::create(d.join("environ")).unwrap();
            for e in env {
                f.write_all(e.as_bytes()).unwrap();
                f.write_all(&[0]).unwrap();
            }
            if !exe.is_empty() {
                std::os::unix::fs::symlink(exe, d.join("exe")).unwrap();
            }
        }

        fn cwd(&self, pid: u32, cwd: &Path) {
            std::os::unix::fs::symlink(cwd, self.dir.join(pid.to_string()).join("cwd")).unwrap();
        }
    }

    impl Drop for FakeProc {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn classifier(fp: &FakeProc) -> Classifier {
        Classifier::with_root(&Classify::default(), &fp.dir)
    }

    /// Strings a hostile process might carry: multi-byte characters just
    /// before ".exe" or "/steamapps/", separators, and noise.
    fn hostile(r: &mut u64) -> String {
        let mut next = || {
            *r ^= *r << 13;
            *r ^= *r >> 7;
            *r ^= *r << 17;
            *r
        };
        let bits = [
            "ゼ",
            "é",
            "\u{202e}",
            "\n",
            "\t",
            ")",
            "(",
            " ",
            "/",
            "\\",
            ".exe",
            ".EXE",
            "x.exe",
            "/steamapps/",
            "/steamapps",
            "steamapps/common/",
            "Z:",
            "=",
            "\"",
            "\u{0}",
            "SteamAppId=",
            "12",
            "appmanifest_",
            ".acf",
            "A",
        ];
        (0..next() % 12)
            .map(|_| bits[(next() % bits.len() as u64) as usize])
            .collect()
    }

    #[test]
    fn hostile_process_data_never_panics() {
        let fp = FakeProc::new("hostile");
        let mut r = 0x9e37_79b9_7f4a_7c15u64;
        for pid in 1000..3000u32 {
            let comm = hostile(&mut r).replace(['\n', '\u{0}'], "");
            let exe = format!("/{}", hostile(&mut r)).replace('\u{0}', "");
            let args: Vec<String> = (0..3).map(|_| hostile(&mut r)).collect();
            let env = [format!("SteamAppId={}", hostile(&mut r)), hostile(&mut r)];
            let argv: Vec<&str> = args.iter().map(String::as_str).collect();
            let envv: Vec<&str> = env.iter().map(String::as_str).collect();
            fp.add(pid, 1, &comm, &exe, &argv, &envv);
            let c = classifier(&fp);
            let _ = c.classify(pid);
            if let Some(info) = c.read(pid) {
                let name = info.display_name();
                assert!(!name.chars().any(char::is_control), "{name:?}");
                assert!(name.chars().count() <= NAME_MAX, "{name:?}");
                let _ = info.list_names();
            }
            let _ = start_time(&fp.dir, pid);
            let _ = process_age(&fp.dir, pid);
        }
    }

    #[test]
    fn an_endless_environment_is_cut_at_a_whole_string() {
        let fp = FakeProc::new("endless");
        let junk = format!("JUNK={}", "x".repeat(PROC_MAX - 30));
        // SteamAppId straddles the cut: half of it would be another game's
        let env = ["FIRST=1", junk.as_str(), "SteamAppId=2694490", "LAST=1"];
        let long = "a".repeat(2 * PROC_MAX);
        fp.add(100, 1, "x", "/usr/bin/x", &["x", &long], &env);
        let info = classifier(&fp).read(100).unwrap();
        assert_eq!(info.args, ["x"], "the endless argument is left out");
        let names: Vec<&str> = info.environ.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(names, ["FIRST", "JUNK"], "half a SteamAppId was read");
    }

    #[test]
    fn steam_proton_game() {
        let fp = FakeProc::new("steam");
        fp.add(100, 1, "steam", "/usr/lib/steam/steam", &["steam"], &[]);
        fp.add(
            200,
            100,
            "reaper",
            "/usr/lib/steam/reaper",
            &["reaper", "SteamLaunch", "AppId=730"],
            &["SteamAppId=730"],
        );
        fp.add(
            300,
            200,
            "cs2",
            "/home/u/.steam/steamapps/common/cs2/cs2",
            &["cs2"],
            &["SteamAppId=730"],
        );
        let c = classifier(&fp);
        assert_eq!(c.classify(300).0, Verdict::Game("Steam app 730".into()));
        // the Steam client itself is not a game
        assert!(!c.classify(100).0.is_game());
    }

    #[test]
    fn manifests_must_be_small_regular_files() {
        let fp = FakeProc::new("manifest");
        let lib = fp.dir.join("lib/steamapps");
        fs::create_dir_all(&lib).unwrap();
        let good = lib.join("appmanifest_1.acf");
        fs::write(&good, "\"AppState\"\n{\n\t\"name\"\t\t\"Deadlock\"\n}\n").unwrap();
        assert_eq!(manifest_name(&good, None).as_deref(), Some("Deadlock"));
        // only the process's user's own, or one anyone may read
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let owner = fs::metadata(&good).unwrap().uid();
        fs::set_permissions(&good, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            manifest_name(&good, Some(owner)).as_deref(),
            Some("Deadlock")
        );
        assert_eq!(manifest_name(&good, Some(owner + 1)), None);
        assert_eq!(manifest_name(&good, None), None);
        // a FIFO: opening it must not wait for a writer
        let fifo = lib.join("appmanifest_2.acf");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert_eq!(manifest_name(&fifo, None), None);
        // a device that never ends
        let zero = lib.join("appmanifest_3.acf");
        std::os::unix::fs::symlink("/dev/zero", &zero).unwrap();
        assert_eq!(manifest_name(&zero, None), None);
        // too big to be a manifest
        let big = lib.join("appmanifest_4.acf");
        fs::write(&big, vec![b'x'; MANIFEST_MAX as usize + 1]).unwrap();
        assert_eq!(manifest_name(&big, None), None);
    }

    #[test]
    fn steam_app_ids() {
        let info = |env: &[(&str, &str)]| ProcInfo {
            environ: env
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            ..Default::default()
        };
        assert_eq!(info(&[("SteamAppId", "1422450")]).app_id(), 1422450);
        assert_eq!(info(&[("SteamGameId", "730")]).app_id(), 730);
        assert_eq!(
            info(&[("SteamAppId", "0"), ("SteamGameId", "2357570")]).app_id(),
            2357570
        );
        // a non-Steam game added to Steam: a shortcut id, not an app
        assert_eq!(info(&[("SteamGameId", "12345678901234567890")]).app_id(), 0);
        assert_eq!(info(&[]).app_id(), 0);
    }

    #[test]
    fn discord_is_not_a_game_even_from_a_launcher() {
        let fp = FakeProc::new("discord");
        fp.add(
            10,
            1,
            "gamescope",
            "/usr/bin/gamescope",
            &["gamescope"],
            &[],
        );
        fp.add(11, 10, "Discord", "/opt/discord/Discord", &["Discord"], &[]);
        let c = classifier(&fp);
        let v = c.classify(11).0;
        assert!(!v.is_game(), "{v:?}");
        assert!(v.reason().contains("deny"));
    }

    #[test]
    fn names_come_from_steam_manifest_or_wine_exe() {
        let fp = FakeProc::new("names");
        // a Steam library with Deadlock's manifest
        let lib = fp.dir.join("lib/steamapps");
        let game = lib.join("common/Deadlock/game/bin/win64");
        fs::create_dir_all(&game).unwrap();
        fs::write(
            lib.join("appmanifest_1422450.acf"),
            "\"AppState\"\n{\n\t\"appid\"\t\t\"1422450\"\n\t\"name\"\t\t\"Deadlock\"\n}\n",
        )
        .unwrap();
        let winpath = format!("Z:{}\\project8.exe", game.display()).replace('/', "\\");
        // found via cwd
        fp.add(
            10,
            1,
            "MainThrd",
            "/usr/bin/wine64-preloader",
            &[&winpath],
            &["SteamAppId=1422450"],
        );
        fp.cwd(10, &game);
        // found via the Z:\ argument only
        fp.add(
            11,
            1,
            "MainThrd",
            "/usr/bin/wine64-preloader",
            &[&winpath],
            &["SteamAppId=1422450"],
        );
        // no manifest: fall back to the .exe stem, then comm
        fp.add(
            12,
            1,
            "MainThrd",
            "/usr/bin/wine64-preloader",
            &["C:\\Games\\Overwatch.exe"],
            &[],
        );
        fp.add(
            13,
            1,
            "cs2",
            "/opt/cs2/cs2",
            &["/opt/cs2/cs2", "-steam"],
            &["SteamAppId=730"],
        );
        let c = classifier(&fp);
        assert_eq!(c.read(10).unwrap().display_name(), "Deadlock");
        assert_eq!(c.read(11).unwrap().display_name(), "Deadlock");
        assert_eq!(c.read(12).unwrap().display_name(), "Overwatch");
        assert_eq!(c.read(13).unwrap().display_name(), "cs2");
    }

    #[test]
    fn names_from_a_process_are_safe_to_log() {
        // a forged journal line, a terminal escape, a bidi override
        assert_eq!(
            clean_name("Deadlock\nNov 06 12:00:00 host bpfrag[1]: settings restored"),
            "Deadlock Nov 06 12:00:00 host bpfrag[1]: settings restored"
        );
        assert_eq!(clean_name("\u{1b}[2J\u{1b}[31mGame"), "[2J [31mGame");
        assert_eq!(clean_name("abc\u{202e}gpj.exe"), "abc gpj.exe");
        assert_eq!(clean_name("  \t\r\n "), "game");
        assert_eq!(clean_name(&"x".repeat(5000)).chars().count(), NAME_MAX);
        assert_eq!(clean_name("Counter-Strike 2"), "Counter-Strike 2");
        assert_eq!(clean_name("ゼルダ"), "ゼルダ");
    }

    #[test]
    fn deny_list_is_precise() {
        let fp = FakeProc::new("deny");
        fp.add(
            20,
            1,
            "SignalRgb",
            "/usr/bin/wine64-preloader",
            &["C:\\SignalRgb.exe"],
            &[],
        );
        fp.add(
            21,
            1,
            "signal-desktop",
            "/opt/Signal/signal-desktop",
            &["signal-desktop"],
            &[],
        );
        fp.add(22, 1, "Discord", "/opt/discord/Discord", &["Discord"], &[]);
        fp.add(23, 1, "brave", "/opt/brave/brave", &["brave"], &[]);
        // real games whose names start like denied apps
        fp.add(
            30,
            1,
            "SIGNALIS",
            "/usr/bin/wine64-preloader",
            &["Z:\\g\\SIGNALIS.exe"],
            &["SteamAppId=1262350"],
        );
        fp.add(
            31,
            1,
            "BravelyDefault",
            "/usr/bin/wine64-preloader",
            &["Z:\\g\\BravelyDefault2.exe"],
            &["SteamAppId=1219450"],
        );
        fp.add(
            32,
            1,
            "Zoombinis",
            "/opt/z/Zoombinis",
            &["Zoombinis"],
            &["SteamAppId=339910"],
        );
        let c = classifier(&fp);
        for pid in [20, 21, 22, 23] {
            let v = c.classify(pid).0;
            assert!(
                matches!(&v, Verdict::Excluded(r) if r.contains("deny")),
                "{pid}: {v:?}"
            );
        }
        for pid in [30, 31, 32] {
            assert!(c.classify(pid).0.is_game(), "{pid}");
        }
    }

    #[test]
    fn wine_and_lineage_and_tags() {
        let fp = FakeProc::new("misc");
        fp.add(
            20,
            1,
            "Overwatch.exe",
            "/usr/bin/wine64-preloader",
            &["Z:\\games\\Overwatch.exe"],
            &[],
        );
        fp.add(30, 1, "lutris", "/usr/bin/python3", &["lutris"], &[]);
        fp.add(31, 30, "bash", "/usr/bin/bash", &["bash"], &[]);
        fp.add(
            32,
            31,
            "nativegame",
            "/opt/nativegame/bin",
            &["/opt/nativegame/bin"],
            &[],
        );
        fp.add(
            40,
            1,
            "quake",
            "/usr/bin/quake",
            &["quake"],
            &["BPFRAG_GAME=1"],
        );
        fp.add(
            41,
            1,
            "firefox",
            "/usr/lib/firefox/firefox",
            &["firefox"],
            &["BPFRAG_GAME=1"],
        );
        fp.add(
            42,
            1,
            "cs2",
            "/opt/cs2/cs2",
            &["cs2"],
            &["SteamAppId=730", "BPFRAG_GAME=0"],
        );
        fp.add(50, 1, "randomd", "/usr/bin/randomd", &["randomd"], &[]);
        fp.add(
            52,
            1,
            "MainThrd",
            "/usr/bin/wine64-preloader",
            &["Z:\\g\\SomeGame-Win64.exe"],
            &["BPFRAG_OBSERVE=1"],
        );
        // a native tool that merely mentions an .exe is not Wine
        fp.add(51, 1, "7z", "/usr/bin/7z", &["7z", "x", "setup.exe"], &[]);
        fp.add(
            60,
            1,
            "game",
            "/usr/bin/game",
            &["game"],
            &["LD_PRELOAD=/usr/lib/libgamemodeauto.so.0"],
        );
        let c = classifier(&fp);
        assert_eq!(
            c.classify(20).0,
            Verdict::Game("Wine/Proton process".into())
        );
        assert!(c.classify(32).0.reason().contains("launched by lutris"));
        assert!(c.classify(40).0.is_game());
        // explicit tags beat the deny list and Steam
        assert!(c.classify(41).0.is_game());
        assert!(matches!(c.classify(42).0, Verdict::Excluded(_)));
        assert_eq!(c.classify(50).0, Verdict::NotGame("no game signals".into()));
        assert_eq!(c.classify(51).0, Verdict::NotGame("no game signals".into()));
        assert!(c.classify(60).0.reason().contains("gamemode"));
        assert!(!c.read(40).unwrap().observe_tagged());
        let tagged = c.read(52).unwrap();
        assert!(tagged.observe_tagged());
        assert_eq!(tagged.program(), "SomeGame-Win64");
        // the tag only asks for logging: the process is classified as usual
        assert_eq!(
            c.classify(52).0,
            Verdict::Game("Wine/Proton process".into())
        );
        assert_eq!(c.read(50).unwrap().program(), "randomd");
        assert!(!c.classify(999).0.is_game());
        // a store launcher under Wine, its comm a thread's name: the deny
        // list still knows it by the Windows program
        fp.add(
            70,
            1,
            "MainThrd",
            "/usr/bin/wine64-preloader",
            &["C:\\Program Files (x86)\\Ubisoft\\upc.exe"],
            &[],
        );
        assert!(
            matches!(c.classify(70).0, Verdict::Excluded(ref r) if r.contains("upc")),
            "{:?}",
            c.classify(70).0
        );
        assert_eq!(start_time(&fp.dir, 20), Some(4242));
        // started 4242 ticks after boot
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
        let up = 4242.0 / hz + 7.5;
        fs::write(fp.dir.join("uptime"), format!("{up:.2} 99.0\n")).unwrap();
        let age = process_age(&fp.dir, 20).unwrap();
        assert!((age - 7.5).abs() < 0.02, "{age}");
        assert_eq!(process_age(&fp.dir, 999), None);
    }

    #[test]
    fn streaming_apps_are_known_by_name() {
        let fp = FakeProc::new("streams");
        // chiaki-ng's flatpak, Steam's Remote Play client (its comm cut at
        // 15 characters, launched by Steam), Sunshine (a "not a game" on
        // the deny list), and Moonlight tagged BPFRAG_GAME=0
        fp.add(10, 1, "chiaki", "/app/bin/chiaki", &["chiaki"], &[]);
        fp.add(11, 1, "steam", "/usr/bin/steam", &["steam"], &[]);
        fp.add(
            12,
            11,
            "streaming_clien",
            "/home/u/.steam/ubuntu12_64/streaming_client",
            &["streaming_client"],
            &["SteamAppId=0"],
        );
        fp.add(13, 1, "sunshine", "/usr/bin/sunshine", &["sunshine"], &[]);
        fp.add(
            14,
            1,
            "moonlight",
            "/usr/bin/moonlight",
            &["moonlight"],
            &["BPFRAG_GAME=0"],
        );
        let c = classifier(&fp);
        assert_eq!(
            c.classify(10).0,
            Verdict::Stream(Stream::Client, "streaming client 'chiaki*'".into())
        );
        assert!(matches!(
            c.classify(12).0,
            Verdict::Stream(Stream::Client, _)
        ));
        assert_eq!(
            c.classify(13).0,
            Verdict::Stream(Stream::Host, "streaming host 'sunshine'".into())
        );
        assert!(matches!(c.classify(14).0, Verdict::Excluded(_)));
        // the config's own deny list rules one out
        let cfg = Classify {
            deny: vec!["chiaki*".into()],
            ..Default::default()
        };
        let c = Classifier::with_root(&cfg, &fp.dir);
        assert!(matches!(c.classify(10).0, Verdict::Excluded(_)));
        // and its own lists add one
        fp.add(15, 1, "mystream", "/usr/bin/mystream", &["mystream"], &[]);
        let cfg = Classify {
            stream_hosts: vec!["mystream".into()],
            ..Default::default()
        };
        let c = Classifier::with_root(&cfg, &fp.dir);
        assert!(matches!(c.classify(15).0, Verdict::Stream(Stream::Host, _)));
    }
}
