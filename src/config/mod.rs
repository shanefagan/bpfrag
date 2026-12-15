// SPDX-License-Identifier: MIT
// Copyright (C) 2025-2026 Shane Fagan

//! Configuration: compiled-in defaults ([`builtin`]), optionally
//! overridden by a TOML file (default /etc/bpfrag/bpfrag.toml), then by
//! command line flags. Every key is optional; anything left out keeps its
//! default.
//!
//! The file's `[tier.*]` tables are overrides merged onto the built-in
//! profiles ([`TierOverride`]), and `--dump-config` writes the merged
//! result back out in the same shape.

mod builtin;

pub use builtin::{
    BPFTUNE_SYSCTLS, BUILTIN_BULK_ALWAYS, BUILTIN_BULK_NEVER, BUILTIN_DENY, BUILTIN_GAME_PATHS,
    BUILTIN_LAUNCHERS, BUILTIN_STREAM_CLIENTS, BUILTIN_STREAM_HOSTS, builtin_profiles,
};

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};

pub const DEFAULT_CONFIG: &str = "/etc/bpfrag/bpfrag.toml";

/// How hard a match is running, from its smoothed packet rate. Ordered, so
/// `Intense > Competitive > Casual`.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    #[default]
    Casual,
    Competitive,
    Intense,
}

impl Tier {
    pub fn name(self) -> &'static str {
        match self {
            Tier::Casual => "CASUAL",
            Tier::Competitive => "COMPETITIVE",
            Tier::Intense => "INTENSE",
        }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.name())
    }
}

/// Sharing sysctls with bpftune.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum BpftuneMode {
    /// Yield bpftune's sysctls while bpftune is running.
    #[default]
    Auto,
    /// Never touch bpftune's sysctls.
    Yield,
    /// Write them anyway (bpftune then disables its own tuners).
    Ignore,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct General {
    /// Where the stats file and the restore journal live (tmpfs, so a
    /// reboot clears it together with the sysctls it describes).
    pub run_dir: String,
    /// What has to survive a reboot: today's `[experiment]` pick.
    pub state_dir: String,
    pub bpftune: BpftuneMode,
    /// Publish the read-only D-Bus interface (src/bus.rs).
    pub dbus: bool,
}

impl Default for General {
    fn default() -> Self {
        Self {
            run_dir: "/run/bpfrag".into(),
            state_dir: "/var/lib/bpfrag".into(),
            bpftune: BpftuneMode::Auto,
            dbus: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Detect {
    /// Smoothed packets/s (tx+rx) before a process looks like live netcode.
    pub min_pps: u32,
    /// Each direction must carry at least this much: games both send input
    /// and receive snapshots, one-way streams (mDNS, DNS bursts) don't.
    pub min_dir_pps: u32,
    /// Tier thresholds (smoothed pps) and the hysteresis margin around them.
    pub competitive_pps: u32,
    pub intense_pps: u32,
    pub margin: u32,
    /// A window at or below this is "quiet".
    pub idle_pps: u32,
    /// Consecutive steady windows needed to start a session.
    pub steady_windows: u32,
    /// Windows used for smoothing / jitter.
    pub history: usize,
    /// Mean absolute deviation / mean. Tick-driven netcode is very regular.
    pub max_jitter: f64,
    /// Average UDP payload must be below this (bulk QUIC/torrents sit ~1200+).
    pub max_avg_packet: u32,
    /// Quiet seconds before the session ends and everything is reverted.
    pub linger_secs: u64,
    /// Minimum seconds between tier changes.
    pub dwell_secs: u64,
    /// A game launched less than this many seconds ago can't start a
    /// match: Deadlock pings Steam's relays as it launches, sometimes
    /// before its menu is up, and no game is in a match that soon.
    pub launch_secs: u64,
    /// Use this tier for every match instead of following the tick rate.
    pub pin_tier: Option<Tier>,
    /// Games that talk TCP (Path of Exile 2, MMOs, older games): "tune"
    /// (a game talking TCP like a multiplayer game is tuned like a match),
    /// "observe" (logged, nothing tuned), or "off".
    pub tcp: TcpMode,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum TcpMode {
    /// TCP games aren't looked for.
    Off,
    /// Log TCP games' traffic; tune nothing for them.
    Observe,
    /// Tune a game talking TCP like a multiplayer game until it stops.
    #[default]
    Tune,
}

impl Default for Detect {
    fn default() -> Self {
        Self {
            min_pps: 25,
            min_dir_pps: 5,
            competitive_pps: 70,
            intense_pps: 140,
            margin: 15,
            idle_pps: 10,
            steady_windows: 3,
            history: 8,
            max_jitter: 0.5,
            max_avg_packet: 1100,
            linger_secs: 15,
            dwell_secs: 5,
            launch_secs: 20,
            pin_tier: None,
            tcp: TcpMode::Tune,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Classify {
    /// Process (comm or exe name) globs that are always games.
    pub allow: Vec<String>,
    /// Globs that are never games (browsers, voice chat, torrents...).
    pub deny: Vec<String>,
    /// Ancestor process globs that mark their descendants as games.
    pub launchers: Vec<String>,
    /// Substrings of exe path / cmdline that mean "this lives in a game library".
    pub game_paths: Vec<String>,
    /// Game streaming clients (chiaki-ng, Moonlight...): the game's picture
    /// arrives as video, and their matches don't need netcode's small packets.
    pub stream_clients: Vec<String>,
    /// Game streaming hosts (Sunshine): the game's picture goes out as video.
    pub stream_hosts: Vec<String>,
    /// If false, the built-in lists are replaced instead of extended.
    pub use_builtin_lists: bool,
}

impl Default for Classify {
    fn default() -> Self {
        Self {
            allow: vec![],
            deny: vec![],
            launchers: vec![],
            game_paths: vec![],
            stream_clients: vec![],
            stream_hosts: vec![],
            use_builtin_lists: true,
        }
    }
}

impl Classify {
    fn merged(list: &[String], builtin: &[&str], use_builtin: bool) -> Vec<String> {
        let mut out: Vec<String> = if use_builtin {
            builtin.iter().map(|s| s.to_string()).collect()
        } else {
            vec![]
        };
        out.extend(list.iter().cloned());
        out
    }
    pub fn deny_list(&self) -> Vec<String> {
        Self::merged(&self.deny, BUILTIN_DENY, self.use_builtin_lists)
    }
    pub fn launcher_list(&self) -> Vec<String> {
        Self::merged(&self.launchers, BUILTIN_LAUNCHERS, self.use_builtin_lists)
    }
    pub fn game_path_list(&self) -> Vec<String> {
        Self::merged(&self.game_paths, BUILTIN_GAME_PATHS, self.use_builtin_lists)
    }
    pub fn stream_client_list(&self) -> Vec<String> {
        Self::merged(
            &self.stream_clients,
            BUILTIN_STREAM_CLIENTS,
            self.use_builtin_lists,
        )
    }
    pub fn stream_host_list(&self) -> Vec<String> {
        Self::merged(
            &self.stream_hosts,
            BUILTIN_STREAM_HOSTS,
            self.use_builtin_lists,
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Dscp {
    /// DSCP for game packets: a class name (CS4, EF, AF41...) or 0-63.
    /// CS4 is RFC 4594 "real-time interactive", the class meant for gaming,
    /// and maps to the WMM video queue on Wi-Fi (RFC 8325).
    pub class: String,
    /// Rewrite packets the game already marked itself.
    #[serde(rename = "override")]
    pub override_app: bool,
    /// Also set skb->priority so pfifo_fast/prio qdiscs use the interactive band.
    pub set_priority: bool,
    /// Interfaces to tune and mark on. Empty = the ones with a default route.
    pub interfaces: Vec<String>,
}

impl Default for Dscp {
    fn default() -> Self {
        Self {
            class: "CS4".into(),
            override_app: false,
            set_priority: true,
            interfaces: vec![],
        }
    }
}

/// Demoting bulk transfers (downloads, torrents, uploads) while a match is
/// on: their packets get a low-priority DSCP, so CAKE or a QoS router
/// serves the game first.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Bulk {
    /// Mark bulk flows. True by default; when off, bulk transfers are still
    /// detected and shown (in --monitor and the log), but nothing is marked.
    pub enabled: bool,
    /// DSCP for bulk packets. LE (RFC 8622) is CAKE's Bulk tin with
    /// diffserv3/4/8; use CS1 for routers that predate LE.
    pub class: String,
    /// A process moving at least this many megabits per second (sent plus
    /// received) for `secs` seconds is bulk.
    pub min_mbps: f64,
    pub secs: u32,
    /// Seconds below the rate before a process stops being bulk.
    pub release_secs: u32,
    /// Process globs (comm or exe name) never demoted, added to the
    /// built-in list (streaming, voice, VPN clients).
    pub never: Vec<String>,
    /// Process globs demoted whenever they move anything, added to the
    /// built-in list (torrent clients).
    pub always: Vec<String>,
    /// If false, the built-in lists are replaced instead of extended.
    pub use_builtin_lists: bool,
}

/// `[experiment]`: switch one setting off in a random share of matches,
/// to measure what it does (see `experiment`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Experiment {
    /// The setting to test, by its docs/knobs.md name; "random" to pick one
    /// from `pool` each `period`; "" for none.
    pub setting: String,
    /// Share of matches that keep the setting on (0 to 1).
    pub keep: f64,
    /// With "random": the settings to pick from.
    pub pool: Pool,
    /// With "random": how long one pick lasts.
    pub period: Period,
}

impl Default for Experiment {
    fn default() -> Self {
        Self {
            setting: String::new(),
            keep: 0.5,
            pool: Pool::Named("auto".into()),
            period: Period::Day,
        }
    }
}

/// `[capture]`: extra per-match data, for working out what a game's
/// traffic does.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Capture {
    /// Write a per-second timeline of each match, as CSV, to
    /// `<run_dir>/captures` (in memory: gone at reboot).
    pub timeline: bool,
    /// Timelines kept; the oldest go first.
    pub keep: usize,
}

impl Default for Capture {
    fn default() -> Self {
        Self {
            timeline: false,
            keep: 50,
        }
    }
}

/// `"auto"`, `"wired"`, `"wifi"`, or a list of setting names.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Pool {
    Named(String),
    List(Vec<String>),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Period {
    /// A day, starting at 05:00 local time so a late session stays whole.
    #[default]
    Day,
    /// Until the next reboot.
    Boot,
}

/// What `[experiment]` asks for, once checked.
#[derive(Clone, Debug, PartialEq)]
pub enum ExperimentPlan {
    None,
    /// One setting, by name.
    Fixed(String, crate::experiment::Setting),
    /// One setting picked from a pool every period.
    Random,
}

impl Default for Bulk {
    fn default() -> Self {
        Self {
            enabled: true,
            class: "LE".into(),
            min_mbps: 2.0,
            secs: 5,
            release_secs: 10,
            never: vec![],
            always: vec![],
            use_builtin_lists: true,
        }
    }
}

impl Bulk {
    pub fn never_list(&self) -> Vec<String> {
        Classify::merged(&self.never, BUILTIN_BULK_NEVER, self.use_builtin_lists)
    }
    pub fn always_list(&self) -> Vec<String> {
        Classify::merged(&self.always, BUILTIN_BULK_ALWAYS, self.use_builtin_lists)
    }
}

pub fn parse_dscp(s: &str) -> Result<u8> {
    let up = s.trim().to_ascii_uppercase();
    let v = match up.as_str() {
        "BE" | "CS0" | "DF" => 0,
        "LE" => 1, // RFC 8622 lower effort: CAKE's Bulk tin
        "CS1" => 8,
        "CS2" => 16,
        "CS3" => 24,
        "CS4" => 32,
        "CS5" => 40,
        "CS6" => 48,
        "CS7" => 56,
        "EF" => 46,
        "VA" | "VOICE-ADMIT" => 44,
        x if x.len() == 4 && x.starts_with("AF") => {
            let c = x.as_bytes()[2].wrapping_sub(b'0');
            let d = x.as_bytes()[3].wrapping_sub(b'0');
            if !(1..=4).contains(&c) || !(1..=3).contains(&d) {
                bail!("bad DSCP class {s}");
            }
            c * 8 + d * 2
        }
        x => x
            .parse::<u8>()
            .with_context(|| format!("bad DSCP value {s}"))?,
    };
    if v > 63 {
        bail!("DSCP {v} out of range (0-63)");
    }
    Ok(v)
}

/// Dirty page writeback limits held during a match. Only ever *tightens*:
/// if the current limit is already lower, nothing changes.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Writeback {
    /// vm.dirty_bytes, in MiB
    pub dirty_mb: u64,
    /// vm.dirty_background_bytes, in MiB
    pub background_mb: u64,
}

/// The settings applied for one tier. Option fields: None = leave that
/// knob alone.
#[derive(Clone, Debug, PartialEq)]
pub struct Profile {
    pub tier: Tier,
    /// sysctl -> value. A ">=" prefix means "raise only": never lower a value
    /// the user already set higher (applied per field for multi-value keys).
    pub sysctl: BTreeMap<String, String>,
    /// NIC interrupt coalescing (rx/tx usecs) on the game's interface(s).
    pub coalesce_usecs: Option<u32>,
    /// DSCP-mark the game's UDP packets.
    pub dscp: bool,
    /// Keep background writeback (downloads, shader caches) from building
    /// up huge dirty backlogs that flush in bursts mid-match.
    pub writeback: Option<Writeback>,
    /// Turn Wi-Fi power save off on wireless interfaces for the match, so
    /// the radio never dozes between packets.
    pub wifi_powersave_off: bool,
    /// Set net.ipv4.tcp_thin_linear_timeouts = 1 during TCP game matches,
    /// so back-to-back packet losses on thin streams retry linearly
    /// instead of doubling the timeout.
    pub tcp_thin_linear_timeouts: bool,
}

/// `knob = false` turns a knob off, `knob = <value>` sets it.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum Setting<T> {
    Flag(bool),
    Value(T),
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TierOverride {
    /// "" or false removes a built-in sysctl from the tier.
    pub sysctl: BTreeMap<String, Setting<toml::Value>>,
    pub coalesce_usecs: Option<Setting<u32>>,
    pub dscp: Option<bool>,
    pub writeback: Option<Setting<Writeback>>,
    pub wifi_powersave_off: Option<bool>,
    pub tcp_thin_linear_timeouts: Option<bool>,
}

fn merge_opt<T: Clone>(dst: &mut Option<T>, ov: &Option<Setting<T>>, what: &str) -> Result<()> {
    match ov {
        None => {}
        Some(Setting::Flag(false)) => *dst = None,
        Some(Setting::Flag(true)) => {
            if dst.is_none() {
                bail!("{what} = true needs a value, not just 'true'");
            }
        }
        Some(Setting::Value(v)) => *dst = Some(v.clone()),
    }
    Ok(())
}

impl TierOverride {
    fn apply(&self, tier: &mut Profile) -> Result<()> {
        for (k, v) in &self.sysctl {
            let value = match v {
                Setting::Flag(false) => None,
                Setting::Flag(true) => bail!("sysctl {k} = true needs a value"),
                Setting::Value(toml::Value::String(s)) if s.is_empty() => None,
                Setting::Value(toml::Value::String(s)) => Some(s.clone()),
                Setting::Value(toml::Value::Integer(i)) => Some(i.to_string()),
                Setting::Value(other) => bail!("sysctl {k}: unsupported value {other}"),
            };
            match value {
                Some(v) => {
                    tier.sysctl.insert(k.clone(), v);
                }
                None => {
                    tier.sysctl.remove(k);
                }
            }
        }
        merge_opt(
            &mut tier.coalesce_usecs,
            &self.coalesce_usecs,
            "coalesce_usecs",
        )?;
        if let Some(d) = self.dscp {
            tier.dscp = d;
        }
        merge_opt(&mut tier.writeback, &self.writeback, "writeback")?;
        if let Some(w) = self.wifi_powersave_off {
            tier.wifi_powersave_off = w;
        }
        if let Some(t) = self.tcp_thin_linear_timeouts {
            tier.tcp_thin_linear_timeouts = t;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TiersFile {
    /// Applied to all three tiers before the per-tier tables.
    all: TierOverride,
    casual: TierOverride,
    competitive: TierOverride,
    intense: TierOverride,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ConfigFile {
    general: General,
    detect: Detect,
    classify: Classify,
    dscp: Dscp,
    bulk: Bulk,
    experiment: Experiment,
    capture: Capture,
    tier: TiersFile,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub general: General,
    pub detect: Detect,
    pub classify: Classify,
    pub dscp: Dscp,
    pub bulk: Bulk,
    pub experiment: Experiment,
    pub capture: Capture,
    /// Indexed by `Tier as usize`; use `profile()`.
    pub profiles: [Profile; 3],
}

impl Default for Config {
    fn default() -> Self {
        Self {
            general: General::default(),
            detect: Detect::default(),
            classify: Classify::default(),
            dscp: Dscp::default(),
            bulk: Bulk::default(),
            experiment: Experiment::default(),
            capture: Capture::default(),
            profiles: builtin_profiles(),
        }
    }
}

/// `[general]` keys older versions accepted (and, at the end, ignored).
const REMOVED_KEYS: [&str; 2] = ["hook", "tick_ms"];

impl Config {
    pub fn from_toml(text: &str) -> Result<Self> {
        let file: ConfigFile = match toml::from_str(text) {
            Ok(file) => file,
            Err(e) => {
                // say so plainly for a key an older version accepted
                for gone in REMOVED_KEYS {
                    if e.message().contains(&format!("unknown field `{gone}`")) {
                        bail!("general.{gone} is no longer a setting: delete that line");
                    }
                }
                return Err(e.into());
            }
        };
        let mut profiles = builtin_profiles();
        for p in profiles.iter_mut() {
            file.tier.all.apply(p)?;
            match p.tier {
                Tier::Casual => file.tier.casual.apply(p)?,
                Tier::Competitive => file.tier.competitive.apply(p)?,
                Tier::Intense => file.tier.intense.apply(p)?,
            }
        }
        let cfg = Config {
            general: file.general,
            detect: file.detect,
            classify: file.classify,
            dscp: file.dscp,
            bulk: file.bulk,
            experiment: file.experiment,
            capture: file.capture,
            profiles,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load `path`. A missing file at the default location is fine.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let (p, explicit) = match path {
            Some(p) => (p.to_path_buf(), true),
            None => (Path::new(DEFAULT_CONFIG).to_path_buf(), false),
        };
        match std::fs::read_to_string(&p) {
            Ok(text) => Self::from_toml(&text).with_context(|| format!("parsing {}", p.display())),
            Err(e) if !explicit && e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", p.display())),
        }
    }

    pub fn profile(&self, tier: Tier) -> &Profile {
        &self.profiles[tier as usize]
    }

    /// Tier names whose profile passes `f`, e.g. "COMPETITIVE/INTENSE".
    pub fn tiers_where(&self, f: impl Fn(&Profile) -> bool) -> Option<String> {
        let names: Vec<&str> = self
            .profiles
            .iter()
            .filter(|p| f(p))
            .map(|p| p.tier.name())
            .collect();
        (!names.is_empty()).then(|| names.join("/"))
    }

    pub fn validate(&self) -> Result<()> {
        let d = &self.detect;
        if d.history < 2 {
            bail!("detect.history must be >= 2");
        }
        if d.steady_windows == 0 {
            bail!("detect.steady_windows must be >= 1");
        }
        if d.intense_pps <= d.competitive_pps {
            bail!("detect.intense_pps must be above detect.competitive_pps");
        }
        parse_dscp(&self.dscp.class)?;
        parse_dscp(&self.bulk.class).context("bulk.class")?;
        if !self.bulk.min_mbps.is_finite() || self.bulk.min_mbps <= 0.0 {
            bail!("bulk.min_mbps must be above 0");
        }
        if self.bulk.secs == 0 || self.bulk.release_secs == 0 {
            bail!("bulk.secs and bulk.release_secs must be >= 1");
        }
        for p in &self.profiles {
            for k in p.sysctl.keys() {
                if crate::util::sysctl_path(k).is_none() {
                    bail!("tier {}: invalid sysctl name {k:?}", p.tier);
                }
            }
            if p.writeback.is_some_and(|w| {
                w.dirty_mb == 0 || w.background_mb == 0 || w.background_mb >= w.dirty_mb
            }) {
                bail!(
                    "tier {}: writeback needs 0 < background_mb < dirty_mb",
                    p.tier
                );
            }
        }
        self.experiment_plan()?;
        if self.capture.keep == 0 {
            bail!("capture.keep must be >= 1");
        }
        Ok(())
    }

    /// The `[experiment]` section, checked.
    pub fn experiment_plan(&self) -> Result<ExperimentPlan> {
        use crate::experiment::{RANDOM, Setting};
        let e = &self.experiment;
        if !(0.0..=1.0).contains(&e.keep) {
            bail!("experiment.keep must be between 0 and 1");
        }
        if e.setting.trim() == RANDOM {
            match &e.pool {
                Pool::Named(n) if ["auto", "wired", "wifi"].contains(&n.as_str()) => {}
                Pool::Named(n) => bail!(
                    "experiment.pool {n:?}: \"auto\", \"wired\", \"wifi\" or a list of settings"
                ),
                Pool::List(l) if l.is_empty() => bail!("experiment.pool is empty"),
                Pool::List(l) => {
                    for n in l {
                        match Setting::parse(n).context("experiment.pool")? {
                            Some(Setting::All) | None => {
                                bail!("experiment.pool: {n:?} can't be in a pool")
                            }
                            Some(_) => {}
                        }
                    }
                }
            }
            return Ok(ExperimentPlan::Random);
        }
        let Some(s) = Setting::parse(&e.setting).context("experiment.setting")? else {
            return Ok(ExperimentPlan::None);
        };
        let tcp_tune = self.detect.tcp == TcpMode::Tune;
        if !s.used_by(&self.profiles, self.bulk.enabled, tcp_tune) {
            bail!(
                "experiment.setting {:?}: no tier changes it, so both arms would be the same{}",
                e.setting,
                if s == Setting::Bulk {
                    " (set bulk.enabled = true)"
                } else if s == Setting::TcpThinLinearTimeouts {
                    " (set detect.tcp = \"tune\")"
                } else {
                    ""
                }
            );
        }
        if s == Setting::Dscp && self.bulk.enabled {
            // the marker does both, so switching it off stops bulk marking
            bail!("experiment.setting \"dscp\" needs bulk.enabled = false");
        }
        Ok(ExperimentPlan::Fixed(e.setting.trim().to_string(), s))
    }
}

impl Config {
    /// The effective configuration in the same shape the TOML file uses,
    /// with knobs that are off written as `false`.
    pub fn to_toml(&self) -> Result<String> {
        #[derive(Serialize)]
        struct TierOut {
            dscp: bool,
            coalesce_usecs: toml::Value,
            writeback: toml::Value,
            wifi_powersave_off: bool,
            tcp_thin_linear_timeouts: bool,
            sysctl: BTreeMap<String, String>,
        }
        #[derive(Serialize)]
        struct Out<'a> {
            general: &'a General,
            detect: &'a Detect,
            classify: &'a Classify,
            dscp: &'a Dscp,
            bulk: &'a Bulk,
            experiment: &'a Experiment,
            capture: &'a Capture,
            tier: BTreeMap<String, TierOut>,
        }
        let tier = self
            .profiles
            .iter()
            .map(|p| {
                let out = TierOut {
                    dscp: p.dscp,
                    coalesce_usecs: p
                        .coalesce_usecs
                        .map(|u| toml::Value::Integer(u.into()))
                        .unwrap_or(toml::Value::Boolean(false)),
                    wifi_powersave_off: p.wifi_powersave_off,
                    tcp_thin_linear_timeouts: p.tcp_thin_linear_timeouts,
                    writeback: match p.writeback {
                        Some(w) => toml::Value::try_from(w).unwrap_or(toml::Value::Boolean(false)),
                        None => toml::Value::Boolean(false),
                    },
                    sysctl: p.sysctl.clone(),
                };
                (p.tier.name().to_lowercase(), out)
            })
            .collect();
        Ok(toml::to_string_pretty(&Out {
            general: &self.general,
            detect: &self.detect,
            classify: &self.classify,
            dscp: &self.dscp,
            bulk: &self.bulk,
            experiment: &self.experiment,
            capture: &self.capture,
            tier,
        })?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate() {
        Config::default().validate().unwrap();
    }

    #[test]
    fn dscp_names() {
        assert_eq!(parse_dscp("cs4").unwrap(), 32);
        assert_eq!(parse_dscp("EF").unwrap(), 46);
        assert_eq!(parse_dscp("AF41").unwrap(), 34);
        assert_eq!(parse_dscp("10").unwrap(), 10);
        assert_eq!(parse_dscp("le").unwrap(), 1);
        assert!(parse_dscp("AF51").is_err());
        assert!(parse_dscp("64").is_err());
    }

    #[test]
    fn overrides_merge() {
        let cfg = Config::from_toml(
            r#"
            [detect]
            min_pps = 30
            pin_tier = "competitive"

            [classify]
            allow = ["mynativegame"]

            [tier.all]
            sysctl = { "net.ipv4.udp_early_demux" = false }

            [tier.intense]
            coalesce_usecs = 5
            writeback = false
            sysctl = { "net.core.busy_poll" = 0, "net.ipv4.tcp_fastopen" = "3" }
            "#,
        )
        .unwrap();
        assert_eq!(cfg.detect.min_pps, 30);
        assert_eq!(cfg.detect.intense_pps, 140);
        assert_eq!(cfg.detect.pin_tier, Some(Tier::Competitive));
        let i = cfg.profile(Tier::Intense);
        assert_eq!(i.coalesce_usecs, Some(5));
        assert_eq!(i.writeback, None);
        assert_eq!(i.sysctl["net.core.busy_poll"], "0");
        assert_eq!(i.sysctl["net.ipv4.tcp_fastopen"], "3");
        assert!(!i.sysctl.contains_key("net.ipv4.udp_early_demux"));
        assert!(
            !cfg.profile(Tier::Casual)
                .sysctl
                .contains_key("net.ipv4.udp_early_demux")
        );
        let mut c = builtin_profiles()[1].clone();
        c.sysctl.remove("net.ipv4.udp_early_demux");
        assert_eq!(cfg.profile(Tier::Competitive), &c);
        assert!(cfg.classify.deny_list().iter().any(|d| d == "discord"));
    }

    #[test]
    fn dump_round_trips() {
        let mut cfg = Config::default();
        cfg.profiles[1].coalesce_usecs = None;
        cfg.profiles[2].writeback = None;
        cfg.detect.min_pps = 33;
        cfg.detect.pin_tier = Some(Tier::Intense);
        cfg.general.bpftune = BpftuneMode::Yield;
        let back = Config::from_toml(&cfg.to_toml().unwrap()).unwrap();
        assert_eq!(back.profiles, cfg.profiles);
        assert_eq!(back.detect.min_pps, 33);
        assert_eq!(back.detect.pin_tier, Some(Tier::Intense));
        assert_eq!(back.general.bpftune, BpftuneMode::Yield);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(Config::from_toml("[detect]\nmin_ppz = 3\n").is_err());
        assert!(Config::from_toml("[detect]\npin_tier = \"godlike\"\n").is_err());
        assert!(
            Config::from_toml("[tier.casual]\nwriteback = { dirty_mb = 10, background_mb = 20 }\n")
                .is_err()
        );
        assert!(Config::from_toml("[general]\nbpftune = \"maybe\"\n").is_err());
    }

    #[test]
    fn a_removed_setting_is_named_in_the_error() {
        for line in ["tick_ms = 250", "hook = \"fexit\""] {
            let e = Config::from_toml(&format!("[general]\n{line}\n")).unwrap_err();
            let key = line.split(' ').next().unwrap();
            assert_eq!(
                e.to_string(),
                format!("general.{key} is no longer a setting: delete that line")
            );
        }
    }

    #[test]
    fn builtin_profiles_are_network_and_writeback_only() {
        for (i, p) in builtin_profiles().iter().enumerate() {
            assert_eq!(p.tier as usize, i);
            assert!(p.sysctl.keys().all(|k| k.starts_with("net.")), "{}", p.tier);
        }
    }

    /// dist/bpfrag.toml ships with its examples commented out; uncomment
    /// every `# key = value` and `# [section]` line and it must still load.
    #[test]
    fn builtin_profiles_leave_udp_mem_alone() {
        for p in builtin_profiles() {
            assert!(!p.sysctl.contains_key("net.ipv4.udp_mem"), "{}", p.tier);
        }
    }

    #[test]
    fn shipped_example_config_parses() {
        let text = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/dist/bpfrag.toml"));
        Config::from_toml(text).unwrap();
        let uncommented: Vec<&str> = text
            .lines()
            .map(|line| {
                let Some(l) = line.strip_prefix("# ") else {
                    return line;
                };
                let section = l.starts_with('[') && l.ends_with(']') && !l.contains(' ');
                let key = l.split_once(" = ").is_some_and(|(k, _)| {
                    !k.is_empty() && k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                });
                if section || key { l } else { line }
            })
            .collect();
        let cfg = Config::from_toml(&uncommented.join("\n")).unwrap();
        assert_eq!(cfg.detect.pin_tier, Some(Tier::Competitive));
        assert_eq!(cfg.profile(Tier::Intense).coalesce_usecs, Some(10));
        assert!(cfg.bulk.enabled);
        assert!(cfg.bulk.never_list().iter().any(|n| n == "rclone"));
        assert!(cfg.bulk.never_list().iter().any(|n| n == "obs"));
        assert_eq!(cfg.experiment.setting, "random");
        assert_eq!(cfg.experiment_plan().unwrap(), ExperimentPlan::Random);
        assert_eq!(cfg.experiment.pool, Pool::Named("wired".into()));
    }

    #[test]
    fn experiments_are_checked() {
        let ok = |t: &str| {
            Config::from_toml(t)
                .map(|_| ())
                .map_err(|e| format!("{e:#}"))
        };
        ok("[experiment]\nsetting = \"wifi_power_save\"\n").unwrap();
        ok("[experiment]\nsetting = \"tcp_thin_linear_timeouts\"\n").unwrap();
        assert!(
            ok("[detect]\ntcp = \"off\"\n[experiment]\nsetting = \"tcp_thin_linear_timeouts\"\n")
                .unwrap_err()
                .contains("detect.tcp = \"tune\"")
        );
        ok("[experiment]\nsetting = \"sysctl:net.core.rmem_max\"\n").unwrap();
        // one no tier sets has two arms the same: coalescing, unless the
        // config sets it
        assert!(
            ok("[experiment]\nsetting = \"coalescing\"\n")
                .unwrap_err()
                .contains("no tier changes it")
        );
        ok("[tier.all]\ncoalesce_usecs = 10\n[experiment]\nsetting = \"coalescing\"\n").unwrap();
        assert!(
            ok("[experiment]\nsetting = \"turbo\"\n")
                .unwrap_err()
                .contains("unknown setting")
        );
        assert!(
            ok("[experiment]\nsetting = \"dscp\"\nkeep = 1.5\n")
                .unwrap_err()
                .contains("keep")
        );
        assert!(
            ok("[bulk]\nenabled = false\n[experiment]\nsetting = \"bulk\"\n")
                .unwrap_err()
                .contains("bulk.enabled = true")
        );
        ok("[experiment]\nsetting = \"bulk\"\n").unwrap();
        assert!(
            ok("[experiment]\nsetting = \"sysctl:net.ipv4.tcp_ecn\"\n")
                .unwrap_err()
                .contains("no tier changes it")
        );
        assert!(
            ok("[experiment]\nsetting = \"dscp\"\n")
                .unwrap_err()
                .contains("bulk.enabled = false")
        );
        ok("[bulk]\nenabled = false\n[experiment]\nsetting = \"dscp\"\n").unwrap();
    }

    #[test]
    fn random_experiments_take_a_pool_and_a_period() {
        let plan = |t: &str| {
            Config::from_toml(t)
                .and_then(|c| c.experiment_plan())
                .map_err(|e| format!("{e:#}"))
        };
        assert_eq!(
            plan("[experiment]\nsetting = \"random\"\n").unwrap(),
            ExperimentPlan::Random
        );
        let c = Config::from_toml(
            "[experiment]\nsetting = \"random\"\npool = [\"writeback\", \"dscp\"]\nperiod = \"boot\"\n",
        )
        .unwrap();
        assert_eq!(
            c.experiment.pool,
            Pool::List(vec!["writeback".into(), "dscp".into()])
        );
        assert_eq!(c.experiment.period, Period::Boot);
        plan("[experiment]\nsetting = \"random\"\npool = \"wifi\"\n").unwrap();
        assert!(
            plan("[experiment]\nsetting = \"random\"\npool = \"cable\"\n")
                .unwrap_err()
                .contains("auto")
        );
        assert!(
            plan("[experiment]\nsetting = \"random\"\npool = [\"all\"]\n")
                .unwrap_err()
                .contains("can't be in a pool")
        );
        assert!(
            plan("[experiment]\nsetting = \"random\"\npool = [\"turbo\"]\n")
                .unwrap_err()
                .contains("unknown setting")
        );
        assert!(plan("[experiment]\nsetting = \"random\"\nperiod = \"week\"\n").is_err());
        // the effective config writes it back out
        let back = Config::from_toml(&c.to_toml().unwrap()).unwrap();
        assert_eq!(back.experiment.pool, c.experiment.pool);
        assert_eq!(back.experiment.period, Period::Boot);
    }

    #[test]
    fn tiers_order_and_names() {
        assert!(Tier::Intense > Tier::Competitive && Tier::Competitive > Tier::Casual);
        assert_eq!(format!("{:<8}|", Tier::Casual), "CASUAL  |");
        assert_eq!(
            Config::default()
                .tiers_where(|p| p.wifi_powersave_off)
                .as_deref(),
            Some("COMPETITIVE/INTENSE")
        );
    }
}
