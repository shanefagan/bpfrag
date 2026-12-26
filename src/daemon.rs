// SPDX-License-Identifier: MIT
// Copyright (C) 2025-2026 Shane Fagan

//! The daemon: [`Tuner`] loads the BPF programs ([`Tuner::init`]), then
//! [`Tuner::run`] wakes once per tick to feed the detector and act on what
//! it reports. Same shape as a sched_ext Rust scheduler's `Scheduler`.
//!
//! Per tick:
//!   1. drain exit events from the ring buffer (a game exit ends the match
//!      at once rather than after the linger time);
//!   2. read per-process UDP counters and run the detector;
//!   3. act on its actions: apply a tier, re-tier, restore everything;
//!   4. publish stats for `--monitor` and Waybar, and follow the game if
//!      its traffic moves to another interface.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, OpenObject, RingBufferBuilder};
use log::{debug, info, warn};

use crate::bpf::tc::{Role, TcSet};
use crate::bpf::{self, maps};
use crate::bpf_intf;
use crate::bpf_skel::{BpfSkel, BpfSkelBuilder};
use crate::bus::{self, Bus, BusPhase, Ended, state_info};
use crate::config::{Config, ExperimentPlan, Period, Pool, Profile, TcpMode, Tier, parse_dscp};
use crate::detect::bulk::{BulkDetector, BulkEvent};
use crate::detect::classify::Verdict;
use crate::detect::classify::{self, ProcfsLookup};
use crate::detect::egress::{Egress, arriving_elsewhere};
use crate::detect::observe::{self, ObsEvent, Observer, Proto, Rules, Summary};
use crate::detect::tagged::{self, Tagged};
use crate::detect::{Action, Arrivals, Detector, ProcessLookup, Sample, SessionInfo, Transport};
use crate::experiment;
use crate::health::{self, peers::ServerEvent, timeline::Timeline};
use crate::net::{self, Iface};
use crate::stats::{
    self, AppliedMetric, BulkMetric, Counters, DscpMetrics, Metrics, RecentMatch, SessionMetrics,
    TopProc,
};
use crate::tune::{Knobs, coexist, target_for, writeback_would_tighten};
use crate::util::{norm_ws, read_trim, sysctl_path};

/// How often the counters are read. Every rate, the detector's windows
/// and the health figures are counted in these readings, so it isn't a
/// setting.
const TICK: Duration = Duration::from_secs(1);

/// The parts of the command line the daemon needs.
pub struct RunOpts {
    /// Log what would change, change nothing.
    pub dry_run: bool,
    /// Pass libbpf's debug output through (-vv).
    pub libbpf_debug: bool,
    /// Log a stats line this often.
    pub stats_every: Option<Duration>,
}

/// Load the BPF programs and run until `shutdown` is set. Everything
/// changed is restored when the Tuner is dropped, on the way out.
pub fn run(run: &RunOpts, cfg: Config, shutdown: Arc<AtomicBool>) -> Result<()> {
    let mut open_object = MaybeUninit::uninit();
    let mut tuner = Tuner::init(run, cfg, &mut open_object)?;
    tuner.run(shutdown)
}

/// Held for as long as this process may change settings. It's an flock,
/// so the kernel drops it if the process dies.
pub struct Lock {
    _file: fs::File,
}

/// Take the run-directory lock, so two instances never fight over the
/// same knobs (or one restores what the other is holding).
pub fn lock(run_dir: &Path) -> Result<Lock> {
    fs::create_dir_all(run_dir).with_context(|| format!("creating {}", run_dir.display()))?;
    let path = run_dir.join("bpfrag.lock");
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let pid = stats::read(run_dir)
            .map(|s| s.pid.to_string())
            .unwrap_or_else(|_| "?".into());
        bail!("another bpfrag is running (pid {pid})");
    }
    Ok(Lock { _file: file })
}

/// Sorted interface names, for comparing and logging paths.
fn iface_names(ifaces: &[Iface]) -> Vec<String> {
    let mut v: Vec<String> = ifaces.iter().map(|i| i.name.clone()).collect();
    v.sort();
    v
}

/// How long per-interface knobs wait for the marker to see which link the
/// game uses before they go on every candidate.
const EGRESS_GRACE: Duration = Duration::from_secs(5);
/// How often /proc is listed for new processes tagged BPFRAG_OBSERVE=1.
const TAG_SCAN_EVERY: Duration = Duration::from_secs(5);

/// `ifaces` plus loopback, for the arrival meter: a game talking to a
/// server of its own shows up there.
fn with_loopback(mut ifaces: Vec<Iface>) -> Vec<Iface> {
    if let Some(lo) = net::loopback() {
        if !ifaces.iter().any(|i| i.ifindex == lo.ifindex) {
            ifaces.push(lo);
        }
    }
    ifaces
}

/// Interface names the current tier was applied to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Paths {
    /// Where the DSCP marker is attached.
    marker: Vec<String>,
    /// Where per-interface knobs (coalescing, Wi-Fi power save) went.
    knobs: Vec<String>,
}

impl Paths {
    fn new(marker: &[Iface], knobs: &[Iface]) -> Self {
        Self {
            marker: iface_names(marker),
            knobs: iface_names(knobs),
        }
    }
}

/// The daemon. Same shape as a sched_ext Rust scheduler: init() opens,
/// configures and loads the skeleton; run() is the userspace loop.
pub struct Tuner<'a> {
    cfg: Config,
    dry_run: bool,
    stats_every: Option<Duration>,
    run_dir: PathBuf,
    skel: BpfSkel<'a>,
    /// The counting and exit hooks. Dropping a link detaches it.
    _links: Vec<Link>,
    /// DSCP marker and arrival meter attachments (only during a match).
    marker: TcSet,
    meter: TcSet,
    /// The current match's connection health.
    health: health::Tracker,
    detector: Detector,
    /// Processes moving bulk data during the match.
    bulk: BulkDetector,
    procs: ProcfsLookup,
    knobs: Knobs,
    /// When the current match started (None between matches), and the
    /// same in Unix seconds for the D-Bus `MatchSince` property.
    session_start: Option<Instant>,
    started_unix: u64,
    /// The detector's clock at its last window, and when that was, to
    /// turn the times it reports into Unix time.
    det_clock: (f64, Instant),
    /// The match's Steam app id and when its traffic began (Unix ms).
    app_id: u32,
    started_at_ms: u64,
    /// The last state sent on the bus, and the match that just ended, for
    /// StateChanged.
    bus_phase: BusPhase,
    ended: Option<Ended>,
    /// The read-only D-Bus interface, unless `[general] dbus = false`.
    bus: Option<Bus>,
    /// (pid, start time) of processes already reported as ignored.
    logged_ignores: HashSet<(u32, u64)>,
    /// The last "leaving these sysctls to bpftune" note, so it is logged
    /// only when it changes.
    bpftune_note: Option<String>,
    /// Other tuners on the box, rescanned every 30s rather than every tick.
    neighbours: Vec<String>,
    neighbours_at: Option<Instant>,
    /// Where the current tier was applied, and when that was last checked.
    applied_paths: Paths,
    last_path_check: Instant,
    /// Which links the game's packets actually leave on.
    egress: Egress,
    /// Which links the server's packets come in on, from the meter, and
    /// whether this match was told they aren't the ones it leaves on.
    arrivals: Egress,
    told_arriving: bool,
    /// Finished matches, newest first.
    recent: VecDeque<RecentMatch>,
    /// `[detect] tcp = "tune"` or "observe": games that talk TCP.
    tcp_games: Option<Observer>,
    /// "tune": a TCP game that looks multiplayer becomes a match.
    tcp_tune: bool,
    /// TCP games whose observer session became a match, until the observer
    /// sums the session up (the match's own lines report it instead).
    tcp_matched: HashSet<u32>,
    /// The summary of a TCP match whose session just ended, for its health
    /// line.
    tcp_ending: Option<Summary>,
    /// The match's game's own TCP bytes: at its first tick, and now.
    game_tcp: (Option<u64>, u64),
    /// The game's TCP retransmissions counted when the match began.
    tcp_retrans_base: u64,
    /// The retransmission hook attached, so the count means something.
    tcp_retrans_counted: bool,
    /// Processes tagged BPFRAG_OBSERVE=1, when /proc was last listed for
    /// new ones, and their UDP and TCP sessions.
    tagged: Tagged,
    tagged_scan: Option<Instant>,
    observed: [Observer; 2],
    /// What `[experiment]` asks for (None in a dry run, which changes
    /// nothing to switch off).
    plan: ExperimentPlan,
    /// The setting under test now, by name; with "random", this period's
    /// pick, and the period it's for.
    experiment: Option<(String, experiment::Setting)>,
    experiment_period: String,
    /// This match's draw.
    arm: Option<experiment::Arm>,
    /// The arm's setting was already in place when the match began (read
    /// before anything was applied), so both arms are the same system.
    arm_in_place: bool,
    /// `[capture] timeline`: this match's per-second record.
    timeline: Option<Timeline>,
    /// The meter's game packets per interface at the last reading, for
    /// [`Arrivals`].
    meter_prev: HashMap<u32, u64>,
    /// The last reading's [`Arrivals`], if the meter was read.
    last_paths: Option<Arrivals>,
}

impl<'a> Tuner<'a> {
    /// Open the BPF object, set its tunables, load it and attach the
    /// counting and exit hooks. The tc marker attaches later, per match.
    pub fn init(
        run: &RunOpts,
        cfg: Config,
        open_object: &'a mut MaybeUninit<OpenObject>,
    ) -> Result<Self> {
        bpf::check_kernel()?;
        bpf::bump_memlock();

        let mut skel_builder = BpfSkelBuilder::default();
        skel_builder.obj_builder.debug(run.libbpf_debug);
        let mut open = skel_builder
            .open(open_object)
            .context("opening BPF object")?;

        // rodata tunables, frozen at load
        let rodata = open
            .maps
            .rodata_data
            .as_deref_mut()
            .context("BPF rodata missing")?;
        rodata.dscp = parse_dscp(&cfg.dscp.class)?;
        rodata.dscp_override = cfg.dscp.override_app;
        rodata.set_priority = cfg.dscp.set_priority;
        rodata.bulk_dscp = parse_dscp(&cfg.bulk.class)?;

        let mut skel = open.load().context("loading BPF programs")?;
        // Watching TCP games needs TCP counted all the time, not only
        // during a match.
        let tcp_games = (cfg.detect.tcp != TcpMode::Off).then(|| Observer::new(Rules::TCP_GAMES));
        if tcp_games.is_some() {
            maps::count_tcp(&mut skel, true);
        }

        let mut links = Vec::new();
        let mut tcp_retrans_counted = false;
        {
            let p = &skel.progs;
            for (what, prog) in [
                ("sock_send_length", &p.bpfrag_send_tp),
                ("sock_recv_length", &p.bpfrag_recv_tp),
                ("sched_process_exit", &p.bpfrag_exit),
            ] {
                links.push(prog.attach().with_context(|| format!("attaching {what}"))?);
            }
            // Only a figure in a TCP game's health line depends on this
            // one, so bpfrag runs without it.
            match p.bpfrag_tcp_retransmit.attach() {
                Ok(l) => {
                    links.push(l);
                    tcp_retrans_counted = true;
                }
                Err(e) => warn!(
                    "Can't count TCP retransmissions (attaching tcp_retransmit_skb: {e}); \
                     a TCP game's health line will leave them out"
                ),
            }
        }

        let run_dir = PathBuf::from(&cfg.general.run_dir);
        // A dry run changes nothing, so it has nothing to switch off.
        let plan = match cfg.experiment_plan()? {
            _ if run.dry_run => ExperimentPlan::None,
            p => p,
        };
        let bus = cfg.general.dbus.then(|| Bus::new(run.dry_run));
        Ok(Self {
            tcp_games,
            tcp_tune: cfg.detect.tcp == TcpMode::Tune,
            tcp_matched: HashSet::new(),
            tcp_ending: None,
            game_tcp: (None, 0),
            tcp_retrans_base: 0,
            tcp_retrans_counted,
            tagged: Tagged::default(),
            tagged_scan: None,
            observed: [
                Observer::new(Rules::tagged(Proto::Udp)),
                Observer::new(Rules::tagged(Proto::Tcp)),
            ],
            experiment: None,
            experiment_period: String::new(),
            plan,
            arm: None,
            arm_in_place: false,
            timeline: None,
            meter_prev: HashMap::new(),
            last_paths: None,
            bus,
            started_unix: 0,
            det_clock: (0.0, Instant::now()),
            app_id: 0,
            started_at_ms: 0,
            bus_phase: BusPhase::default(),
            ended: None,
            dry_run: run.dry_run,
            stats_every: run.stats_every,
            knobs: Knobs::new(&run_dir, run.dry_run),
            run_dir,
            detector: Detector::new(cfg.detect.clone()).with_paths(),
            bulk: BulkDetector::new(&cfg.bulk),
            procs: ProcfsLookup::new(&cfg.classify),
            cfg,
            skel,
            _links: links,
            marker: TcSet::new(Role::Marker),
            meter: TcSet::new(Role::Meter),
            health: health::Tracker::default(),
            session_start: None,
            logged_ignores: HashSet::new(),
            bpftune_note: None,
            neighbours: Vec::new(),
            neighbours_at: None,
            applied_paths: Paths::default(),
            last_path_check: Instant::now(),
            egress: Egress::default(),
            arrivals: Egress::arrivals(),
            told_arriving: false,
            recent: VecDeque::new(),
        })
    }

    /// Where the game's packets can leave: the configured interfaces, or
    /// those with a default route (plus a connected socket's device).
    fn candidates(&self, s: &SessionInfo) -> Vec<Iface> {
        self.candidate_ifaces(s.ifindex)
    }

    /// The same for a socket's egress device `ifindex` (0 if unknown).
    fn candidate_ifaces(&self, ifindex: u32) -> Vec<Iface> {
        if !self.cfg.dscp.interfaces.is_empty() {
            return self
                .cfg
                .dscp
                .interfaces
                .iter()
                .filter_map(|n| net::iface_by_name(n))
                .collect();
        }
        let mut v = net::default_route_ifaces();
        if ifindex != 0 && !v.iter().any(|i| i.ifindex == ifindex) {
            v.extend(net::iface_by_index(ifindex));
        }
        v
    }

    /// Where the arrival meter listens: where the game's packets can come
    /// in, which isn't only where they leave. Linux takes a packet for any
    /// of its addresses on any interface, and with wired and Wi-Fi on one
    /// network each answers ARP for the other's address, so the server's
    /// packets can arrive on a link the game doesn't send on. Before
    /// 0.18.2 the meter sat only on the candidates, and on 22 November saw
    /// a sixth of Deadlock's packets: it sent on wlan0 while most came back
    /// on eno1, which had no default route then. The meter only counts, so
    /// it goes on every addressed link, configured interfaces or not.
    fn meter_ifaces(&self, ifindex: u32) -> Vec<Iface> {
        let mut v = self.candidate_ifaces(ifindex);
        for i in net::addressed_ifaces() {
            if !v.iter().any(|c| c.ifindex == i.ifindex) {
                v.push(i);
            }
        }
        with_loopback(v)
    }

    /// Where the game's packets arrived since the last reading: from
    /// outside (real interfaces) and on loopback, per second.
    fn read_paths(&mut self, dt: f64) -> Arrivals {
        let dt = dt.max(0.001);
        let mut p = Arrivals::default();
        let mut now = HashMap::new();
        for (ifindex, pkts, local) in maps::meter_packets(&self.skel) {
            // an entry made again (re-attached) starts from zero
            let before = self
                .meter_prev
                .get(&ifindex)
                .copied()
                .filter(|b| *b <= pkts)
                .unwrap_or(0);
            let rate = (pkts - before) as f64 / dt;
            if local {
                p.local_pps += rate;
            } else {
                p.outside_pps += rate;
            }
            now.insert(ifindex, pkts);
        }
        self.meter_prev = now;
        p
    }

    /// Links the game's packets have been seen leaving on.
    fn seen_egress(&self) -> Vec<Iface> {
        self.egress
            .ifaces()
            .into_iter()
            .filter_map(net::iface_by_index)
            .collect()
    }

    /// (marker interfaces, knob interfaces). The DSCP marker sits on every
    /// candidate so it can see where the game's packets go; per-interface
    /// knobs (coalescing, Wi-Fi power save) only go where they actually
    /// leave. For the first few seconds, while the marker finds that out,
    /// they wait. Packets seen only in an L3 tunnel (WireGuard, OpenVPN tun,
    /// PPPoE), or not seen at all, leave through some real link the marker
    /// can't tell apart, so the knobs then go on every candidate.
    fn targets(&self, s: &SessionInfo) -> (Vec<Iface>, Vec<Iface>) {
        let marker = self.candidates(s);
        let seen = self.seen_egress();
        let learning = seen.is_empty()
            && self.cfg.profile(s.tier).dscp
            && !self.dry_run
            && self
                .session_start
                .is_none_or(|t| t.elapsed() < EGRESS_GRACE);
        let knobs = if seen.iter().any(|i| !i.is_tunnel()) {
            seen
        } else if learning {
            Vec::new()
        } else {
            marker.clone()
        };
        (marker, knobs)
    }

    /// Apply the profile for `s.tier`: the knobs, the exit watch and the
    /// DSCP marker. Also used to re-apply after a tier or path change;
    /// `Knobs::apply` reverts whatever the new profile no longer wants.
    fn apply_tier(&mut self, s: &SessionInfo) {
        let profile = self.profile_now(s.tier, s.transport);
        let (marker, ifaces) = self.targets_for(s, &profile);
        self.applied_paths = Paths::new(&marker, &ifaces);
        self.last_path_check = Instant::now();

        let (skip, note) = coexist::skip_set(&self.cfg);
        if note.is_some() && note != self.bpftune_note {
            info!("{}", note.as_deref().unwrap_or_default());
        }
        self.bpftune_note = note;

        let mut changes = self.knobs.apply(&profile, &ifaces, &skip);
        maps::watch(&self.skel, s.tgid, true);
        // The meter only observes, so it runs in every tier and in dry-run.
        self.meter.attach(&self.skel, &self.meter_ifaces(s.ifindex));
        if profile.dscp {
            let names: Vec<&str> = marker.iter().map(|i| i.name.as_str()).collect();
            if self.dry_run {
                changes.push(format!(
                    "would DSCP-mark {} on {}",
                    self.cfg.dscp.class,
                    names.join(", ")
                ));
            } else {
                self.marker.attach(&self.skel, &marker);
                if !self.marker.ifaces().is_empty() {
                    changes.push(format!(
                        "dscp={} on {}",
                        self.cfg.dscp.class,
                        self.marker.ifaces().join(",")
                    ));
                }
            }
        } else {
            self.marker.detach_all(&self.skel);
        }
        if changes.is_empty() && profile_is_empty(&profile) {
            // The experiment's "all off" arm: the start of the match already
            // said so, and repeating it on every tier change is noise.
            debug!("{} profile: every setting is off for this match", s.tier);
        } else if changes.is_empty() {
            info!("{} profile: nothing to change (already tuned)", s.tier);
        } else {
            info!("{} profile: {}", s.tier, changes.join(", "));
        }
    }

    /// A match's figures and its timeline's file, as it ends and before
    /// [`Tuner::end_session`] clears what they come from. `event` is the
    /// timeline's last.
    fn close_match(
        &mut self,
        session: &SessionInfo,
        event: &str,
    ) -> (Option<health::Health>, Option<PathBuf>) {
        let ports = maps::read_port_rx(&self.skel);
        let reading = maps::next_reading(&mut self.skel);
        self.health.update(&ports, reading, Default::default());
        // The arm as the log and the timeline give it: with a note
        // when the setting had nothing to do in this match.
        let no_effect = self.arm.as_ref().and_then(|a| {
            a.no_effect(
                self.arm_in_place,
                !self.bulk.moved().is_empty(),
                session.transport == Transport::Tcp,
            )
        });
        let arm_noted = self.arm.as_ref().map(|a| a.label_with(no_effect));
        if let (Some(why), Some(t)) = (no_effect, self.timeline.as_mut()) {
            t.event(format!("experiment had no effect ({why})"));
        }
        let timeline = self.finish_timeline(event, Some((ports, reading)));
        let mut health = self.health.finish();
        // A TCP game's line also has the TCP observer's summary of
        // its session, and its retransmissions.
        let tcp = (session.transport == Transport::Tcp).then(|| {
            let summary = self.tcp_ending.take().or_else(|| {
                self.tcp_games
                    .as_ref()
                    .and_then(|o| o.current(session.tgid))
            });
            let retrans = self.tcp_retransmits().saturating_sub(self.tcp_retrans_base);
            (summary, retrans)
        });
        if let (Some((summary, retrans)), Some(h)) = (&tcp, health.as_mut()) {
            h.tcp = Some(
                summary
                    .as_ref()
                    .map_or_else(|| "session, no figures".into(), Summary::details),
            );
            h.tcp_retransmits = self.tcp_retrans_counted.then_some(*retrans);
        }
        if let Some(h) = health.as_mut() {
            h.bulk = self.bulk.moved();
            h.bulk_class = self.bulk_marks().then(|| self.cfg.bulk.class.clone());
            h.experiment = arm_noted.clone();
            h.game_tcp_bytes = self
                .game_tcp
                .1
                .saturating_sub(self.game_tcp.0.unwrap_or(self.game_tcp.1));
        }
        (health, timeline)
    }

    /// Stop marking, measuring and watching the game, and put every
    /// setting back.
    fn end_session(&mut self, tgid: Option<u32>) {
        if let Some(t) = tgid {
            maps::track_ports(&self.skel, t, false);
            maps::watch(&self.skel, t, false);
        }
        self.marker.detach_all(&self.skel);
        self.meter.detach_all(&self.skel);
        maps::clear_port_rx(&self.skel);
        maps::tcp_match(&mut self.skel, false);
        self.health.finish();
        self.egress.reset();
        self.arrivals.reset();
        self.told_arriving = false;
        self.bulk.reset();
        maps::clear_bulk(&mut self.skel);
        if self.tcp_games.is_none() {
            maps::count_tcp(&mut self.skel, false);
        }
        self.game_tcp = (None, 0);
        let (done, kept) = self.knobs.restore_all();
        if !done.is_empty() {
            debug!("restored: {}", done.join(", "));
        }
        for k in kept {
            info!("{k}");
        }
        self.session_start = None;
        self.arm = None;
        self.app_id = 0;
        self.started_at_ms = 0;
    }

    /// Unix milliseconds for a time on the detector's clock.
    fn unix_ms(&self, at: f64) -> u64 {
        let (now, then) = self.det_clock;
        let ago = (now - at).max(0.0) + then.elapsed().as_secs_f64();
        stats::now_unix_ms().saturating_sub((ago * 1000.0) as u64)
    }

    /// No game, a game in its menu (its traffic stays on this machine), or
    /// a match; with the game's pid, name and Steam app id.
    fn phase_now(&self) -> BusPhase {
        if let Some(s) = self.detector.session() {
            return BusPhase {
                phase: bus::Phase::Match,
                pid: s.tgid,
                game: s.name.clone(),
                app_id: self.app_id,
            };
        }
        match self.detector.watched() {
            Some((tgid, name, true)) => BusPhase {
                phase: bus::Phase::Menu,
                pid: tgid,
                game: name.to_string(),
                app_id: self.procs.app_id(tgid),
            },
            _ => BusPhase::default(),
        }
    }

    /// Act on one thing the detector reported.
    fn handle(&mut self, a: Action) {
        match a {
            Action::Start(s) => {
                match (s.transport, s.stream) {
                    (Transport::Udp, Some(role)) => info!(
                        "Match detected: {} (pid {}), a {role}, at ~{:.0} pkt/s (tx {:.0}, rx \
                         {:.0}) -> {} until it stops [{}]",
                        s.name, s.tgid, s.pps, s.tx_pps, s.rx_pps, s.tier, s.reason
                    ),
                    (Transport::Udp, None) => info!(
                        "Match detected: {} (pid {}) at ~{:.0} pkt/s (tx {:.0}, rx {:.0}) -> {} [{}]",
                        s.name, s.tgid, s.pps, s.tx_pps, s.rx_pps, s.tier, s.reason
                    ),
                    (Transport::Tcp, _) => info!(
                        "Match detected: {} (pid {}) talks TCP like a multiplayer game, ~{:.0} \
                         sends/s and ~{:.0} receives/s -> {} until it stops [{}]",
                        s.name, s.tgid, s.tx_pps, s.rx_pps, s.tier, s.reason
                    ),
                }
                self.session_start = Some(Instant::now());
                // A new day may mean a new setting under test.
                self.refresh_experiment();
                self.arm = self
                    .experiment
                    .as_ref()
                    .map(|(name, e)| experiment::draw(name, e, self.cfg.experiment.keep));
                // read before the tier is applied: afterwards an "on" match
                // would always find its own values in place
                self.arm_in_place = self
                    .arm
                    .as_ref()
                    .is_some_and(|a| !self.would_change(&a.setting));
                if let Some(a) = &self.arm {
                    info!(
                        "Experiment: {} for this match (chosen at random)",
                        a.label()
                    );
                }
                maps::count_tcp(&mut self.skel, true);
                self.egress.reset();
                self.arrivals.reset();
                self.told_arriving = false;
                // Learn the game's ports (for the marker and the meter) and
                // take the health baselines before anything changes.
                maps::clear_port_rx(&self.skel);
                maps::track_ports(&self.skel, s.tgid, true);
                // a TCP game's receives feed the meter in place of packets
                maps::tcp_match(&mut self.skel, s.transport == Transport::Tcp);
                self.tcp_retrans_base = self.tcp_retransmits();
                self.health.start(s.tgid, &self.candidates(&s));
                self.started_unix = stats::now_unix();
                self.app_id = self.procs.app_id(s.tgid);
                self.started_at_ms = self.unix_ms(s.began);
                // a TCP game's has its TCP bytes a second, and no gaps
                self.start_timeline(&s);
                self.apply_tier(&s);
                // Properties first, so a listener that reads them when the
                // signal arrives sees this match.
                self.publish();
                if let Some(b) = &self.bus {
                    b.match_started(
                        s.tgid,
                        &s.name,
                        &tier_name(s.tier),
                        &s.reason,
                        &self.arm_label(),
                    );
                }
            }
            Action::Retier { from, to } => {
                if let Some(s) = self.detector.session().cloned() {
                    info!(
                        "{}: traffic now ~{:.0} pkt/s (tx {:.0}, rx {:.0}); {from} -> {to}",
                        s.name, s.pps, s.tx_pps, s.rx_pps
                    );
                    if let Some(t) = self.timeline.as_mut() {
                        t.event(format!("{from} -> {to}"));
                    }
                    self.apply_tier(&s);
                    self.publish();
                    if let Some(b) = &self.bus {
                        b.tier_changed(s.tgid, &s.name, &tier_name(from), &tier_name(to));
                    }
                }
            }
            Action::End { session, reason } => {
                let secs = self.session_start.map_or(0, |t| t.elapsed().as_secs());
                let (health, timeline) =
                    self.close_match(&session, &format!("match ended ({reason})"));
                self.recent.push_front(RecentMatch {
                    name: session.name.clone(),
                    peak_tier: session.peak_tier.to_string(),
                    peak_pps: session.peak_pps,
                    duration_secs: secs,
                    ended: stats::now_unix(),
                    reason: reason.clone(),
                    health: health.clone(),
                });
                self.recent.truncate(5);
                let arm = self.arm_label();
                self.ended = Some(Ended {
                    started_at_ms: self.started_at_ms,
                    ended_at_ms: self.unix_ms(session.last_seen),
                    reason: reason.clone(),
                });
                self.end_session(Some(session.tgid));
                info!(
                    "Match ended after {} ({reason}); settings restored",
                    stats::fmt_dur(secs)
                );
                self.publish();
                if let Some(b) = &self.bus {
                    b.match_ended(
                        session.tgid,
                        &session.name,
                        &reason,
                        secs,
                        &tier_name(session.peak_tier),
                        &arm,
                        health.as_ref(),
                    );
                }
                if let Some(h) = health {
                    info!("{}: {}", session.name, h.summary());
                }
                if let Some(p) = timeline {
                    info!("{}: timeline written to {}", session.name, p.display());
                }
            }
            Action::Watch {
                tgid,
                name,
                ifindex,
            } => {
                debug!("{name} (pid {tgid}): watching where its traffic goes before tuning");
                maps::clear_port_rx(&self.skel);
                maps::track_ports(&self.skel, tgid, true);
                maps::watch(&self.skel, tgid, true);
                let ifaces = self.meter_ifaces(ifindex);
                self.meter.attach(&self.skel, &ifaces);
                self.meter_prev.clear();
            }
            Action::Unwatch { tgid } => {
                debug!("pid {tgid}: no longer watched");
                maps::track_ports(&self.skel, tgid, false);
                maps::watch(&self.skel, tgid, false);
                self.meter.detach_all(&self.skel);
                maps::clear_port_rx(&self.skel);
                self.meter_prev.clear();
            }
            Action::Local { tgid, name } => {
                info!(
                    "{name} (pid {tgid}): its traffic stays on this machine (a menu or a local \
                     server); waiting for traffic from outside before tuning"
                );
            }
            Action::Ignored {
                tgid,
                name,
                reason,
                pps,
                excluded,
            } => {
                // Deliberate exclusions (deny list, BPFRAG_GAME=0) are
                // expected and only logged at debug. A process with no game
                // signals at all is logged once at info: it may be a native
                // game that needs --allow.
                let start = classify::start_time(Path::new("/proc"), tgid).unwrap_or(0);
                let first = self.logged_ignores.insert((tgid, start));
                let level = if first && !excluded {
                    log::Level::Info
                } else {
                    log::Level::Debug
                };
                log::log!(
                    level,
                    "Ignoring game-like UDP from {name} (pid {tgid}, ~{pps:.0} pkt/s): {reason}"
                );
            }
        }
    }

    /// Per-tick upkeep while a match runs: refresh its health, and every
    /// 2 s follow the game if its traffic moves to another interface
    /// (docking, Wi-Fi to Ethernet, a VPN coming up).
    fn track_session(&mut self, dt: f64, samples: &[Sample]) {
        let Some(s) = self.detector.session().cloned() else {
            return;
        };
        let ports = maps::read_port_rx(&self.skel);
        let sends = maps::read_port_tx(&self.skel);
        let reading = maps::next_reading(&mut self.skel);
        if self.health.settle_due() {
            // a minute in: the gap figures cover play from here
            self.health.settle(&ports);
        }
        let game = samples.iter().find(|x| x.tgid == s.tgid);
        let over_tcp = s.transport == Transport::Tcp;
        let send = send_reading(&sends, &ports, reading, over_tcp);
        self.health.update(
            &ports,
            reading,
            crate::health::Game {
                tcp_rx: game.map(|x| x.tcp_rx_bytes),
                udp_tx: game.map(|x| x.tx_pkts),
                send,
                over_tcp,
            },
        );
        if let Some(d) = self.health.outage() {
            info!(
                "{}: nothing from the server for {d:.1} s while the game kept sending; \
                 counted as a stall",
                s.name
            );
            if let Some(t) = self.timeline.as_mut() {
                t.event(format!("nothing from the server for {d:.1} s (a stall)"));
            }
        }
        if let Some(x) = samples.iter().find(|x| x.tgid == s.tgid) {
            let outside = self.last_paths.map(|p| p.outside_pps);
            let udp = (x.tx_pkts, x.rx_pkts);
            if let Some(d) = self.health.connection(self.det_clock.0, dt, udp, outside) {
                info!(
                    "{}: nothing from the server for {d:.0} s while the game kept sending; \
                     receiving again",
                    s.name
                );
                if let Some(t) = self.timeline.as_mut() {
                    t.event(format!("nothing from the server for {d:.0} s"));
                }
            }
            let between = (s.transport == Transport::Tcp)
                .then(|| self.health.between(self.det_clock.0, dt, x.tcp_rx_msgs))
                .flatten();
            if let Some(d) = between {
                info!(
                    "{}: nothing from its servers for {d:.0} s; receiving again",
                    s.name
                );
                if let Some(t) = self.timeline.as_mut() {
                    t.event(format!("nothing from its servers for {d:.0} s"));
                }
            }
        }
        let retrans =
            (s.transport == Transport::Tcp && self.tcp_retrans_counted && self.timeline.is_some())
                .then(|| self.tcp_retransmits());
        if let Some(t) = self.timeline.as_mut() {
            let row = health::timeline::Row {
                tier: s.tier.name(),
                sample: samples.iter().find(|x| x.tgid == s.tgid),
                dt: Some(dt),
                ports: &ports,
                server: self.health.server(),
                peers: self.health.active_peers(),
                reading: Some(reading),
                send,
                tcp_retransmits: retrans,
            };
            if let Err(e) = t.row(&row) {
                warn!("Capture: can't write {}: {e}", t.path().display());
                self.timeline = None;
            }
        }
        if self.last_path_check.elapsed() < Duration::from_secs(2) {
            return;
        }
        self.last_path_check = Instant::now();
        self.egress
            .update(&maps::game_packets(&self.skel), self.last_path_check);
        let came_in: Vec<(u32, u64)> = maps::meter_packets(&self.skel)
            .into_iter()
            .filter(|(_, _, local)| !local)
            .map(|(i, n, _)| (i, n))
            .collect();
        self.arrivals.update(&came_in, self.last_path_check);
        self.tell_if_arriving_elsewhere(&s.name);
        let profile = self.profile_now(s.tier, s.transport);
        let (marker, knobs) = self.targets_for(&s, &profile);
        self.health
            .watch(if knobs.is_empty() { &marker } else { &knobs });
        let now = Paths::new(&marker, &knobs);
        if now == self.applied_paths {
            return;
        }
        let seen = iface_names(&self.seen_egress());
        if now.marker != self.applied_paths.marker {
            info!(
                "{}: network path changed ({} -> {}); re-applying {}",
                s.name,
                self.applied_paths.marker.join(","),
                now.marker.join(","),
                s.tier
            );
        } else if seen.is_empty() {
            info!(
                "{}: no game traffic seen on {} yet; per-interface settings go on all of them",
                s.name,
                now.knobs.join(",")
            );
        } else if seen == now.knobs {
            info!(
                "{}: game traffic leaves via {}; per-interface settings follow it",
                s.name,
                seen.join(",")
            );
        } else {
            info!(
                "{}: game traffic leaves via tunnel {}; per-interface settings go on {}",
                s.name,
                seen.join(","),
                now.knobs.join(",")
            );
        }
        self.apply_tier(&s);
    }

    /// Say once a match when the server's packets come in on a link the
    /// game doesn't send on. Worth knowing: the way out may be the worse
    /// link (Wi-Fi while the wire is plugged in), and it's what two links
    /// on one network do, each answering ARP for the other's address.
    fn tell_if_arriving_elsewhere(&mut self, game: &str) {
        if self.told_arriving {
            return;
        }
        let other = arriving_elsewhere(&self.egress.ifaces(), &self.arrivals.ifaces());
        if other.is_empty() {
            return;
        }
        self.told_arriving = true;
        let names = |v: Vec<u32>| {
            let mut n: Vec<String> = v.into_iter().filter_map(net::ifname).collect();
            n.sort();
            n.join(",")
        };
        let (out, back) = (names(self.egress.ifaces()), names(other));
        info!(
            "{game}: its packets leave on {out} but the server's arrive on {back}; \
             two links on one network do that, each answering ARP for the other's address"
        );
        if let Some(t) = self.timeline.as_mut() {
            t.event(format!("arriving on {back} not {out}"));
        }
    }

    /// The profile this match uses for `tier`: the configured one, minus
    /// whatever this match's experiment arm switches off.
    fn profile_now(&self, tier: Tier, transport: Transport) -> Profile {
        effective_profile(self.cfg.profile(tier), transport, self.arm.as_ref())
    }

    /// Like `targets()`, but with no interfaces for per-interface settings
    /// when the profile has none (an experiment's "off" arm): nothing then
    /// follows the game's path, and without the DSCP marker nothing counts
    /// which interface its packets leave on either.
    fn targets_for(&self, s: &SessionInfo, p: &Profile) -> (Vec<Iface>, Vec<Iface>) {
        let (marker, ifaces) = self.targets(s);
        if p.coalesce_usecs.is_none() && !p.wifi_powersave_off {
            (marker, Vec::new())
        } else {
            (marker, ifaces)
        }
    }

    /// The match's game's own TCP (map or replay downloads, say), and with
    /// `tcp = "tune"` or "observe", games that talk TCP.
    fn track_tcp(&mut self, dt: f64, samples: &[Sample]) {
        let session = self.detector.session().map(|s| (s.tgid, s.transport));
        let game = session.map(|(t, _)| t);
        if let Some(s) = game.and_then(|g| samples.iter().find(|s| s.tgid == g)) {
            let now = s.tcp_tx_bytes + s.tcp_rx_bytes;
            self.game_tcp = (Some(self.game_tcp.0.unwrap_or(now)), now);
        }
        let Some(obs) = self.tcp_games.as_mut() else {
            return;
        };
        let procs = &mut self.procs;
        // A UDP match's game has its own report. A TCP match's game is this
        // observer's: its session ending ends the match. Tagged processes
        // are followed like any other (BPFRAG_OBSERVE=1 adds logging, it
        // doesn't stop a game being tuned: 0.17.0 left them out, and a
        // tagged Path of Exile 2 was never tuned), but track_tagged logs
        // them, so their lines here are left out.
        let exclude: Vec<u32> = session
            .filter(|(_, t)| *t == Transport::Udp)
            .map(|(t, _)| t)
            .into_iter()
            .collect();
        let events = obs.tick(dt, samples, &exclude, |tgid| match procs.verdict(tgid) {
            (Verdict::Game(reason), name) => Some((name, reason)),
            _ => None,
        });
        let mut ended = Vec::new();
        let tagged = &self.tagged;
        let rest: Vec<ObsEvent> = events
            .into_iter()
            .filter(|e| match e {
                ObsEvent::Seen { tgid, .. } => {
                    !self.tcp_matched.contains(tgid) && !tagged.contains(*tgid)
                }
                ObsEvent::Ended { tgid, summary } if self.tcp_matched.remove(tgid) => {
                    ended.push((*tgid, summary.clone()));
                    false
                }
                ObsEvent::Ended { tgid, .. } => !tagged.contains(*tgid),
            })
            .collect();
        log_tcp_events(&rest, self.tcp_tune);
        for (tgid, summary) in ended {
            // after an exit the match is already over
            self.tcp_ending = Some(summary);
            let reason = format!("no TCP traffic for {}s", observe::QUIET_SECS);
            if let Some(a) = self.detector.end_tcp(tgid, reason) {
                self.handle(a);
            }
            self.tcp_ending = None;
        }
        self.end_slow_tcp_match();
        if self.tcp_tune {
            self.start_tcp_match(samples);
        }
    }

    /// A TCP match whose game has been below a multiplayer game's rate for
    /// `STOP_SECS` seconds ends, though its TCP hasn't gone quiet:
    /// Trackmania in solo play (2026-12-21) talks to its servers every 15 s
    /// or so, and a match lasted 25 minutes. The observer's session ends
    /// with it, so a later match's figures are its own.
    fn end_slow_tcp_match(&mut self) {
        let Some(tgid) = self
            .detector
            .session()
            .filter(|s| s.transport == Transport::Tcp && self.tcp_matched.contains(&s.tgid))
            .map(|s| s.tgid)
        else {
            return;
        };
        let Some(obs) = self.tcp_games.as_mut() else {
            return;
        };
        if obs.slow_for(tgid) < observe::STOP_SECS {
            return;
        }
        self.tcp_matched.remove(&tgid);
        self.tcp_ending = obs.restart(tgid);
        let reason = format!("its TCP below a game's rate for {}s", observe::STOP_SECS);
        if let Some(a) = self.detector.end_tcp(tgid, reason) {
            self.handle(a);
        }
        self.tcp_ending = None;
    }

    /// `tcp = "tune"`: the first game the TCP observer is following whose
    /// last few seconds look like a multiplayer game's becomes a match, if
    /// there isn't one, or only a game stream's.
    fn start_tcp_match(&mut self, samples: &[Sample]) {
        if self.detector.session().is_some() && !self.detector.streaming() {
            return;
        }
        let Some(obs) = self.tcp_games.as_ref() else {
            return;
        };
        // its last ten active seconds' shape, and a game's rate in each of
        // the last ten seconds: traffic every 15 s keeps a session going,
        // and its last ten active seconds can be from minutes ago
        let pick = obs.watching().into_iter().find_map(|(tgid, _)| {
            let s = obs.recent(tgid, observe::SHAPE_SECS)?;
            (s.looks_multiplayer() && obs.steady(tgid) == Some(true)).then_some((tgid, s))
        });
        let Some((tgid, s)) = pick else {
            return;
        };
        let (Verdict::Game(reason), name) = self.procs.verdict(tgid) else {
            return;
        };
        let ifindex = samples
            .iter()
            .find(|x| x.tgid == tgid)
            .map_or(0, |x| x.ifindex);
        let now = self.det_clock.0;
        let actions = self.detector.start_tcp(
            now,
            now - observe::SHAPE_SECS as f64,
            tgid,
            name,
            reason,
            (s.tx_per_s, s.rx_per_s),
            ifindex,
        );
        if actions.iter().any(|a| matches!(a, Action::Start(_))) {
            self.tcp_matched.insert(tgid);
        }
        for a in actions {
            self.handle(a);
        }
    }

    /// Processes tagged BPFRAG_OBSERVE=1: find new ones every few seconds,
    /// have the BPF side count their TCP, and log their UDP and TCP.
    fn track_tagged(&mut self, dt: f64, samples: &[Sample]) {
        if self
            .tagged_scan
            .is_none_or(|t| t.elapsed() >= TAG_SCAN_EVERY)
        {
            self.tagged_scan = Some(Instant::now());
            let ch = self.tagged.scan();
            for &t in &ch.added {
                debug!(
                    "{}: pid {t} ({}) is tagged; its traffic will be logged",
                    tagged::VAR,
                    self.procs.label(t)
                );
                maps::observe(&self.skel, t, true);
            }
            for &t in &ch.gone {
                maps::observe(&self.skel, t, false);
            }
            if !ch.added.is_empty() || !ch.gone.is_empty() {
                maps::observe_active(&mut self.skel, !self.tagged.is_empty());
            }
        }
        // Always ticked, even with nothing tagged: an exit ends a session.
        let mine: Vec<Sample> = samples
            .iter()
            .filter(|s| self.tagged.contains(s.tgid))
            .copied()
            .collect();
        let procs = &self.procs;
        for obs in &mut self.observed {
            let events = obs.tick(dt, &mine, &[], |tgid| {
                Some((procs.label(tgid), String::new()))
            });
            log_observed(obs.proto(), &events);
        }
    }

    /// "Some Game (pid 4242): TCP, UDP" for each tagged process
    /// being logged, for --status.
    fn observing(&self) -> Vec<String> {
        let mut by_name: Vec<(String, Vec<&str>)> = Vec::new();
        for obs in &self.observed {
            for (_, name) in obs.watching() {
                match by_name.iter_mut().find(|(n, _)| *n == name) {
                    Some((_, protos)) => protos.push(obs.proto().name()),
                    None => by_name.push((name, vec![obs.proto().name()])),
                }
            }
        }
        by_name
            .into_iter()
            .map(|(n, p)| format!("{n}: {}", p.join(", ")))
            .collect()
    }

    /// Settle which setting is under test, logging it when that changes:
    /// a fixed one once, a "random" one once per period (a day from 05:00,
    /// or a boot), picked from the pool and saved so a restart keeps it.
    fn refresh_experiment(&mut self) {
        let off_share = (1.0 - self.cfg.experiment.keep) * 100.0;
        match self.plan.clone() {
            ExperimentPlan::None => self.experiment = None,
            ExperimentPlan::Fixed(name, s) => {
                if self.experiment.is_none() {
                    info!(
                        "Experiment: {name} is switched off in {off_share:.0}% of matches, chosen at random"
                    );
                    self.experiment = Some((name, s));
                }
            }
            ExperimentPlan::Random => {
                let e = &self.cfg.experiment;
                let period = experiment::period_key(e.period);
                if period == self.experiment_period {
                    return;
                }
                // Which settings are already in place, and wired or Wi-Fi,
                // depend on the network: at boot it may not be up yet, and
                // a pick made then would be kept all day. Wait for a route,
                // unless today's pick is saved already.
                let route = net::primary_default_route();
                let state = PathBuf::from(&self.cfg.general.state_dir);
                let saved = experiment::load_pick(&state);
                if route.is_none() && !saved.as_ref().is_some_and(|p| p.period == period) {
                    debug!("Experiment: no network route yet; picking once there is one");
                    self.experiment = None;
                    return;
                }
                self.experiment_period = period.clone();
                let link = match route {
                    Some(i) if net::is_wireless(&i.name) => experiment::Link::Wifi,
                    _ => experiment::Link::Wired,
                };
                let names = experiment::pool_names(&e.pool, link);
                let (cands, in_place) = experiment::candidates(
                    &names,
                    &self.cfg.profiles,
                    self.cfg.bulk.enabled,
                    self.cfg.detect.tcp == TcpMode::Tune,
                    |s| self.would_change(s),
                );
                let pool = match (&e.pool, link) {
                    (Pool::List(_), _) => "the configured pool".to_string(),
                    (Pool::Named(n), _) if n != "auto" => format!("the {n} pool"),
                    (_, experiment::Link::Wired) => "the wired pool".into(),
                    (_, experiment::Link::Wifi) => "the Wi-Fi pool".into(),
                };
                let when = match e.period {
                    Period::Day => "today",
                    Period::Boot => "this boot",
                };
                let names: Vec<String> = cands.iter().map(|(n, _)| n.clone()).collect();
                let Some((name, fresh)) =
                    experiment::pick_for(&period, saved.as_ref(), &names, experiment::random_index)
                else {
                    info!(
                        "Experiment: nothing in {pool} would change anything here{}; none {when}",
                        if in_place.is_empty() {
                            String::new()
                        } else {
                            format!(" ({} already in place)", in_place.join(", "))
                        }
                    );
                    self.experiment = None;
                    return;
                };
                let setting = cands
                    .iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, s)| s.clone());
                let Some(setting) = setting else {
                    return;
                };
                if fresh {
                    let pick = experiment::Pick {
                        period,
                        setting: name.clone(),
                    };
                    if let Err(e) = experiment::save_pick(&state, &pick) {
                        warn!(
                            "Experiment: can't save {when}'s pick in {}: {e}; a restart will pick again",
                            state.display()
                        );
                    }
                    let left_out = if in_place.is_empty() {
                        String::new()
                    } else {
                        format!("; left out as already in place: {}", in_place.join(", "))
                    };
                    info!(
                        "Experiment for {when}: {name}, switched off in {off_share:.0}% of matches \
                         (picked at random from {pool}: {}{left_out})",
                        names.join(", ")
                    );
                } else {
                    info!(
                        "Experiment for {when}: {name}, switched off in {off_share:.0}% of matches \
                         (picked earlier {when})"
                    );
                }
                self.experiment = Some((name, setting));
            }
        }
    }

    /// Would switching `s` off make a difference on this machine? Settings
    /// already at their tier values (by the distribution, by hand, or by
    /// bpftune, which bpfrag leaves its sysctls to) would leave both arms
    /// the same, so they're left out of a random pick.
    fn would_change(&self, s: &experiment::Setting) -> bool {
        use experiment::Setting;
        let (skip, _) = coexist::skip_set(&self.cfg);
        let sysctl_changes = |k: &str| {
            if skip.contains(k) {
                return false;
            }
            let Some(cur) = sysctl_path(k).and_then(|p| read_trim(p).ok()) else {
                return false;
            };
            let cur = norm_ws(&cur);
            self.cfg
                .profiles
                .iter()
                .filter_map(|p| p.sysctl.get(k))
                .any(|v| target_for(v, &cur).is_some_and(|t| t != cur))
        };
        match s {
            Setting::Sysctls(keys) => keys.iter().any(|k| sysctl_changes(k)),
            Setting::Sysctl(k) => sysctl_changes(k),
            Setting::Writeback => self
                .cfg
                .profiles
                .iter()
                .filter_map(|p| p.writeback)
                .any(|w| writeback_would_tighten(&w)),
            Setting::WifiPowerSave => net::default_route_ifaces().iter().any(|i| {
                net::is_wireless(&i.name)
                    && net::nl80211::get_power_save(i.ifindex).unwrap_or(false)
            }),
            Setting::Coalescing => net::default_route_ifaces().iter().any(|i| {
                i.physical
                    && !net::is_wireless(&i.name)
                    && net::ethtool::get_coalesce(&i.name).is_ok()
            }),
            Setting::TcpThinLinearTimeouts => {
                if skip.contains("net.ipv4.tcp_thin_linear_timeouts") {
                    return false;
                }
                let Some(cur) = sysctl_path("net.ipv4.tcp_thin_linear_timeouts")
                    .and_then(|p| read_trim(p).ok())
                else {
                    return false;
                };
                let cur = norm_ws(&cur);
                target_for("1", &cur).is_some_and(|t| t != cur)
            }
            Setting::Dscp | Setting::Bulk | Setting::All => true,
        }
    }

    /// `[capture] timeline`: open this match's file.
    fn start_timeline(&mut self, s: &SessionInfo) {
        self.timeline = None;
        if !self.cfg.capture.timeline {
            return;
        }
        let dir = Path::new(&self.cfg.general.run_dir).join("captures");
        let about = format!(
            "bpfrag {}{}; {} (pid {}) [{}]{}; experiment: {}",
            env!("CARGO_PKG_VERSION"),
            if self.dry_run { " (dry run)" } else { "" },
            s.name,
            s.tgid,
            s.reason,
            // its gaps are between receives, not arrivals; a stream's are
            // between video frames or the player's input
            match (s.transport, s.stream) {
                (Transport::Tcp, _) => " over TCP".to_string(),
                (_, Some(role)) => format!(" {role}"),
                _ => String::new(),
            },
            self.arm
                .as_ref()
                .map_or_else(|| "none".to_string(), experiment::Arm::label),
        );
        match Timeline::create(
            &dir,
            self.cfg.capture.keep,
            self.started_unix,
            &s.name,
            &about,
        ) {
            Ok(mut t) => {
                t.event(format!("match detected ({})", s.tier));
                self.timeline = Some(t);
            }
            Err(e) => warn!("Capture: can't start a timeline in {}: {e}", dir.display()),
        }
    }

    /// Close this match's timeline with a last row for `event`; its path
    /// if it was written.
    /// The timeline's last row and the file. `last`: the meter's final
    /// reading, if health just took it (its number gives each port's
    /// longest gap in it); otherwise the ports are read here.
    fn finish_timeline(
        &mut self,
        event: &str,
        last: Option<(Vec<(u16, bpf_intf::port_rx)>, u32)>,
    ) -> Option<PathBuf> {
        let mut t = self.timeline.take()?;
        t.event(event);
        let (ports, reading) = match last {
            Some((p, r)) => (p, Some(r)),
            None => (maps::read_port_rx(&self.skel), None),
        };
        let row = health::timeline::Row {
            tier: "",
            ports: &ports,
            server: self.health.server(),
            peers: self.health.active_peers(),
            reading,
            ..Default::default()
        };
        let path = t.path().to_path_buf();
        match t.row(&row).and_then(|()| t.finish()) {
            Ok(p) => Some(p),
            Err(e) => {
                warn!("Capture: can't write {}: {e}", path.display());
                None
            }
        }
    }

    /// The game's server: the first, and each change, at info; addresses
    /// only at debug (see `health::peers`).
    fn log_server(&mut self, game: &str, e: &ServerEvent) {
        match e {
            ServerEvent::First { peer, label, pps } => {
                info!(
                    "{game}: receiving from server {label} on local port {} (~{pps:.0} pkt/s)",
                    peer.lport
                );
                debug!("{game}: server {label} is {}", peer.addr);
                if let Some(t) = self.timeline.as_mut() {
                    t.event(format!("server {label}"));
                }
            }
            ServerEvent::Changed {
                from_label,
                from_pps,
                to,
                to_label,
                pps,
                ..
            } => {
                info!(
                    "{game}: server changed from {from_label} (now ~{from_pps:.0} pkt/s) to \
                     {to_label} on local port {} (~{pps:.0} pkt/s)",
                    to.lport
                );
                debug!("{game}: server {to_label} is {}", to.addr);
                if let Some(t) = self.timeline.as_mut() {
                    t.event(format!("server {from_label} -> {to_label}"));
                }
            }
        }
    }

    /// Segments the game's TCP connections have sent again, since bpfrag
    /// started.
    fn tcp_retransmits(&self) -> u64 {
        maps::read_global_stats(&self.skel)[bpf_intf::STAT_GAME_TCP_RETRANS as usize]
    }

    /// This match's experiment arm, or "" (for the D-Bus signals).
    fn arm_label(&self) -> String {
        self.arm
            .as_ref()
            .map(experiment::Arm::label)
            .unwrap_or_default()
    }

    /// What the D-Bus properties should say now.
    fn bus_state(&self) -> bus::State {
        let Some(s) = self.detector.session() else {
            return bus::State::default();
        };
        bus::State {
            phase: bus::Phase::Match,
            started_at_ms: self.started_at_ms,
            app_id: self.app_id,
            game_pid: s.tgid,
            game: s.name.clone(),
            reason: s.reason.clone(),
            tier: tier_name(s.tier),
            since: self.started_unix,
            experiment: self.arm_label(),
            applied: self
                .knobs
                .view()
                .into_iter()
                .map(|a| (a.knob, a.value, a.baseline))
                .collect(),
        }
    }

    /// Bring the D-Bus properties up to date (only changes are sent),
    /// then send StateChanged if the state moved.
    fn publish(&mut self) {
        if self.bus.is_none() {
            return;
        }
        let mut state = self.bus_state();
        let now = self.phase_now();
        state.phase = now.phase;
        if let Some(b) = self.bus.as_mut() {
            b.set(state);
        }
        if now.phase == self.bus_phase.phase {
            // A match that ends straight into another one isn't possible
            // (a new match needs its own start), so nothing ended unseen.
            self.ended = None;
            return;
        }
        let at = match now.phase {
            bus::Phase::Match => self.started_at_ms,
            _ => self
                .ended
                .as_ref()
                .map_or_else(stats::now_unix_ms, |e| e.ended_at_ms),
        };
        let info = state_info(&self.bus_phase, &now, at, self.ended.take().as_ref());
        if let Some(b) = self.bus.as_ref() {
            b.state_changed(now.phase, info);
        }
        self.bus_phase = now;
    }

    /// What happens to bulk packets, for the log and --monitor.
    fn bulk_marking(&self) -> String {
        if !self.cfg.bulk.enabled {
            "not marked: bulk.enabled is off".into()
        } else if self.arm.as_ref().is_some_and(experiment::Arm::stops_bulk) {
            "not marked: the experiment switched it off for this match".into()
        } else if self.dry_run {
            format!("dry run: would mark {}", self.cfg.bulk.class)
        } else {
            format!("marked {}", self.cfg.bulk.class)
        }
    }

    /// Are bulk packets marked this match? Marking needs the DSCP marker,
    /// which a dry run never attaches.
    fn bulk_marks(&self) -> bool {
        self.cfg.bulk.enabled
            && !self.dry_run
            && !self.arm.as_ref().is_some_and(experiment::Arm::stops_bulk)
    }

    /// Follow which other processes move bulk data while a match is on.
    fn track_bulk(&mut self, dt: f64, samples: &[Sample]) {
        let Some(game) = self.detector.session().map(|s| s.tgid) else {
            return;
        };
        let procs = &self.procs;
        let mut names = |tgid: u32| procs.names(tgid);
        let events = self.bulk.tick(dt, samples, &[game], &mut names);
        let mark = self.bulk_marks();
        for e in &events {
            match e {
                BulkEvent::Started(p) => {
                    info!(
                        "Bulk transfer during the match: {} at {} ({})",
                        p.name,
                        stats::fmt_mbps(p.mbps),
                        self.bulk_marking()
                    );
                    if mark {
                        maps::bulk_tgid(&self.skel, p.tgid, true);
                    }
                }
                BulkEvent::Stopped { tgid, name } => {
                    info!("{name} is no longer moving bulk data");
                    if mark {
                        maps::bulk_tgid(&self.skel, *tgid, false);
                    }
                }
            }
        }
        if mark && !events.is_empty() {
            let any = !self.bulk.bulk().is_empty();
            maps::bulk_active(&mut self.skel, any);
        }
    }

    fn get_metrics(&mut self) -> Metrics {
        let session = self.detector.session().map(|s| SessionMetrics {
            tgid: s.tgid,
            name: s.name.clone(),
            reason: s.reason.clone(),
            tier: s.tier.to_string(),
            pps: s.pps,
            since_secs: self
                .session_start
                .map(|t| t.elapsed().as_secs())
                .unwrap_or(0),
            egress: iface_names(&self.seen_egress()),
            health: self.health.latest().cloned(),
            bulk: self
                .bulk
                .bulk()
                .into_iter()
                .map(|b| BulkMetric {
                    name: b.name,
                    mbps: b.mbps,
                })
                .collect(),
            bulk_marking: self.bulk_marking(),
            experiment: self.arm.as_ref().map(experiment::Arm::label),
        });
        let applied = self
            .knobs
            .view()
            .into_iter()
            .map(|a| AppliedMetric {
                knob: a.knob,
                value: a.value,
                baseline: a.baseline,
            })
            .collect();
        let ifs = self.marker.ifaces();
        let dscp = (!ifs.is_empty()).then(|| DscpMetrics {
            class: self.cfg.dscp.class.clone(),
            interfaces: ifs,
            ports: maps::marked_ports(&self.skel),
        });
        let g = maps::read_global_stats(&self.skel);
        let (udp_procs, udp_pps) = self.detector.totals();
        let counters = Counters {
            udp_procs,
            udp_pps,
            tc_seen: g[bpf_intf::STAT_TC_SEEN as usize],
            dscp_marked: g[bpf_intf::STAT_DSCP_MARKED as usize],
            dscp_kept: g[bpf_intf::STAT_DSCP_KEPT as usize],
            exits: g[bpf_intf::STAT_EXITS as usize],
            events_dropped: g[bpf_intf::STAT_EVENTS_DROPPED as usize],
            bulk_marked: g[bpf_intf::STAT_BULK_MARKED as usize],
        };
        if self
            .neighbours_at
            .is_none_or(|t| t.elapsed() > Duration::from_secs(30))
        {
            self.neighbours = coexist::neighbours();
            self.neighbours_at = Some(Instant::now());
        }
        let mut neighbours: Vec<String> = self.bpftune_note.iter().cloned().collect();
        neighbours.extend(self.neighbours.iter().cloned());
        let views = self.detector.view(6);
        let top = views
            .into_iter()
            .map(|p| {
                let (v, name) = self.procs.lookup(p.tgid);
                TopProc {
                    tgid: p.tgid,
                    name,
                    pps: p.pps,
                    tx_pps: p.tx_pps,
                    rx_pps: p.rx_pps,
                    avg_size: p.avg_size,
                    jitter: if p.jitter.is_finite() { p.jitter } else { -1.0 },
                    verdict: v.describe(),
                }
            })
            .collect();
        Metrics {
            version: env!("CARGO_PKG_VERSION").into(),
            pid: std::process::id(),
            updated: stats::now_unix(),
            dry_run: self.dry_run,
            session,
            applied,
            dscp,
            counters,
            neighbours,
            top,
            recent: self.recent.iter().cloned().collect(),
            observing: self.observing(),
            waiting: self
                .detector
                .watched()
                .filter(|(_, _, local)| *local)
                .map(|(tgid, name, _)| {
                    format!(
                        "{name} (pid {tgid}) is running, its traffic staying on this machine \
                         (a menu or a local server): nothing is tuned until traffic comes from outside"
                    )
                }),
        }
    }

    /// The main loop, until `shutdown` is set (see the module docs).
    pub fn run(&mut self, shutdown: Arc<AtomicBool>) -> Result<()> {
        // The ring buffer callback can't borrow `self`, so it collects
        // exited tgids here and the loop handles them.
        let exits: Rc<RefCell<Vec<u32>>> = Rc::new(RefCell::new(Vec::new()));
        let events = maps::events_handle(&self.skel)?;
        let mut rbb = RingBufferBuilder::new();
        {
            let exits = exits.clone();
            rbb.add(&events, move |data: &[u8]| {
                if let Some(e) = maps::decode_event(data).filter(|e| e.kind == bpf_intf::EVENT_EXIT)
                {
                    exits.borrow_mut().push(e.tgid);
                }
                0
            })?;
        }
        let rb = rbb.build()?;

        let tick = TICK;
        let t0 = Instant::now();
        let mut last = t0;
        let mut next = t0 + tick;
        let mut next_stats = self.stats_every.map(|d| t0 + d);

        info!(
            "bpfrag {} started{}; waiting for game traffic",
            env!("CARGO_PKG_VERSION"),
            if self.dry_run {
                " in dry-run mode (logging only, nothing is changed)"
            } else {
                ""
            }
        );

        if self.plan != ExperimentPlan::None {
            self.refresh_experiment();
        } else if self.dry_run && !self.cfg.experiment.setting.trim().is_empty() {
            info!("Experiment: not run in a dry run (nothing is changed to switch off)");
        }

        while !shutdown.load(Ordering::Relaxed) {
            // Sleep in the ring buffer until the next tick, waking at least
            // every 250 ms so a game exit is acted on promptly.
            let wait = next
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(250));
            if let Err(e) = rb.poll(wait) {
                debug!("ringbuf poll: {e}");
            }
            // Answer property reads (so they wait at most one wake-up).
            if let Some(b) = self.bus.as_mut() {
                b.pump();
            }
            let exited: Vec<u32> = exits.borrow_mut().drain(..).collect();
            for tgid in exited {
                if let Some(a) = self.detector.on_exit(tgid) {
                    self.handle(a);
                }
            }

            let now = Instant::now();
            if now < next {
                continue;
            }
            // Rates are per real elapsed second, not per nominal tick.
            let dt = (now - last).as_secs_f64();
            last = now;
            next = now + tick;

            let samples = maps::read_proc_stats(&self.skel);
            self.last_paths = None;
            if self.detector.wants_paths() {
                let p = self.read_paths(dt);
                self.last_paths = Some(p);
                self.detector.paths(p);
            }
            if let Some(name) = self.detector.session().map(|s| s.name.clone()) {
                // the game's peers this second, before the tick, so the
                // window the detector judges the tier on gets its own
                // relay traffic
                let peers: Vec<_> = maps::read_game_peers(&self.skel)
                    .into_iter()
                    .map(|(p, r)| (p, r.pkts))
                    .collect();
                for e in self.health.servers(dt, &peers) {
                    self.log_server(&name, &e);
                }
                self.detector.others(self.health.others_pps());
            }
            self.det_clock = (now.duration_since(t0).as_secs_f64(), now);
            let actions = self
                .detector
                .tick(self.det_clock.0, dt, &samples, &mut self.procs);
            for a in actions {
                self.handle(a);
            }
            self.track_bulk(dt, &samples);
            self.track_tcp(dt, &samples);
            self.track_tagged(dt, &samples);

            self.track_session(dt, &samples);
            // Settings can move mid-match (a new network path).
            self.publish();
            let m = self.get_metrics();
            if let Err(e) = stats::write(&self.run_dir, &m) {
                debug!("stats write: {e:#}");
            }

            if next_stats.is_some_and(|ns| now >= ns) {
                info!("{}", m.line());
                next_stats = self.stats_every.map(|d| now + d);
            }
        }
        info!("shutting down");
        Ok(())
    }
}

impl Drop for Tuner<'_> {
    fn drop(&mut self) {
        let arm = self.arm_label();
        let started_at_ms = self.started_at_ms;
        let secs = self.session_start.map_or(0, |t| t.elapsed().as_secs());
        let session = self.detector.take_session();
        let (health, timeline) = session
            .as_ref()
            .map_or((None, None), |s| self.close_match(s, "bpfrag stopped"));
        self.end_session(session.as_ref().map(|s| s.tgid));
        if let Some(s) = &session {
            info!(
                "Match ended after {} (bpfrag stopped); settings restored",
                stats::fmt_dur(secs)
            );
            if let Some(h) = &health {
                info!("{}: {}", s.name, h.summary());
            }
            if let Some(p) = timeline {
                info!("{}: timeline written to {}", s.name, p.display());
            }
        }
        stats::remove(&self.run_dir);
        if let Some(obs) = self.tcp_games.as_mut() {
            let events: Vec<ObsEvent> = obs
                .finish()
                .into_iter()
                .filter(|e| !matches!(e, ObsEvent::Ended { tgid, .. } if self.tcp_matched.contains(tgid)))
                .collect();
            log_tcp_events(&events, self.tcp_tune);
        }
        for obs in &mut self.observed {
            log_observed(obs.proto(), &obs.finish());
        }
        // Tell listeners the match is over for them too: its settings
        // have just been restored.
        let left = (self.bus_phase.phase != bus::Phase::Idle).then(|| {
            let ended = session.as_ref().map(|s| Ended {
                started_at_ms,
                ended_at_ms: self.unix_ms(s.last_seen),
                reason: "bpfrag stopped".into(),
            });
            let at = ended
                .as_ref()
                .map_or_else(stats::now_unix_ms, |e| e.ended_at_ms);
            state_info(&self.bus_phase, &BusPhase::default(), at, ended.as_ref())
        });
        if let Some(b) = self.bus.as_mut() {
            b.set(bus::State::default());
            if let Some(info) = left {
                b.state_changed(bus::Phase::Idle, info);
            }
            if let Some(s) = &session {
                let peak = tier_name(s.peak_tier);
                b.match_ended(
                    s.tgid,
                    &s.name,
                    "bpfrag stopped",
                    secs,
                    &peak,
                    &arm,
                    health.as_ref(),
                );
            }
            b.flush();
        }
    }
}

/// The TCP observer's events for sessions that didn't become matches.
/// With `tune`, a game seen talking TCP is tuned once its traffic looks
/// like a multiplayer game's, so "seen" is only worth a debug line; a
/// session that ends untuned is summed up, so it's clear why.
fn log_tcp_events(events: &[ObsEvent], tune: bool) {
    for e in events {
        match e {
            ObsEvent::Seen {
                tgid,
                name,
                reason,
                tx_per_s,
                rx_per_s,
            } if tune => debug!(
                "TCP game seen: {name} (pid {tgid}) at ~{tx_per_s:.0} sends/s and \
                 ~{rx_per_s:.0} receives/s [{reason}]; tuned once it looks like a multiplayer game"
            ),
            ObsEvent::Seen {
                tgid,
                name,
                reason,
                tx_per_s,
                rx_per_s,
            } => info!(
                "TCP game seen: {name} (pid {tgid}) at ~{tx_per_s:.0} sends/s and \
                 ~{rx_per_s:.0} receives/s [{reason}]; observing only, nothing is tuned"
            ),
            ObsEvent::Ended { summary, .. } if tune => info!(
                "TCP game session, not tuned (it didn't look like a multiplayer game): {}",
                summary.describe()
            ),
            ObsEvent::Ended { summary, .. } => {
                info!("TCP game session: {}", summary.describe())
            }
        }
    }
}

fn log_observed(proto: Proto, events: &[ObsEvent]) {
    for e in events {
        match e {
            ObsEvent::Seen {
                name,
                tx_per_s,
                rx_per_s,
                ..
            } => info!(
                "Observing {name}: {} at ~{tx_per_s:.0} sends/s and ~{rx_per_s:.0} \
                 receives/s [{}=1]",
                proto.name(),
                tagged::VAR
            ),
            ObsEvent::Ended { summary, .. } => info!(
                "Observed {}: {} {}",
                summary.name,
                proto.name(),
                summary.details()
            ),
        }
    }
}

/// The profile one match uses: the tier's configured settings,
/// `net.ipv4.tcp_thin_linear_timeouts = 1` when it's a TCP match, and
/// minus whatever an experiment arm switches off.
fn effective_profile(
    base: &Profile,
    transport: Transport,
    arm: Option<&experiment::Arm>,
) -> Profile {
    let mut p = base.clone();
    if transport != Transport::Tcp {
        p.tcp_thin_linear_timeouts = false;
    }
    if let Some(a) = arm {
        a.apply(&mut p);
    }
    if p.tcp_thin_linear_timeouts {
        p.sysctl
            .entry("net.ipv4.tcp_thin_linear_timeouts".into())
            .or_insert_with(|| "1".into());
    }
    p
}

/// No setting at all: what an experiment's "all off" arm leaves.
fn profile_is_empty(p: &Profile) -> bool {
    p.sysctl.is_empty()
        && !p.dscp
        && p.coalesce_usecs.is_none()
        && !p.wifi_powersave_off
        && p.writeback.is_none()
        && !p.tcp_thin_linear_timeouts
}

/// Tier names on the bus are lower case, like Waybar's `class`.
fn tier_name(t: Tier) -> String {
    t.name().to_lowercase()
}

/// The game's sending as `port_tx` has it: stalls so far over its ports,
/// and the longest gap in `reading` on any. Only ports the arrival meter
/// has heard from outside on count: the game also sends to its own menu
/// server over loopback, and that going quiet isn't the match. None if it
/// hasn't sent, and for a game over TCP: the meter times UDP, and the
/// little UDP such a game sends isn't its play (Path of Exile 2 looks a
/// name up every ten minutes or so, which put "the game's own sending:
/// longest gap 0 ms, 0 stalls" back in its line on 2026-12-14).
fn send_reading(
    sends: &[(u16, bpf_intf::port_tx)],
    ports: &[(u16, bpf_intf::port_rx)],
    reading: u32,
    over_tcp: bool,
) -> Option<(u64, u64)> {
    if over_tcp {
        return None;
    }
    let mine: Vec<&bpf_intf::port_tx> = sends
        .iter()
        .filter(|(p, _)| ports.iter().any(|(q, r)| q == p && r.pkts > 0))
        .map(|(_, t)| t)
        .collect();
    if mine.is_empty() {
        return None;
    }
    let stalls = mine.iter().map(|t| u64::from(t.stalls)).sum();
    let max = mine
        .iter()
        .filter(|t| t.reading == reading)
        .map(|t| t.reading_max_ns)
        .max()
        .unwrap_or(0);
    Some((stalls, max))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::builtin_profiles;
    use crate::experiment::Setting;

    #[test]
    fn the_games_menu_port_isnt_its_sending() {
        let tx = |stalls, max| bpf_intf::port_tx {
            stalls,
            reading: 7,
            reading_max_ns: max,
            ..Default::default()
        };
        let rx = bpf_intf::port_rx {
            pkts: 500,
            ..Default::default()
        };
        // 40000 got packets from outside; 50000 only sends (loopback menu)
        let sends = [(40000, tx(1, 30_000_000)), (50000, tx(4, 900_000_000))];
        let ports = [(40000, rx)];
        assert_eq!(
            send_reading(&sends, &ports, 7, false),
            Some((1, 30_000_000)),
            "the menu port's stalls and long gap are left out"
        );
        // nothing from outside yet: nothing to report
        assert_eq!(send_reading(&sends, &[], 7, false), None);
    }

    #[test]
    fn a_tcp_games_lookups_arent_its_sending() {
        // Path of Exile 2, 2026-12-14: two UDP packets out and two back
        // every ten minutes or so, a name looked up
        let sends = [(
            41000,
            bpf_intf::port_tx {
                reading: 7,
                ..Default::default()
            },
        )];
        let ports = [(
            41000,
            bpf_intf::port_rx {
                pkts: 2,
                ..Default::default()
            },
        )];
        assert_eq!(send_reading(&sends, &ports, 7, true), None);
        assert_eq!(send_reading(&sends, &ports, 7, false), Some((0, 0)));
    }

    #[test]
    fn only_the_all_off_arm_leaves_an_empty_profile() {
        for p in builtin_profiles() {
            assert!(!profile_is_empty(&p), "{}", p.tier);
            let mut off = p.clone();
            Setting::All.strip(&mut off);
            assert!(profile_is_empty(&off));
            let mut one = p.clone();
            Setting::Dscp.strip(&mut one);
            assert!(!profile_is_empty(&one));
        }
    }

    #[test]
    fn tcp_thin_linear_timeouts_only_applies_to_tcp_matches() {
        let base = &builtin_profiles()[1];
        let udp = effective_profile(base, Transport::Udp, None);
        assert!(!udp.tcp_thin_linear_timeouts);
        assert!(!udp.sysctl.contains_key("net.ipv4.tcp_thin_linear_timeouts"));

        let tcp = effective_profile(base, Transport::Tcp, None);
        assert_eq!(
            tcp.sysctl
                .get("net.ipv4.tcp_thin_linear_timeouts")
                .map(String::as_str),
            Some("1")
        );

        let off = experiment::Arm {
            name: "tcp_thin_linear_timeouts".into(),
            setting: Setting::TcpThinLinearTimeouts,
            on: false,
        };
        let stripped = effective_profile(base, Transport::Tcp, Some(&off));
        assert!(
            !stripped
                .sysctl
                .contains_key("net.ipv4.tcp_thin_linear_timeouts")
        );
    }
}
