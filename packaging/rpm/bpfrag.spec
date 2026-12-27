# SPDX-License-Identifier: MIT
#
# Builds offline from two tarballs: the source and the crates it needs
# (cargo vendor). Each GitHub release carries both, so `spectool -g` or
# COPR can fetch them; packaging/rpm/build.sh makes the same two files
# from a checkout and runs rpmbuild.

# libbpf (C, vendored by libbpf-sys) is built into a static library;
# keep its objects plain so they link into the Rust binary.
%global _lto_cflags %{nil}

Name:           bpfrag
Version:        0.20.0
Release:        1%{?dist}
Summary:        eBPF network tuning for competitive gaming that undoes itself

# bpfrag is MIT and its BPF program is GPL-2.0-only OR MIT. Crates linked
# into the binary: MIT OR Apache-2.0, MIT, Unlicense OR MIT, BSD-2-Clause
# (libbpf-sys) and LGPL-2.1-only OR BSD-2-Clause (libbpf-rs, libbpf).
License:        MIT AND (GPL-2.0-only OR MIT) AND (MIT OR Apache-2.0) AND (Unlicense OR MIT) AND BSD-2-Clause AND (LGPL-2.1-only OR BSD-2-Clause)
URL:            https://github.com/shanefagan/bpfrag
Source0:        %{url}/archive/v%{version}/%{name}-%{version}.tar.gz
Source1:        %{url}/releases/download/v%{version}/%{name}-%{version}-vendor.tar.xz

ExclusiveArch:  x86_64 aarch64

BuildRequires:  cargo >= 1.85
BuildRequires:  rust >= 1.85
BuildRequires:  clang
BuildRequires:  clang-devel
BuildRequires:  gcc
BuildRequires:  /usr/bin/pkg-config
BuildRequires:  pkgconfig(dbus-1)
BuildRequires:  pkgconfig(libelf)
BuildRequires:  pkgconfig(zlib)
BuildRequires:  systemd-rpm-macros

# Owns /usr/share/dbus-1/system.d.
Requires:       dbus-common
Recommends:     ethtool
Recommends:     iw

%description
bpfrag counts UDP traffic per process with eBPF. When a game's network
traffic appears (a steady, two-way stream of small packets from a process
that is a game), it applies a networking profile chosen from the tick
rate: buffer headroom, DSCP
marking of the game's packets, Wi-Fi power save and, optionally, tighter
dirty-page writeback. Every change is journalled first and put back when
the match ends or the game exits.

It never changes CPU scheduling, so it runs next to sched_ext schedulers,
and it leaves bpftune's sysctls alone while bpftune is running.

%prep
%autosetup -a1
mkdir -p .cargo
cat > .cargo/config.toml <<'CARGO'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"
CARGO

%build
# The distribution's Rust flags, where its macros define them (Fedora).
export RUSTFLAGS="%{?build_rustflags}"
# The release profile strips debug info; keep it for the -debuginfo package.
export CARGO_PROFILE_RELEASE_STRIP=none
export CARGO_PROFILE_RELEASE_DEBUG=line-tables-only
cargo build --release --frozen

%install
install -Dpm0755 target/release/bpfrag %{buildroot}%{_bindir}/bpfrag
install -Dpm0644 dist/bpfrag.service %{buildroot}%{_unitdir}/bpfrag.service
install -Dpm0644 dist/bpfrag.8 %{buildroot}%{_mandir}/man8/bpfrag.8
install -Dpm0644 dist/bpfrag.default %{buildroot}%{_sysconfdir}/default/bpfrag
install -Dpm0644 dist/bpfrag.toml %{buildroot}%{_sysconfdir}/bpfrag/bpfrag.toml
install -Dpm0644 dist/bpfrag.preset %{buildroot}%{_presetdir}/80-bpfrag.preset
install -Dpm0644 dist/com.performativenonsense.Bpfrag1.conf %{buildroot}%{_datadir}/dbus-1/system.d/com.performativenonsense.Bpfrag1.conf

%check
export RUSTFLAGS="%{?build_rustflags}"
export CARGO_PROFILE_RELEASE_STRIP=none
export CARGO_PROFILE_RELEASE_DEBUG=line-tables-only
cargo test --release --frozen

# The preset enables the service on first install, and it is started
# then too; it does nothing until a match is detected. On removal the unit
# is stopped while /usr/bin/bpfrag still exists, so ExecStopPost can
# restore any settings changed during a match.
%post
# Load the D-Bus policy for the read-only interface before bpfrag starts.
systemctl reload dbus.service >/dev/null 2>&1 || :
%systemd_post bpfrag.service
if [ $1 -eq 1 ]; then
    systemctl start bpfrag.service >/dev/null 2>&1 || :
fi

%preun
%systemd_preun bpfrag.service

%postun
%systemd_postun_with_restart bpfrag.service

%files
%license LICENSE LICENSE-GPL-2.0 LICENSE-THIRD-PARTY
%doc README.md
%{_bindir}/bpfrag
%{_unitdir}/bpfrag.service
%{_presetdir}/80-bpfrag.preset
%{_datadir}/dbus-1/system.d/com.performativenonsense.Bpfrag1.conf
%{_mandir}/man8/bpfrag.8*
%dir %{_sysconfdir}/bpfrag
%config(noreplace) %{_sysconfdir}/bpfrag/bpfrag.toml
%config(noreplace) %{_sysconfdir}/default/bpfrag

%changelog
* Sat Dec 26 2026 Shane Fagan <shane@performativenonsense.com> - 0.20.0-1
- A match's health is reported when bpfrag stops mid-match; the service runs under a much tighter sandbox, and the end-to-end tests run it that way; reads of a process's arguments and environment are capped at 1 MiB; a timeline's send columns are blank when no sends were timed; CI's Rust, actions and tools are pinned.

* Fri Dec 25 2026 Shane Fagan <shane@performativenonsense.com> - 0.19.5-1
- An Arch package on every release.

* Tue Dec 22 2026 Shane Fagan <shane@performativenonsense.com> - 0.19.4-1
- A game takes over from a game stream; TCP matches end after a full 30 slow seconds; --report hides more of what names a machine; fixes from a full review.

* Mon Dec 21 2026 Shane Fagan <shane@performativenonsense.com> - 0.19.3-1
- Dependencies: libc 0.2.192, cc 1.15.0, and patch releases under clap, bindgen and libbpf-cargo.

* Sun Dec 13 2026 Shane Fagan <shane@performativenonsense.com> - 0.19.2-1
- TCP games: zone changes count as loading; untimed sending left out.

* Fri Dec 11 2026 Shane Fagan <shane@performativenonsense.com> - 0.19.1-1
- Don't count a reused port's idle time as an outage stall.

* Tue Dec 08 2026 Shane Fagan <shane@performativenonsense.com> - 0.19.0-1
- Bulk demotion is on by default, TCP game matches set net.ipv4.tcp_thin_linear_timeouts = 1, and ctrlc is updated to 3.5.4.

* Mon Dec 07 2026 Shane Fagan <shane@performativenonsense.com> - 0.18.6-1
- Dependencies: serde_json 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650), pin-project-lite 0.2.19.

* Mon Dec 07 2026 Shane Fagan <shane@performativenonsense.com> - 0.18.5-1
- A brief UDP burst that stops as watching begins no longer starts a match, loopback traffic during a short menu visit mid-match no longer raises the tier, and reconnecting after a lost server holds loading through its state transfer.

* Fri Nov 27 2026 Shane Fagan <shane@performativenonsense.com> - 0.18.4-1
- Dependencies: anyhow 1.0.105, clap 4.6.10, ctrlc 3.5.3, toml 1.2.3.

* Mon Nov 23 2026 Shane Fagan <shane@performativenonsense.com> - 0.18.3-1
- Dependencies: libbpf-sys 1.7.1 (the same libbpf 1.7.0).

* Sun Nov 22 2026 Shane Fagan <shane@performativenonsense.com> - 0.18.2-1
- The arrival meter listens on every link with an address, so a server's packets coming back on a link the game doesn't send on (wired and Wi-Fi on one network) are timed, and the log says when that happens.

* Sat Nov 21 2026 Shane Fagan <shane@performativenonsense.com> - 0.18.1-1
- The game's state arriving in the first seconds after the first minute is no longer counted as a stall, and a timeline's rates are per second between its samples.

* Mon Nov 16 2026 Shane Fagan <shane@performativenonsense.com> - 0.18.0-1
- A TCP game's health line has the gaps between its receives and its own retransmissions; an experiment's match says when its setting had nothing to do.

* Sat Nov 14 2026 Shane Fagan <shane@performativenonsense.com> - 0.17.1-1
- A game tagged BPFRAG_OBSERVE=1 that talks TCP is tuned again, and a TCP game's match writes a timeline.

* Sat Nov 14 2026 Shane Fagan <shane@performativenonsense.com> - 0.17.0-1
- Games that talk TCP (Path of Exile 2, MMOs) are tuned like a match once their traffic looks like a multiplayer game's; TCP to this machine isn't counted.

* Sat Nov 14 2026 Shane Fagan <shane@performativenonsense.com> - 0.16.3-1
- A game whose state arrives after the first minute no longer counts its start as play: a second of more updates than usual at under half the usual interval, and the second before it, are left out of the figures as loading.

* Wed Nov 11 2026 Shane Fagan <shane@performativenonsense.com> - 0.16.2-1
- A relay the game had left, still pinging it, no longer holds a match open on the end screen or raises its tier: peers other than the server are left out of the match's traffic from outside.

* Wed Nov 11 2026 Shane Fagan <shane@performativenonsense.com> - 0.16.1-1
- A burst of traffic that fell across two readings (relay pings in a menu) no longer keeps a match going into the next one: the quiet count starts over only once traffic has stayed for three readings in a row.

* Tue Nov 10 2026 Shane Fagan <shane@performativenonsense.com> - 0.16.0-1
- Fewer settings: the receive backlog and budget and NIC interrupt coalescing are no longer set, after matches with each on and off measured the same; each can still be set per tier. The backlog, budget and busy_polling experiment names and the busy-polled packets figure go with them. general.hook and general.tick_ms are no longer accepted: delete those lines. The end-to-end tests are now pytest (tests/e2e), and the detector's code is split into smaller files.

* Tue Nov 10 2026 Shane Fagan <shane@performativenonsense.com> - 0.15.0-1
- Busy polling is no longer set during matches: 12 matches showed the same packet gaps with it on or off, and it costs CPU and power (a config can still set it per tier). general.tick_ms is no longer a setting: readings are a second apart (the key is still accepted). The backlog setting leaves the random experiment pools. A roadmap in docs/roadmap.md.

* Tue Nov 10 2026 Shane Fagan <shane@performativenonsense.com> - 0.14.1-1
- Fixes from a full code review: an outage of 2 to 4 seconds counts as a stall; a game sitting in its menu no longer stops a second game being detected; --restore runs when the config file doesn't load; the journal records the value the kernel holds after a write; the game's send timing covers only ports that hear from outside.

* Mon Nov 09 2026 Shane Fagan <shane@performativenonsense.com> - 0.14.0-1
- Hardening: process-supplied names made safe to log, no spreadsheet formulas in timelines, IPv6 prefixes redacted in reports, a packet fuzzer in the selftest (just fuzz), cargo-deny and a unit sandboxing gate in CI; the game's send stalls no longer count a lobby's keepalives; --check doesn't touch debugfs under lockdown.

* Mon Nov 09 2026 Shane Fagan <shane@performativenonsense.com> - 0.13.0-1
- Jitter to the microsecond (how much each gap differs from the one before) and the game's own sending (its longest gap and stalls, timed at send) in the health line, the timeline, D-Bus and matches.py.

* Mon Nov 09 2026 Shane Fagan <shane@performativenonsense.com> - 0.12.6-1
- Loading is told from play by what the game does (sending, TCP, sending with nothing back), and a match doesn't end on quiet while the game loads over TCP; relay traffic and the server rate fixes; Wine programs' names on the allow and deny lists.

* Sat Nov 07 2026 Shane Fagan <shane@performativenonsense.com> - 0.12.5-1
- Nothing in a game's first 20 seconds starts a match (launch_secs): Deadlock sometimes pings Steam's relays as it launches before its menu is up.

* Fri Nov 06 2026 Shane Fagan <shane@performativenonsense.com> - 0.12.4-1
- A match's tier leaves out relay pings, which moved two 64-tick Deadlock matches to INTENSE; match health counts lost connections (nothing from the server for 3 s or more while the game kept sending), which the gap figures couldn't show.

* Fri Nov 06 2026 Shane Fagan <shane@performativenonsense.com> - 0.12.3-1
- Timelines give the exact length of a longest gap over 63 ms; bpfrag says plainly when kernel lockdown's confidentiality mode keeps it from loading, and --check shows the lockdown mode; the README and every release page say what each release file is for.

* Wed Nov 04 2026 Shane Fagan <shane@performativenonsense.com> - 0.12.2-1
- A match needs more traffic from outside than over loopback; Deadlock's relay pings at startup no longer start one.

* Wed Nov 04 2026 Shane Fagan <shane@performativenonsense.com> - 0.12.1-1
- A load lasts until the game is back at its usual rate

* Tue Nov 03 2026 Shane Fagan <shane@performativenonsense.com> - 0.12.0-1
- Loading mid-match is left out of the gap figures

* Mon Nov 02 2026 Shane Fagan <shane@performativenonsense.com> - 0.11.1-1
- Tier ignores relay-ping bursts; a short menu between games splits them

* Mon Nov 02 2026 Shane Fagan <shane@performativenonsense.com> - 0.11.0-1
- Gaps between updates at the usual rate; tier from the update rate

* Mon Nov 02 2026 Shane Fagan <shane@performativenonsense.com> - 0.10.0-1
- Gap figures cover play; tiers only go up; fewer false matches

* Fri Oct 30 2026 Shane Fagan <shane@performativenonsense.com> - 0.9.2-1
- Fix a way for any user to hang the daemon; keep others' mid-match changes and unrestorable originals; unit hardening

* Fri Oct 30 2026 Shane Fagan <shane@performativenonsense.com> - 0.9.1-1
- Formatting fix so CI passes; no code changes

* Fri Oct 30 2026 Shane Fagan <shane@performativenonsense.com> - 0.9.0-1
- D-Bus: match state, Steam app id and real match times for clients

* Fri Oct 30 2026 Shane Fagan <shane@performativenonsense.com> - 0.8.0-1
- Only traffic that reaches the network makes a match; server following and match timelines

* Thu Oct 29 2026 Shane Fagan <shane@performativenonsense.com> - 0.7.2-1
- Count busy-polled packets per match

* Thu Oct 29 2026 Shane Fagan <shane@performativenonsense.com> - 0.7.1-1
- Docs: Path of Exile 2 traffic findings; thin-stream TCP timeouts experiment

* Thu Oct 29 2026 Shane Fagan <shane@performativenonsense.com> - 0.7.0-1
- Log a tagged game's UDP and TCP traffic (BPFRAG_OBSERVE=1)

* Thu Oct 29 2026 Shane Fagan <shane@performativenonsense.com> - 0.6.0-1
- Daily random experiments; observe games that talk TCP; issue form for match data

* Wed Oct 28 2026 Shane Fagan <shane@performativenonsense.com> - 0.5.1-1
- Released bulk flows stop being demoted at once; IPv6 receive checksum; D-Bus empty interface name

* Wed Oct 28 2026 Shane Fagan <shane@performativenonsense.com> - 0.5.0-1
- Read-only D-Bus interface for following matches

* Wed Oct 28 2026 Shane Fagan <shane@performativenonsense.com> - 0.4.1-1
- Consecutive matches no longer merge into one

* Wed Oct 28 2026 Shane Fagan <shane@performativenonsense.com> - 0.4.0-1
- A/B experiments; --check shows every setting against its tier; distribution defaults

* Wed Oct 28 2026 Shane Fagan <shane@performativenonsense.com> - 0.3.1-1
- Stalls ignore lobbies; path holds through quiet spells; the game's own socket drops

* Wed Oct 28 2026 Shane Fagan <shane@performativenonsense.com> - 0.3.0-1
- Bulk demotion during matches; docs on every setting

* Tue Oct 27 2026 Shane Fagan <shane@performativenonsense.com> - 0.2.1-1
- tc programs no longer stop CAKE's IFB redirect (download shaping) during matches

* Tue Oct 27 2026 Shane Fagan <shane@performativenonsense.com> - 0.2.0-1
- Requires kernel 6.6+; --report for bug reports; packages enable the service on install

* Tue Oct 27 2026 Shane Fagan <shane@performativenonsense.com> - 0.1.1-1
- Build path no longer embedded in the binary

* Wed Oct 21 2026 Shane Fagan <shane@performativenonsense.com> - 0.1.0-1
- Initial package
