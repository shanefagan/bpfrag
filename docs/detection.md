# How a match is detected

How bpfrag decides a game's match has started, which tier it's in, which
interfaces carry it, and when it's over. The code is in `src/detect/`.

Every process doing UDP gets a 1-second window of tx/rx packets and bytes. A
process becomes a candidate after **3 consecutive windows** where:

- the smoothed rate (8-window mean) is at least **25 pkt/s**;
- **both directions** carry at least 5 pkt/s. Games send input and receive
  snapshots; mDNS, DNS bursts and one-way streams don't;
- the **average payload is ≤ 1100 bytes**. Bulk QUIC and torrents sit at
  1200 bytes and up;
- **jitter** (mean absolute deviation ÷ mean) is ≤ 0.5. Tick-driven netcode
  is close to a metronome.

The candidate then has to pass the **classifier**. A Discord call is also a
steady 50 pkt/s two-way stream, so traffic alone can't decide. The classifier
checks these signals, strongest first:

1. `BPFRAG_GAME=1` / `0` in the environment. This is an explicit tag, e.g.
   `BPFRAG_GAME=1 %command%` in Steam launch options. (`BPFRAG_OBSERVE=1`
   is a different tag: it asks for the game's traffic to be logged, and
   doesn't change this decision; see
   [below](#observing-one-game-bpfrag_observe1).)
2. Allow and deny globs on the process name. The built-in deny list covers
   browsers, voice and chat clients, torrent clients, network daemons and the
   Steam client itself.
3. `SteamAppId` / `SteamGameId`, which is set for everything Steam launches,
   native or Proton.
4. `LD_PRELOAD` containing gamemode or MangoHud.
5. An executable or command line inside a game library (`steamapps/common/`,
   `~/Games/`, Lutris, Heroic).
6. Wine/Proton: `*.exe` on the command line, or a `wine*` executable.
7. A launcher ancestor: reaper, pressure-vessel, gamescope, Lutris, Heroic,
   umu, Bottles and so on.

A game that passes is **watched** before anything is tuned: the arrival
meter goes on its ports, on the default-route interfaces and on loopback,
and counts where its packets arrive. Traffic from outside in two of three
one-second windows, and more of it than over loopback, starts the match
(usually two seconds in); a game checking in with servers from its menu
sends some too (Deadlock pings Steam's relays for a second or two as it
starts, while its menu runs over loopback, or sometimes before the menu
is up, so from 0.12.5 nothing in a game's first 20 seconds,
`launch_secs`, starts a match). Some games talk to a server of their own in
their menus, over loopback: Deadlock does, about 128 packets a second each
way, which by rate alone looks like an INTENSE match. If after three
seconds the game's traffic arrives on loopback and not from outside, no
match starts, and the log says so once:

```
Deadlock (pid 643053): its traffic stays on this machine (a menu or a local server); waiting for traffic from outside before tuning
```

A game in that state doesn't hold the watch for good: another game that
passes the checks takes it over, so the second game opened is tuned too.
The game set aside isn't picked up again for 60 seconds, so two games in
their menus don't swap places every few seconds.

`bpfrag --monitor` shows the same while it lasts. The match starts when
traffic from outside does. If the meter sees the game's traffic nowhere
(a path it isn't attached to, say an interface missing from `--iface`), the
rate alone decides, as before.

The tier comes from the game's update rate: twice the smaller of its
smoothed send and receive rates, about twice the server's tick rate. (The
total would count a server that splits big updates into several packets
as a faster one: Deadlock, a 64-tick game, receives 50 to 150 packets a
second as fights come and go.) It's the median over the last 8 windows,
and from 0.12.4 leaves out traffic with peers other than the game's
server: Deadlock pings a handful of Steam's relays for half a minute at a
time, 20 more packets a second each way, which twice moved a 64-tick
match to INTENSE.

- **INTENSE** at ≥ 155 pkt/s: 128-tick servers.
- **COMPETITIVE** at ≥ 85 pkt/s: 64-tick servers.
- **CASUAL** below that.

There's ±15 pkt/s of hysteresis around each threshold. Moving up takes 3
confident windows, and tier changes are at least 5 seconds apart. Within a
match the tier only goes up: a game's update rate dips with what's
happening in it (Deadlock sends 32 a second instead of 64 while the player
is dead), and following it down re-applied settings every couple of
minutes for nothing. While the game's traffic isn't arriving from outside
(back in its menu at the end of a match), the tier doesn't change at all.

bpfrag puts the DSCP marker on the interfaces carrying the default routes,
or the ones you pass with `--iface`. The marker counts the game's packets per
interface, and per-interface settings (coalescing, Wi-Fi power save) go only
on the links carrying at least 10% of them, so a desktop with both Ethernet
and Wi-Fi up doesn't touch the one the game isn't using. They wait a few
seconds at the start of a match while the marker finds that out, and a link
the game stops using keeps its settings for 30 seconds, so stray packets on a
second link don't toggle anything. If the packets only show up inside
a tunnel (WireGuard, OpenVPN, PPPoE), they still leave through a real link
underneath, so those settings stay on every default-route interface.

During a match bpfrag re-checks every 2 seconds, so docking, switching from
Wi-Fi to Ethernet, or a VPN coming up is followed without waiting for the
next match.

A match ends **immediately when the game exits** (via the
`sched_process_exit` hook), after **15 quiet seconds**, for example back in
the menus, or after **6 seconds of its traffic staying on this machine**
(back to a menu with a server of its own; shorter than the quiet wait,
since Deadlock can be in its next game 12 seconds after the last one
ends, and with 15 seconds two games became one match on 2026-11-02).
"Quiet" is the median of the
last five seconds at 10 packets a second or fewer: menus and queues are
mostly silent but ping relays in short bursts, and judging each second on
its own let those bursts keep one match going into the next (0.4.0 and
earlier); a second with traffic again doesn't add to the count, and the
count only starts over once traffic has stayed for three seconds in a row
(a burst can fall across two of bpfrag's readings, which until 0.16.0
started the count again every time and kept the match going). Within
30 seconds of the game loading something over its own TCP (a megabyte
or more in a second), quiet doesn't end the match: Trackmania goes 16
seconds without UDP while it loads a map, which cut sessions in two
before 0.12.6. "Staying on this machine" is the same median, of packets from
outside, while loopback carries at least that. During a match, packets
from peers other than its server don't count as its traffic from outside:
a relay Deadlock had moved away from kept pinging it at 5 to 10 a second,
which held a match open on the end screen until the game was closed
(fixed in 0.16.2). With the game left
running, each match is its own match: its own health line, its own
experiment draw, its own row in `matches.py`, its own timeline. A dip
while you're dead or waiting to respawn stays well above that (Deadlock
still gets 70+ packets a second).

Before 0.8.0, a game whose menu talks to itself never went quiet between
matches: Deadlock's Street Brawl games, played back to back, ended up as
one long match, and the "match" carried on, tuned, in the menu after the
last one ([findings.md](findings.md#back-to-back-games)). After a match
ends that way, the game is watched again, and its next game starts a new
match.

bpfrag also follows which server the game receives from (the remote
address and port sending the most to the game's ports, at 10 packets a
second or more), logs it, and logs when another one takes over for three
seconds:

```
Deadlock: receiving from server A:27031 on local port 51234 (~64 pkt/s)
Deadlock: server changed from A:27031 (now ~0 pkt/s) to B:27044 on local port 51234 (~62 pkt/s)
```

Servers are named by a letter per address, in the order they turn up,
plus the port; addresses themselves are only logged at debug level
(`-v`), since a game that talks peer to peer would put other players'
home addresses in the log. The end-of-match line counts the changes
("the game's server changed 5 times"). A change within one match means
the game moved without going quiet or back to its menu. That can be two
games in one ([experiments.md](experiments.md#22-back-to-back-games)),
but it can also be the same game moving mid-match: Deadlock moved twice
on 2026-11-02 with no break at all, the same rate carrying straight on
from a new address and a new local port (most likely Steam's relay
network changing route). `[capture] timeline` shows which
([measuring.md](measuring.md#match-timelines)).

Rejections by the deny list (or `BPFRAG_GAME=0`) are only logged at debug
level (`-v`). A steady UDP process with no game signals at all is logged
once at info, since it may be a native game that needs `--allow`.

If you want to see the detector's view of your system, run
`sudo bpfrag --dry-run -v` and `bpfrag --monitor 1` in another terminal. The
monitor lists the busiest UDP processes, their rates and the verdict for each.


## Games that talk TCP

Match detection above looks for a steady two-way UDP stream, which is how
most competitive games talk. Some games use TCP instead (Path of Exile 2,
World of Warcraft and other MMOs, many older games), and UDP games also
use TCP on the side (a map or replay download).

With `[detect] tcp = "tune"` (the default), bpfrag counts TCP send and
receive calls per process all the time, about a microsecond each. TCP to
this machine (loopback) isn't counted: a game talking to its launcher or a
local service isn't playing online. A process the classifier calls a game
(a launcher parent, a Steam app, a game path, the allow list) that keeps
talking TCP both ways for 10 seconds is followed, and once its last 10
seconds look like a multiplayer game's, it's a match:

- at least 5 messages a second coming in and 1 going out (the median
  second);
- messages of 1,500 bytes or less on average, each way;
- a steady rate: a rate variation of 0.5 or less.

Path of Exile 2 (2026-11-14) receives about 30 messages a second of about
160 bytes and sends about 13 of about 11, with a rate variation of 0.09.
A patch or map download moves kilobytes a call and swings in rate; a
launcher's or a store page's connection talks a few times a minute. A
game that's downloading first is judged on its last 10 seconds, so it
becomes a match once the download is over and play starts.

```
Match detected: Path of Exile 2 (pid 4242) talks TCP like a multiplayer game, ~13 sends/s and ~30 receives/s -> COMPETITIVE until it stops [Steam app 2694490]
COMPETITIVE profile: rmem_max=..., dscp=CS4 on eno1
Match ended after 1h02m11s (game exited); settings restored
Path of Exile 2: TCP for 1h02m01s: typically 13 sends/s and 30 receives/s, 11 and 158 bytes each, rate variation 0.09, 18 MB in all
```

A TCP game's match is simpler than a UDP one: it's held at the
competitive tier (or `pin_tier`) from start to end, and ends when the game
exits, its TCP goes quiet for 30 seconds, or, from 0.19.4, it stays below
a game's rate for 30 seconds (each judged with the nine before it: the
median second under 5 messages in or 1 out, quiet seconds counted). Trackmania in solo play talks to its
servers every 15 seconds or so, never quiet for 30, and a match that
started on a burst of it lasted 25 minutes; Path of Exile 2 never came
near the rate in 14 hours. The start counts every second the same way:
the last 10 must keep a game's rate, not only the last 10 with traffic. Its packets are marked like a
UDP game's: every TCP connection the game sends on, matched by the whole
connection (addresses and ports), since a game that opens a new connection
per zone leaves local ports behind that other processes soon reuse. Bulk
demotion, Wi-Fi power save and the experiments work as for any match.

Its health line (0.18.0) has the same figures as a UDP game's, measured
where a TCP game feels them: the gaps are between the game's receives,
not between packets arriving. When a segment is lost, the packets behind
it still reach the machine, but the game gets nothing until the
retransmission lands. The line also counts the segments the game's own
connections sent again (what this machine sent and lost; the server's
retransmissions can't be seen from here, and show as receive gaps), and
ends with the session's rates and message sizes:

```
Path of Exile 2: receive gaps half ≤33 ms, 99% ≤41 ms, longest 212 ms, 1 stall (100 ms+), jitter 900 µs; none of its own segments sent again; no drops; TCP for 20m09s: typically 13 sends/s and 30 receives/s, 11 and 158 bytes each, rate variation 0.09, 3 MB in all
```

A stall is counted as for UDP: nothing for 100 ms to 2 s, then the usual
rate again. Longer quiet (a town, a loading screen, where a game sends a
message or two a second) isn't one. From 0.19.2 a zone change is loading,
left out like a UDP game's mid-match loads: the second in which the
connection carrying most of the game's messages is one it hasn't used
before, the second before it, and on until the usual rate is back. Path of
Exile 2 opens a connection for each zone, with a gap of up to 1.6 s as it
loads. Receives within 4 ms of each other count as one.

Losing its servers often falls between connections, where no gap can see
it: the connection drops, nothing at all comes for a second or more, and
the game logs in again on new ones (Path of Exile 2 twice on 2026-12-14,
its servers under load, 4 s each). Or one connection goes quiet for
longer than a stall and comes back (3 and 4 s on 2026-12-15, the game's
own data still acknowledged). From 0.19.3 bpfrag counts a stretch under a
quarter of the game's usual receives that has a whole second with nothing
in it, once it receives at the usual rate again: it logs "nothing from
its servers for 4 s; receiving again", and the health line says how many
times and the longest. Moving zone never left a whole second with nothing
in over 200 zone changes.

With `[capture] timeline = true` its timeline says "over
TCP" in its first line and has the same columns, plus the game's TCP
messages and retransmissions each second; `docs/scripts/graphs.py` lists
such timelines but leaves them out of its graphs, and `matches.py` gives
them `transport` = `tcp` and compares them apart from UDP games. Rates are of send and receive
calls, not packets. "Rate variation" is the mean deviation of the
per-second rate over its mean: near 0 for a game that ticks like a
metronome, far above 1 for a download.

A game that also has UDP traffic of its own (Deadlock talks TCP to
Valve's servers while its menu runs over UDP) is left to the UDP
detection: its TCP never starts a match. There's one match at a time, so
a TCP game doesn't start one while a UDP match is on; it does take over
from a game sitting in its menu, or from a game stream.

A game that talks TCP but doesn't look like a multiplayer game is summed
up when its session ends, so it's clear why it wasn't tuned:

```
TCP game session, not tuned (it didn't look like a multiplayer game): SomeGame for 12m03s: typically 1 sends/s and 2 receives/s, 60 and 420 bytes each, rate variation 0.80, <1 MB in all
```

`tcp = "observe"` logs TCP games without tuning them, as before 0.17
(a "TCP game seen" line after 10 seconds, a "TCP game session" summary at
the end); `tcp = "off"` counts no TCP outside a match at all.

During a UDP match, the game's own TCP traffic is always counted, and the
match's health line says how much it moved when it's over 1 MB ("the
game's own TCP: 120 MB"), so a map download during a match shows up.

## Game streaming

From 0.19.3 a game streaming client (the game runs on a console or
another PC and its picture arrives here as video) or host (the game runs
here and its picture goes out) is tuned like a game. Their video comes in
packets of 1,000 bytes and more, unevenly, a burst for each frame, so it
never passes the netcode checks above; instead the classifier knows them
by name, before any of its game signals:

| End | Built in | Config |
|---|---|---|
| Client | `chiaki*` (chiaki-ng, PlayStation Remote Play), `moonlight`, `steamlink`, `streaming_client` (Steam's Remote Play client), `parsecd` | `[classify] stream_clients` |
| Host | `sunshine` | `[classify] stream_hosts` |

A streaming app needs only steady traffic both ways for three seconds (25
packets a second or more, 5 or more each way), and, like a game, most of
it from outside this machine. Its match is held at the competitive tier
(a packet rate is a video's bitrate, not a tick rate) and ends as a UDP
game's does. The log says which end it is:

```
Match detected: chiaki (pid 4242), a streaming client, at ~2004 pkt/s (tx 120, rx 1884) -> COMPETITIVE until it stops [streaming client 'chiaki*']
```

What it gets is a game's tier, its packets marked CS4 (a client's are the
player's input and the stream's feedback; a host's are the video, which
the Wi-Fi video queue suits), bulk transfers demoted, and the health line.
For a client the meter times arrivals as for a game, and arrivals within
4 ms count as one, so its gaps are mostly between video frames and a stall
is the picture freezing. For a host they are the client's input, and "the
game's own sending" is the video going out. Its timeline says "streaming
client" or "streaming host" in its first line, and `graphs.py` and
`matches.py` keep game streams apart from games.

There's one match at a time, and a game comes before a stream: when a
game with traffic of its own is running (and has been for 20 seconds,
`launch_secs`), the stream's match ends ("a game, Deadlock, comes before a
stream") and the game is watched and tuned as usual (0.19.4; 0.19.3 kept
the stream's match and never tuned the game). The stream gets a match
again once the game has exited or its traffic has gone quiet. A game that
talks to itself in its menu, as Deadlock does, holds the stream off for as
long as it's open.

bpfrag can't do anything for the far end: with a PlayStation on Wi-Fi,
its link to the access point carries the video, and only the console and
the access point decide how. A name in your own `[classify] deny` rules a
streaming app out, as does `BPFRAG_GAME=0` in its environment. Steam
Remote Play hosting runs inside the Steam client, which isn't tuned.

## Observing one game: `BPFRAG_OBSERVE=1`

For a game whose traffic isn't known (UDP or TCP, steady or bursty), tag
it in its environment: everything it sends and receives is logged, steady
or not, one way or both. In Steam, put this in the game's launch options:

```
BPFRAG_OBSERVE=1 %command%
```

(Lutris and Heroic have an environment variables setting per game; from a
terminal, `BPFRAG_OBSERVE=1 ./game`.) bpfrag then logs the UDP and the
TCP of every process with the tag, which is the game and everything it
starts, since children inherit their parent's environment:

```
Observing Some Game (SomeGame-Win64, pid 4242): TCP at ~31 sends/s and ~33 receives/s [BPFRAG_OBSERVE=1]
Observed Some Game (SomeGame-Win64, pid 4242): TCP for 52m10s: typically 31 sends/s and 33 receives/s, 60 and 240 bytes each, rate variation 0.38, 41 MB in all
```

(Illustrative numbers.) The first line comes once the process has had
traffic for 10 seconds, one way or both; the second when it goes quiet
for 30 seconds or exits, or a short transfer of a megabyte or more ends
(a map download). The fields are the ones in "Games that talk TCP"
above; for UDP a send or receive is one datagram. The name in brackets is
the program itself, which tells the game apart from its launcher or
helpers when they share the game's name.

The tag only adds logging. Whether the process is a game, and whether
its UDP traffic starts a match, is decided as usual: a tagged UDP game is
still detected and tuned like any other. To log a game without ever
tuning for it, tag it with `BPFRAG_GAME=0` as well.

`bpfrag --classify PID` says whether a process carries the tag, and
`bpfrag --monitor` lists the tagged processes being logged. bpfrag lists
/proc every 5 seconds to find tagged processes (the BPF side can't see
environments), so the first few seconds of a game's traffic can be
missed. Reading other users' environments needs `CAP_SYS_PTRACE`, which
the systemd unit gives bpfrag.

## Bulk transfers

While a match is on, a second detector (`src/detect/bulk.rs`) follows
every other process's combined send and receive rate, TCP and UDP, in the
same 1-second windows:

- a process moving at least `bulk.min_mbps` (2 Mbit/s) for `bulk.secs` (5)
  windows in a row is bulk;
- it stops being bulk after `bulk.release_secs` (10) windows below that;
- the game is never bulk, and nor is anything on the never list (streaming
  hosts like OBS, voice apps, VPN and overlay clients);
- anything on the always list (torrent clients) is bulk whenever it moves
  anything.

With `[detect] tcp = "off"`, TCP is only counted while a match is on (for
bulk detection); with `"tune"` (the default) or `"observe"`, TCP is
counted all the time. What happens to bulk traffic is in the README
("Bulk transfers during a match") and [knobs.md](knobs.md#bulk-demotion-dscp-le).
