//! Stretches with nothing from the game's server while the game keeps
//! sending: a lost connection the game gets back. Deadlock, 2026-11-04 and
//! -06: ten seconds sending into nothing, a few in its menu, then a new
//! relay, about 20 seconds in all. The gap meter can't see these: the old
//! flow never comes back, so its gap never ends, and the new one starts
//! fresh. A game over TCP stops sending too when it loses its server, so
//! [`Between`] counts those by what it receives alone.

use std::collections::VecDeque;

/// Readings in a row of sending with nothing received that start one.
/// Loading a map stops both directions, so it never counts.
pub const SILENT_MIN: u32 = 3;

#[derive(Debug, Default)]
pub struct Silence {
    /// Readings in a row sending with nothing received, and when the
    /// first of them was.
    run: u32,
    run_start: f64,
    /// A silence under way since this time.
    open: Option<f64>,
    count: u32,
    longest: f64,
}

impl Silence {
    /// One reading at `t` seconds: the game's UDP packets a second out and
    /// in (loopback included), and those in from outside (None without the
    /// meter). Returns a silence's length when it ends with the server's
    /// packets coming back.
    pub fn step(&mut self, t: f64, tx: f64, rx: f64, outside_rx: Option<f64>) -> Option<f64> {
        if let Some(start) = self.open {
            // the game's menu over loopback, between losing a server and
            // finding the next, is part of it
            if outside_rx.map_or(rx > 0.0, |o| o > 0.0) {
                self.open = None;
                self.run = 0;
                let d = t - start;
                self.count += 1;
                self.longest = self.longest.max(d);
                return Some(d);
            }
            return None;
        }
        if tx > 0.0 && rx <= 0.0 {
            if self.run == 0 {
                self.run_start = t;
            }
            self.run += 1;
            if self.run >= SILENT_MIN {
                self.open = Some(self.run_start);
            }
        } else {
            self.run = 0;
        }
        None
    }

    /// Silences that ended this match.
    pub fn count(&self) -> u32 {
        self.count
    }

    /// The longest of them, in seconds.
    pub fn longest(&self) -> f64 {
        self.longest
    }
}

/// Readings of a TCP game's receives the usual rate is the median of.
const BETWEEN_KEEP: usize = 60;
/// Readings before the usual rate counts.
const BETWEEN_LEARN: usize = 10;

/// A game over TCP losing its servers and getting them back. Path of
/// Exile 2 on 2026-12-14 16:24 and 16:28, its servers under load, dropped
/// and logged back in: a reading or more with nothing received on any of
/// its connections, a few with a trickle (logging in), then a new zone's
/// connection, 4 s in all, the silence falling between two connections
/// where no gap sees it. On 2026-12-15 at 09:39 and 10:48 one connection
/// went quiet for 3 and 4 s and came back, the game's own data still
/// acknowledged (nothing sent again), longer than any gap counts as a
/// stall. Moving zone never left a whole reading with nothing (16
/// sessions, over 200 zone changes on 2026-12-13 to -15), so it takes one;
/// the readings around it under a quarter of the usual receives are part
/// of it.
#[derive(Debug, Default)]
pub struct Between {
    /// Receives a second over the last readings.
    rates: VecDeque<f64>,
    /// Readings in a row under a quarter of the usual, when the first of
    /// them was, and whether one had nothing at all.
    run: u32,
    run_start: f64,
    silent: bool,
    count: u32,
    longest: f64,
}

impl Between {
    /// One reading at `t` seconds: the game's TCP receives a second.
    /// Returns a silence's length when the game receives at its usual
    /// rate again.
    pub fn step(&mut self, t: f64, rx: f64) -> Option<f64> {
        let usual = (self.rates.len() >= BETWEEN_LEARN).then(|| {
            let mut v: Vec<f64> = self.rates.iter().copied().collect();
            v.sort_by(f64::total_cmp);
            v[v.len() / 2]
        });
        if self.rates.len() == BETWEEN_KEEP {
            self.rates.pop_front();
        }
        self.rates.push_back(rx);
        let usual = usual.filter(|u| *u > 0.0)?;
        if rx * 4.0 < usual {
            if self.run == 0 {
                self.run_start = t;
                self.silent = false;
            }
            self.run += 1;
            self.silent |= rx <= 0.0;
            return None;
        }
        let ended = std::mem::take(&mut self.run) > 0 && self.silent;
        if !ended {
            return None;
        }
        let d = t - self.run_start;
        self.count += 1;
        self.longest = self.longest.max(d);
        Some(d)
    }

    /// Silences that ended this match.
    pub fn count(&self) -> u32 {
        self.count
    }

    /// The longest of them, in seconds.
    pub fn longest(&self) -> f64 {
        self.longest
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (tx, rx, outside rx) a second from t = 0
    fn run(s: &mut Silence, rows: &[(f64, f64, f64)]) -> Vec<f64> {
        rows.iter()
            .enumerate()
            .filter_map(|(i, &(tx, rx, o))| s.step(i as f64, tx, rx, Some(o)))
            .collect()
    }

    #[test]
    fn a_lost_server_counts_through_the_menu_until_it_comes_back() {
        // 2026-11-06 19:42: play, 10 s sending into nothing, 5 s of the
        // menu over loopback, 4 s more, then a new relay
        let mut rows = vec![(64.0, 140.0, 140.0); 5];
        rows.extend([(15.0, 0.0, 0.0); 10]);
        rows.extend([(128.0, 128.0, 0.0); 5]);
        rows.extend([(15.0, 0.0, 0.0); 4]);
        rows.extend([(64.0, 150.0, 150.0); 5]);
        let mut s = Silence::default();
        assert_eq!(run(&mut s, &rows), vec![19.0]);
        assert_eq!((s.count(), s.longest()), (1, 19.0));
    }

    #[test]
    fn loading_and_short_gaps_dont_count() {
        let mut s = Silence::default();
        let mut rows = vec![(64.0, 140.0, 140.0); 3];
        // a map load stops both directions
        rows.extend([(0.0, 0.0, 0.0); 6]);
        rows.extend([(64.0, 140.0, 140.0); 3]);
        // two seconds sending into nothing
        rows.extend([(64.0, 0.0, 0.0); 2]);
        rows.extend([(64.0, 140.0, 140.0); 3]);
        assert!(run(&mut s, &rows).is_empty());
        assert_eq!(s.count(), 0);
    }

    /// A TCP game's receives a second from t = 0, after a minute at 30.
    fn between(b: &mut Between, rows: &[f64]) -> Vec<f64> {
        for i in 0..60 {
            assert_eq!(b.step(f64::from(i), 30.0), None);
        }
        rows.iter()
            .enumerate()
            .filter_map(|(i, &rx)| b.step(60.0 + i as f64, rx))
            .collect()
    }

    #[test]
    fn a_tcp_game_logging_back_in_lost_its_servers() {
        // Path of Exile 2, 2026-12-14 16:28: a fetch, nothing for two
        // seconds, a trickle, nothing, then the zone
        let mut b = Between::default();
        let rows = [30.0, 26.0, 36.0, 0.0, 0.0, 4.0, 0.0, 10.0, 23.0, 31.0, 30.0];
        assert_eq!(between(&mut b, &rows), vec![4.0]);
        // 2026-12-13 00:37: a trickle, then five seconds of nothing
        let rows = [30.0, 36.0, 2.0, 0.0, 0.0, 0.0, 0.0, 0.0, 9.0, 23.0, 30.0];
        assert_eq!(between(&mut b, &rows), vec![6.0]);
        // 2026-12-15 10:48: the same connection, quiet and back
        let rows = [30.0, 31.0, 16.0, 0.0, 0.0, 1.0, 0.0, 11.0, 31.0, 30.0];
        assert_eq!(between(&mut b, &rows), vec![4.0]);
        assert_eq!((b.count(), b.longest()), (3, 6.0));
    }

    #[test]
    fn a_tcp_game_moving_zone_didnt() {
        // 2026-12-14 16:16: a second at 5 receives as the new connection
        // starts, and never a whole one with nothing
        let mut b = Between::default();
        let rows = [30.0, 30.0, 5.0, 27.0, 31.0, 30.0, 17.0, 31.0];
        assert!(between(&mut b, &rows).is_empty());
        // nor one ending silent: the game exited
        assert!(between(&mut b, &[30.0, 0.0, 0.0, 0.0, 0.0]).is_empty());
        assert_eq!(b.count(), 0);
    }

    #[test]
    fn a_match_that_ends_silent_has_nothing_to_report() {
        let mut s = Silence::default();
        let mut rows = vec![(64.0, 140.0, 140.0); 3];
        rows.extend([(15.0, 0.0, 0.0); 10]);
        assert!(run(&mut s, &rows).is_empty());
        assert_eq!(s.count(), 0);
    }
}
