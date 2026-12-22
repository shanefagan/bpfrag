#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Tests of matches.py on log lines as bpfrag writes them: `just test`.

Needs only the Python standard library, no root and no bpfrag.
"""
import unittest

import matches

UDP = "Match detected: Deadlock (pid 7) at ~120 pkt/s (tx 60, rx 60) -> COMPETITIVE [Steam app 1]"
TCP = (
    "Match detected: Path of Exile 2 (pid 7) talks TCP like a multiplayer game, ~13 sends/s "
    "and ~30 receives/s -> COMPETITIVE until it stops [Steam app 2]"
)
GAPS = "half ≤17 ms, 99% ≤21 ms, longest 48 ms, 0 stalls (100 ms+), jitter 900 µs"


def one(start, health, version="0.19.4"):
    game = start.split(": ")[1].split(" (pid")[0]
    kind = "receive" if "talks TCP" in start else "packet"
    rows = matches.parse(
        [
            f"12:00:00 INFO  bpfrag {version} started; waiting for game traffic",
            f"12:01:00 INFO  {start}",
            "12:21:00 INFO  Match ended after 20m00s (game exited); settings restored",
            f"12:21:00 INFO  {game}: {kind} gaps {GAPS}; no drops{health}",
        ],
        "",
    )
    assert len(rows) == 1, rows
    return rows[0]


class Silences(unittest.TestCase):
    """A lost connection, in each wording the health line has for it."""

    def check(self, row, count, longest):
        self.assertEqual(row["silences"], count)
        self.assertEqual(row.get("silence_longest_s"), longest)

    def test_udp(self):
        self.check(
            one(UDP, "; nothing from the server for 20 s once, while the game kept sending"),
            1, "20",
        )
        self.check(
            one(UDP, "; nothing from the server 3 times while the game kept sending, longest 9 s"),
            3, "9",
        )

    def test_tcp(self):
        self.check(one(TCP, "; nothing from its servers for 4 s once"), 1, "4")
        self.check(one(TCP, "; nothing from its servers 2 times, longest 5 s"), 2, "5")

    def test_none(self):
        self.check(one(UDP, ""), 0, None)
        self.check(one(TCP, ""), 0, None)

    def test_blank_before_they_were_counted(self):
        self.assertNotIn("silences", one(UDP, "", "0.12.3"))
        self.assertNotIn("silences", one(TCP, "", "0.19.2"))
        self.assertEqual(one(UDP, "", "0.19.2")["silences"], 0)


class Figures(unittest.TestCase):
    def test_a_matchs_figures(self):
        row = one(UDP, "; experiment: bulk off (no effect: nothing to demote)")
        self.assertEqual((row["transport"], row["duration_s"]), ("udp", 1200))
        self.assertEqual((row["gap_p50_ms"], row["gap_p99_ms"]), (17, 21))
        self.assertEqual((row["experiment"], row["arm"]), ("bulk", "off"))
        self.assertEqual(row["no_effect"], "nothing to demote")
        self.assertEqual(one(TCP, "")["transport"], "tcp")


if __name__ == "__main__":
    unittest.main()
