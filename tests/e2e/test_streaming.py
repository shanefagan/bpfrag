# SPDX-License-Identifier: MIT
"""Game streaming clients and hosts: known by name, tuned like a game."""

from rig import SERVER, dscps, wait_until


def test_a_streaming_client_is_tuned_like_a_game(rig, daemon):
    """chiaki-ng's video comes a burst of big packets for each frame, which
    is never netcode. Known by name, it's a match held at the competitive
    tier, and what it sends (the player's input) is marked. The same
    traffic from anything else is no match, and not worth a log line."""
    rig.app("randomd", "streamclient.py", 60)
    rig.app("chiaki", "streamclient.py", 60, env={"PORT": "40500"})
    daemon.wait_for(
        r"Match detected: chiaki .*, a streaming client, .* -> COMPETITIVE until it stops",
        timeout=30,
    )
    daemon.wait_for_profile("COMPETITIVE")
    sent = rig.capture(f"udp and src port 40500 and dst {SERVER}")
    assert dscps(sent) == {32}, f"not all CS4: {sent}"
    # a frame's 20 packets arrive as one update: 60 frames a second are
    # about 16.7 ms apart
    line = wait_until(
        lambda: f"no gaps measured: {daemon.monitor()}",
        lambda: [l for l in daemon.monitor().splitlines() if "packet gaps half" in l],
    )[0]
    assert any(f"half ≤{ms} ms" in line for ms in (16, 17, 18)), line
    # (moving 11 Mbit/s, it's bulk during the match)
    assert not daemon.logged(r"Ignoring .*randomd|Match detected: randomd")
