# SPDX-License-Identifier: MIT
# Fake game that talks TCP (an MMO client) for the e2e rig: RATE small
# messages a second to the server's port 27016, echoed back. SIGUSR1 moves
# it to the next zone as Path of Exile 2 does: a pause and the old zone's
# last data on the old connection, then a new connection that pauses again
# while the zone loads. SIGUSR2 loses the server as it did on 2026-12-14:
# the connection gone, nothing for three seconds, then a new one. With
# SLOW_AFTER, after that many seconds it sends one message every 10 s,
# as Trackmania in solo play talks to its servers.
#   tcpgame.py RATE
import os, signal, socket, sys, time
rate = float(sys.argv[1])
dest = os.environ.get("DEST", "10.99.0.2")
zone = False
lost = False
slow_after = float(os.environ.get("SLOW_AFTER", "0"))
t0 = time.monotonic()


def next_zone(*_):
    global zone
    zone = True


def lose_server(*_):
    global lost
    lost = True


def connect():
    c = socket.create_connection((dest, 27016))
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    c.sendall(b"e")
    time.sleep(0.1)
    return c


def echo(c):
    c.sendall(b"m" * 90)
    c.recv(4096)


signal.signal(signal.SIGUSR1, next_zone)
signal.signal(signal.SIGUSR2, lose_server)
s = connect()
nxt = time.monotonic()
while True:
    if zone:
        zone = False
        time.sleep(0.4)
        for _ in range(10):
            echo(s)
        new = connect()
        s.close()
        s = new
        for _ in range(2):
            echo(s)
        time.sleep(0.6)
        nxt = time.monotonic()
    if lost:
        lost = False
        s.close()
        time.sleep(3)
        s = connect()
        nxt = time.monotonic()
    echo(s)
    if slow_after and time.monotonic() - t0 > slow_after:
        rate = 0.1
    nxt += 1.0 / rate
    d = nxt - time.monotonic()
    if d > 0:
        time.sleep(d)
