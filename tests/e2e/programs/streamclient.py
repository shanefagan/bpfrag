# SPDX-License-Identifier: MIT
# Fake game streaming client (chiaki-ng, Moonlight) for the e2e rig: asks
# the server for FPS video frames a second, each a burst of 20 packets of
# 1200 bytes, with a small request for each, as a client's input and
# feedback go back. PORT sets its local port.
#   streamclient.py FPS
import os, socket, sys, time
fps = float(sys.argv[1])
dest = os.environ.get("DEST", "10.99.0.2")
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
if os.environ.get("PORT"):
    s.bind(("0.0.0.0", int(os.environ["PORT"])))
s.setblocking(False)
nxt = time.monotonic()
while True:
    s.sendto(b"v20", (dest, 27015))
    while True:
        try:
            s.recv(4096)
        except BlockingIOError:
            break
    nxt += 1.0 / fps
    d = nxt - time.monotonic()
    if d > 0:
        time.sleep(d)
