#!/usr/bin/env python3
"""Drives the built host over pipes against a stand-in for the app's socket."""
import json, os, shutil, socket, struct, subprocess, sys, tempfile
# Longer than a socket's own path may be.
long = tempfile.mkdtemp(prefix="kf-") + "/" + "long" * 30
os.mkdir(long)
host = shutil.copy(sys.argv[1], long)
folder = os.path.dirname(host)
def frame(v): d = v if isinstance(v, bytes) else json.dumps(v).encode(); return struct.pack("<I", len(d)) + d
def take(read):
    n = b""
    while len(n) < 4: n += read(4 - len(n)) or sys.exit("closed early")
    d = b""
    while len(d) < struct.unpack("<I", n)[0]: d += read(struct.unpack("<I", n)[0] - len(d)) or sys.exit("closed early")
    return d
env = {**os.environ, "PATH": folder}  # a stand-in xdg-open
with open(folder + "/xdg-open", "w") as f: f.write(f"#!/bin/sh\necho \"$1\" > {folder}/opened\n")
os.chmod(folder + "/xdg-open", 0o755)
p = subprocess.Popen([host], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, bufsize=0)
send = lambda v: p.stdin.write(frame(v))
recv = lambda: take(p.stdout.read)
control = lambda **k: json.dumps({"v": 1, "t": "host", **k}, separators=(",", ":")).encode()
assert recv() == control(event="unavailable", reason="not-running")
send({"v": 1, "t": "host", "cmd": "launch"})
app = socket.socket(socket.AF_UNIX); os.chdir(folder); app.bind("keeforge.sock"); app.listen()
c, _ = app.accept()
assert recv() == control(event="connected")
raw = b'{"t":"msg",  "odd":"spacing kept"}'
send(raw); assert take(c.recv) == raw
big = b"x" * 1_048_576
import threading; threading.Thread(target=c.sendall, args=(frame(big),)).start()
assert recv() == big
p.stdin.write(frame(b"y" * 65_537)); assert recv() == control(event="unavailable", reason="closed")
send({"v": 1, "t": "host", "cmd": "connect"}); c2, _ = app.accept()
assert recv() == control(event="connected")
c2.close(); assert recv() == control(event="unavailable", reason="closed")
p.stdin.close(); assert p.wait(5) == 0
assert open(folder + "/opened").read() == "keeforge-gnome:open\n"
shutil.rmtree(folder); print("host ok")
