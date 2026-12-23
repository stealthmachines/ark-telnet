#!/usr/bin/env python3
"""visitors.py: ark telnet with several visitors at once, floods, idle
visitors, lines cut short and the secret, against a stand-in world.

The stand-in world is an hdgl:// peer on this machine: it opens each frame
with `ark_telnet open`, notes the line under its visitor, and answers with
`ark_telnet answer` ("echo <line>"), so every answer must reach the one
visitor whose line it was. (rfOS's own world keeps each visitor's exec+
lines and cells apart: HDGL-Substrate-RF tests/holyc/world.py.)

    python3 tests/visitors.py ./ark_telnet
"""
import os, re, socket, subprocess, sys, threading, time

ARK = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./ark_telnet")
ok = bad = 0
def check(name, cond, info=""):
    global ok, bad
    if cond: ok += 1; print("ok   ", name)
    else: bad += 1; print("FAIL ", name, info)

class World:                                # the stand-in world (an hdgl:// peer)
    def __init__(self, secret=None):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", 0)); self.port = self.s.getsockname()[1]
        self.sec = ["--secret", secret] if secret else []
        self.lines = []; self.unopened = 0
        threading.Thread(target=self.run, daemon=True).start()
    def run(self):
        while True:
            f, src = self.s.recvfrom(4096)
            r = subprocess.run([ARK, "open", f.hex()] + self.sec, capture_output=True, text=True).stdout
            m = re.match(r"from \w+: Q hdgl://world (\w+) (.*)", r)
            if not m: self.unopened += 1; continue
            vid, line = m.group(1), m.group(2)
            self.lines.append((vid, line))
            a = subprocess.run([ARK, "answer", vid, "echo " + line] + self.sec, capture_output=True, text=True).stdout.strip()
            self.s.sendto(bytes.fromhex(a), src)
    def of(self, vid): return [l for v, l in self.lines if v == vid]

def ark(world, *opts, port):
    p = subprocess.Popen([ARK, "--port", str(port), "--hdgl", "127.0.0.1:%d" % world.port] + list(opts),
                         stderr=subprocess.PIPE, text=True)
    time.sleep(0.4)
    return p

class Vis:
    def __init__(self, port, host="127.0.0.1"):
        self.c = socket.create_connection((host, port), timeout=3); self.buf = b""
        self.read(0.5)
    def send(self, line): self.c.sendall(line.encode() + b"\r\n")
    def read(self, secs=0.6):
        end = time.time() + secs; self.c.settimeout(0.1)
        while time.time() < end:
            try:
                d = self.c.recv(65536)
                if not d: break
                self.buf += d
            except socket.timeout: pass
        return self.buf.decode("latin-1")
    def id(self, world):
        for v, l in world.lines:
            if l == "look" and v not in getattr(self, "_taken", set()): return v

port = 23230
# 1. several visitors at once: each answer to its own visitor
w = World(); p = ark(w, port=port)
a = Vis(port); b = Vis(port); c = Vis(port)
looks = [v for v, l in w.lines if l == "look"]
check("three visitors arrive, three visitor numbers", len(set(looks)) == 3, looks)
a.send("north by a"); b.send("south by b"); c.send("say hello from c")
time.sleep(1.2)
ta, tb, tc = a.read(), b.read(), c.read()
check("each visitor hears only the answer to its own line",
      "echo north by a" in ta and "echo south" not in ta and "echo say hello" not in ta and
      "echo south by b" in tb and "echo north" not in tb and
      "echo say hello from c" in tc and "echo north" not in tc, (ta[-200:], tb[-200:], tc[-200:]))
# 2. a line longer than a say frame holds: refused whole, never cut
a.send("x" * 250); time.sleep(0.6)
check("a 250-character line is refused whole (203 is the most)", "none of it was sent" in a.read() and not any(l.startswith("xxx") for v, l in w.lines))
a.send("y" * 203); time.sleep(0.6)
check("a 203-character line goes whole", any(l == "y" * 203 for v, l in w.lines))
# 3. a flood: 40 lines at once, at most the burst of 10 go
n0 = len(w.lines)
for i in range(40): b.send("flood %d" % i)
time.sleep(1.5)
sent = len([l for v, l in w.lines[n0:] if l.startswith("flood")])
check("a flood of 40 lines: %d reached the world (burst 10, 2 a second)" % sent, 8 <= sent <= 14 and "slow down" in b.read())
# 4. exec / run spaced: a second one within 3 seconds is held back
time.sleep(5)
c.send("exec !!!!!"); time.sleep(0.2); a.send("run"); c.send("exec !!!!!"); time.sleep(0.8)
n = len([l for v, l in w.lines if l == "exec !!!!!"])
check("two execs in a row: one runs, the next is held back", n == 1 and "running a program just now" in c.read(), n)
check("another visitor's run within a second of it is held back too", "running a program just now" in a.read() and not any(l == "run" for v, l in w.lines))
# 5. leaving: quit, or the connection gone, sends exec- for that visitor
nb = len(w.lines); b.send("quit"); time.sleep(0.8)
c.c.close(); time.sleep(1.5)
ex = [v for v, l in w.lines[nb:] if l == "exec-"]
check("a visitor who quits, and one who just goes, each send exec-", len(set(ex)) == 2, ex)
# 6. too many from one address
more = [Vis(port) for _ in range(4)]           # with a: five from 127.0.0.1
check("a fifth visitor from one address is turned away (4 at most)",
      [("Welcome" in m.read(0.2), "as many visitors" in m.buf.decode()) for m in more] == [(True, False)] * 3 + [(False, True)])
p.terminate(); p.wait()
# 7. idle: let go after --idle seconds
w2 = World(); p = ark(w2, "--idle", "2", port=port + 1)
q = Vis(port + 1); time.sleep(3.5)
check("a quiet visitor is let go after --idle, with exec-", "lets you go" in q.read() and any(l == "exec-" for v, l in w2.lines))
p.terminate(); p.wait()
# 8. the secret: public one listens on this machine only; with --secret, frames open only with it
p = ark(w2, port=port + 2); err = ""
time.sleep(0.2)
ls = subprocess.run(["ss", "-ltnH", "sport = :%d" % (port + 2)], capture_output=True, text=True).stdout
local = [l.split()[3] for l in ls.splitlines() if l.strip()]
check("with the public secret, telnet listens on 127.0.0.1 only", local == ["127.0.0.1:%d" % (port + 2)], ls)
p.terminate(); p.wait()
w3 = World(secret="not-the-public-one"); p = ark(w3, "--secret", "not-the-public-one", port=port + 3)
ls = subprocess.run(["ss", "-ltnH", "sport = :%d" % (port + 3)], capture_output=True, text=True).stdout
v = Vis(port + 3); v.send("hello"); time.sleep(0.8)
check("with --secret, telnet listens on every address and the world opens the frames", ("*:%d" % (port + 3) in ls or "0.0.0.0" in ls or "[::]" in ls) and "echo hello" in v.read(), ls)
w4 = World(); p.terminate(); p.wait(); p = ark(w4, "--secret", "not-the-public-one", port=port + 4)
v = Vis(port + 4); v.send("hello"); time.sleep(0.8)
check("a world without that secret opens none of them", w4.unopened >= 2 and not w4.lines, (w4.unopened, w4.lines))
p.terminate(); p.wait()
print("== ark telnet visitors: %d passed, %d failed" % (ok, bad))
sys.exit(1 if bad else 0)
