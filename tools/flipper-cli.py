#!/usr/bin/env python3
"""flipper-cli.py: talk to a Flipper Zero over its USB serial CLI (no qFlipper needed).  jd 2026-12-06
  flipper-cli.py [-p /dev/ttyACM1] info
  flipper-cli.py push <local> <remote>     (remote like /ext/apps/NFC/bambu_spool.fap)
  flipper-cli.py pull <remote> <local>
  flipper-cli.py ls <remote-dir> | rm <remote> | mkdir <remote-dir> | launch <remote.fap> | cmd "<cli command>"
"""
import sys, time, glob, re, serial

PROMPT = b"\r\n>: "
def find_port():
    for p in sorted(glob.glob("/dev/ttyACM*")):
        try:
            import subprocess
            if "0483" in subprocess.run(["udevadm","info","-q","property",p],capture_output=True,text=True).stdout and "5740" in subprocess.run(["udevadm","info","-q","property",p],capture_output=True,text=True).stdout: return p
        except Exception: pass
    sys.exit("no Flipper (0483:5740) on any /dev/ttyACM* — plug it in with a DATA cable")

class Flipper:
    def __init__(self, port):
        self.s = serial.Serial(port, 230400, timeout=0.3)
        time.sleep(0.2); self.s.write(b"\r"); self.read_until(PROMPT, 5)
    def read_until(self, token, timeout):
        buf = b""; t0 = time.time()
        while time.time() - t0 < timeout:
            b = self.s.read(4096)
            if b: buf += b
            if token in buf: return buf
        raise TimeoutError(f"waited {timeout}s for {token!r}; got {buf[-200:]!r}")
    def cmd(self, line, timeout=10):
        self.s.write(line.encode() + b"\r"); out = self.read_until(PROMPT, timeout)
        out = out.replace(line.encode() + b"\r\n", b"", 1).replace(PROMPT, b"")
        return out.decode(errors="replace").strip()
    def push(self, local, remote, chunk=4096):
        data = open(local, "rb").read()
        self.cmd(f"storage remove {remote}")
        for i in range(0, len(data), chunk):
            part = data[i:i+chunk]
            self.s.write(f"storage write_chunk {remote} {len(part)}\r".encode()); self.read_until(b"Ready", 10)
            self.s.write(part); self.read_until(PROMPT, 20)
        st = self.cmd(f"storage stat {remote}")
        ok = f"size: {len(data)}" in st
        print(("OK " if ok else "MISMATCH ") + f"{remote}: {st}")
        return ok
    def pull(self, remote, local, chunk=512):
        self.s.write(f"storage read_chunks {remote} {chunk}\r".encode())
        head = self.read_until(b"Size: ", 10); size = int(re.search(rb"Size: (\d+)", head + self.read_until(b"\n", 5)).group(1))
        data = b""
        while len(data) < size:
            self.read_until(b"Ready?", 10); self.s.write(b"y")
            need = min(chunk, size - len(data)); t0 = time.time()
            while len(data) < size and time.time() - t0 < 10:
                b = self.s.read(need - (len(data) % chunk if len(data) % chunk else 0) or need)
                if b: data += b
                if len(data) % chunk == 0 or len(data) == size: break
        self.read_until(PROMPT, 10)
        open(local, "wb").write(data[:size]); print(f"OK {remote} -> {local} ({size} bytes)")

if __name__ == "__main__":
    a = sys.argv[1:]; port = None
    if a and a[0] == "-p": port = a[1]; a = a[2:]
    if not a: sys.exit(__doc__)
    f = Flipper(port or find_port())
    op = a[0]
    if op == "info": print(f.cmd("device_info"))
    elif op == "push": f.push(a[1], a[2])
    elif op == "pull": f.pull(a[1], a[2])
    elif op == "ls": print(f.cmd(f"storage list {a[1]}"))
    elif op == "rm": print(f.cmd(f"storage remove {a[1]}"))
    elif op == "mkdir": print(f.cmd(f"storage mkdir {a[1]}"))
    elif op == "launch": print(f.cmd(f"loader open {a[1]}"))
    elif op == "cmd": print(f.cmd(a[1]))
    else: sys.exit(__doc__)
