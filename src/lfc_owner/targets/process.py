"""Actual isolated synthetic child lifecycle. Fixed program; no arbitrary shell or host PID."""
from pathlib import Path
import os
import subprocess
import sys
import time
from threading import RLock

HEARTBEAT_MS=100
HEALTH_TIMEOUT_MS=2000

# Fixed, nonprivileged diagnostic heartbeat; only a path in a private test root.
_WORKER = """
from pathlib import Path
import os,sys,time
target=Path(sys.argv[1])
parent=int(sys.argv[2])
while os.getppid()==parent:
    temp=target.with_suffix('.new')
    temp.write_text(str(time.monotonic()),encoding='ascii')
    temp.replace(target)
    time.sleep(int(sys.argv[3])/1000)
"""


class ManagedProcess:
    def __init__(self,root):
        self.root=Path(root);self.root.mkdir(mode=0o700)
        self.heartbeat=self.root/"heartbeat"
        self.child=None;self.started_at=None;self.generation=0;self.lock=RLock()

    def status(self):
        with self.lock:
            if self.child is None or self.child.poll() is not None:return "stopped"
            try:
                age=time.monotonic()-float(self.heartbeat.read_text(encoding="ascii"))
                return "running" if 0<=age<=HEALTH_TIMEOUT_MS/1000 else "unhealthy"
            except (OSError,ValueError):return "unhealthy"

    def snapshot(self):
        with self.lock:return {"status":self.status(),"generation":self.generation}

    def uptime(self):
        with self.lock:
            return int(time.monotonic()-self.started_at) if self.started_at is not None and self.status()=="running" else 0

    def start(self):
        with self.lock:
            if self.status()=="running":return "running"
            self.stop()
            # This is only our disposable directory, not a user workload.
            self.heartbeat.unlink(missing_ok=True)
            self.generation+=1
            self.child=subprocess.Popen([sys.executable,"-I","-c",_WORKER,str(self.heartbeat),str(os.getpid()),str(HEARTBEAT_MS)],cwd=self.root,
                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            deadline=time.monotonic()+4
            while time.monotonic()<deadline:
                if self.status()=="running":
                    self.started_at=time.monotonic();return "running"
                if self.child.poll() is not None:break
                time.sleep(.05)
            self.stop();raise RuntimeError("Test worker readiness failed")

    def stop(self):
        with self.lock:
            child=self.child
            if child is not None and child.poll() is None:
                child.terminate()
                try:child.wait(timeout=3)
                except subprocess.TimeoutExpired:child.kill();child.wait(timeout=3)
            if child is not None:self.generation+=1
            self.child=None;self.started_at=None;return "stopped"

    def restart(self):
        with self.lock:self.stop();return self.start()

    def close(self):self.stop()
