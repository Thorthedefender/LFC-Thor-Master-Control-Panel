"""Isolated application candidate packaging and actual verified process activation.

All candidate bytes originate from the fixed fixture in this module. No user-supplied
executable, path, command line, production service, or external installation.
"""
from hashlib import sha256
from pathlib import Path
from threading import RLock
from zipfile import ZipFile, ZipInfo, ZIP_STORED
import io,json,os,subprocess,sys,time

from lfc_foundation.values import encode_canonical
from ..identity.sessions import OwnerDenied

_RELEASES=(("0.1.0-test",100,True),("0.2.0-test",150,True),("0.3.0-test",200,False))
_WORKER="""import json,os,sys,time
from pathlib import Path
from zipfile import ZipFile
with ZipFile(sys.argv[0]) as archive:
    config=json.loads(archive.read('release.json'))
if not config['healthy']:
    raise SystemExit(1)
target=Path(sys.argv[1]);parent=int(sys.argv[2])
while os.getppid()==parent:
    temp=target.with_suffix('.new')
    temp.write_text(json.dumps({'version':config['version'],'time':time.monotonic()}),encoding='ascii')
    temp.replace(target)
    time.sleep(config['interval_ms']/1000)
"""

def package(version,interval,healthy):
    output=io.BytesIO()
    with ZipFile(output,'w') as archive:
        for name,data in (("__main__.py",_WORKER.encode()),("release.json",encode_canonical({"version":version,"interval_ms":interval,"healthy":healthy}))):
            info=ZipInfo(name,(1980,1,1,0,0,0));info.compress_type=ZIP_STORED
            archive.writestr(info,data)
    return output.getvalue()


class ManagedApplication:
    def __init__(self,root):
        self.root=Path(root);self.root.mkdir(mode=0o700)
        self.heartbeat=self.root/"heartbeat";self.child=None
        self.lock=RLock();self.catalog={};self.generation=0
        for version,interval,healthy in _RELEASES:
            data=package(version,interval,healthy);digest=sha256(data).hexdigest()
            path=self.root/(digest+".pyz");path.write_bytes(data);path.chmod(0o400)
            self.catalog[digest]=({"sha256":digest,"version":version,"configuration":{"interval_ms":interval}},path)
        self.current=next(iter(self.catalog))
        self._launch(self.current)

    def describe(self,digest):
        if type(digest) is not str or digest not in self.catalog:raise OwnerDenied("Unregistered candidate")
        metadata,path=self.catalog[digest]
        interval=metadata["configuration"]["interval_ms"]
        if type(interval) is not int or not 50<=interval<=500:raise OwnerDenied("Invalid fixture config")
        if path.is_symlink() or sha256(path.read_bytes()).hexdigest()!=digest:raise OwnerDenied("Candidate integrity mismatch")
        return {"sha256":metadata["sha256"],"version":metadata["version"],"configuration":dict(metadata["configuration"])}

    def report(self):
        with self.lock:
            return {"current":self.describe(self.current),"health":self.status(),"generation":self.generation,
                    "candidates":[self.describe(d) for d in self.catalog if d!=self.current]}

    def snapshot(self):
        with self.lock:return {"release":self.describe(self.current),"generation":self.generation,"health":self.status()}

    def version(self):
        return self.catalog[self.current][0]["version"]

    def status(self):
        with self.lock:
            if self.child is None or self.child.poll() is not None:return "stopped"
            try:
                beat=json.loads(self.heartbeat.read_text())
                age=time.monotonic()-beat["time"]
                return "running" if beat["version"]==self.version() and 0<=age<=2 else "unhealthy"
            except (OSError,ValueError,KeyError,TypeError):return "unhealthy"

    def _stop(self):
        if self.child is not None:
            if self.child.poll() is None:
                self.child.terminate()
                try:self.child.wait(timeout=2)
                except subprocess.TimeoutExpired:self.child.kill();self.child.wait(timeout=2)
            self.child=None

    def _launch(self,digest):
        self.describe(digest)
        self._stop();self.heartbeat.unlink(missing_ok=True);self.current=digest
        self.child=subprocess.Popen([sys.executable,"-I",str(self.catalog[digest][1]),str(self.heartbeat),str(os.getpid())],
            cwd=self.root,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        deadline=time.monotonic()+3
        while time.monotonic()<deadline:
            if self.status()=="running":return
            if self.child.poll() is not None:break
            time.sleep(.05)
        self._stop();raise RuntimeError("Candidate failed readiness")

    def activate(self,digest):
        with self.lock:
            self.describe(digest)
            if self.status()!="running":raise OwnerDenied("Current application not ready")
            previous=self.current
            self.generation+=1
            try:
                self._launch(digest)
                return "completed"
            except Exception:
                try:self._launch(previous)
                except Exception:return "unknown"
                return "failed"

    def close(self):
        with self.lock:self._stop()
