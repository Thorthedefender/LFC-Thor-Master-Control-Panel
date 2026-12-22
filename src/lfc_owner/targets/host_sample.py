"""Read-only, bounded OS-visible test host metrics.

No arbitrary paths, host identity, process enumeration, network details, shell,
configuration write or privilege change. Never reinterpret load as CPU percent.
"""
from pathlib import Path
import os,platform,re,shutil,math
from decimal import Decimal,InvalidOperation
from time import time
from lfc_foundation.values import parse_id

MAX=9007199254740991
ARCH={"armv7l","aarch64","x86_64"}
ENVELOPE_FIELDS={"contract_version","profile","org_id","event_id","sampled_at_epoch","status","metrics"}
METRIC_FIELDS={"architecture","logical_cpus","memory_total_kib","memory_available_kib","fixture_disk_total_bytes","fixture_disk_free_bytes","os_uptime_seconds","load_1_milli","load_5_milli","load_15_milli"}

def _proc(name,limit):
    if name not in ("meminfo","uptime"):raise ValueError("Fixed OS sample only")
    with (Path("/proc")/name).open("r",encoding="ascii") as stream:
        text=stream.read(limit+1)
    if len(text)>limit:raise ValueError("OS sample too large")
    return text

def _number(n,min_value=0,max_value=MAX):
    if type(n) is not int or not min_value<=n<=max_value:raise ValueError("Invalid bounded measurement")
    return n

def _memory(text):
    rows={}
    for line in text.splitlines():
        if not line.startswith(("MemTotal:","MemAvailable:")):continue
        match=re.fullmatch(r"(MemTotal|MemAvailable):\s+([0-9]{1,16}) kB",line.strip())
        if match is None or match[1] in rows:raise ValueError("Invalid memory sample")
        rows[match[1]]=_number(int(match[2]))
    total,available=_number(rows["MemTotal"],1),rows["MemAvailable"]
    if available>total:raise ValueError("Invalid memory bounds")
    return total,available

def _uptime(text):
    tokens=text.split()
    if len(tokens)!=2 or not re.fullmatch(r"[0-9]{1,15}(?:\.[0-9]{1,6})?",tokens[0]):raise ValueError("Invalid uptime sample")
    return _number(int(Decimal(tokens[0])))

def _sample(root):
    architecture=platform.machine()
    if platform.system()!="Linux" or architecture not in ARCH or not isinstance(root,Path) or not root.is_absolute():
        raise ValueError("Supported Linux test host required")
    total,available=_memory(_proc("meminfo",32768));uptime=_uptime(_proc("uptime",128))
    cpu=_number(os.cpu_count(),1,4096)
    loads=os.getloadavg()
    if type(loads) is not tuple or len(loads)!=3 or any(not math.isfinite(x) or x<0 or x>1000000 for x in loads):raise ValueError("Invalid load sample")
    values=tuple(_number(round(x*1000),0,1000000000) for x in loads)
    disk=shutil.disk_usage(root);size=_number(disk.total,1);free=_number(disk.free,0,size)
    return {"architecture":architecture,"logical_cpus":cpu,"memory_total_kib":total,"memory_available_kib":available,
            "fixture_disk_total_bytes":size,"fixture_disk_free_bytes":free,"os_uptime_seconds":uptime,
            "load_1_milli":values[0],"load_5_milli":values[1],"load_15_milli":values[2]}

def sample_host(root,org,event,*,clock=time):
    parse_id(org);parse_id(event)
    row={"contract_version":"1.0.0","profile":"test","org_id":org,"event_id":event,
         "sampled_at_epoch":_number(int(clock()),1),"status":"unavailable","metrics":None}
    try:metrics=_sample(root)
    except (OSError,ValueError,TypeError,KeyError,InvalidOperation,OverflowError):return row
    return {**row,"status":"ready","metrics":metrics}
