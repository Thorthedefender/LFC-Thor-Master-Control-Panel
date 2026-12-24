"""Pin exact provider report contract and both generated native vocabularies."""
from hashlib import sha256
from zipfile import ZipFile
import json,re

def verify_report_sources(root,provider,pin):
    name="owner-registered-reports-v1.json"
    with ZipFile(provider) as z:raw=z.read("lfc_owner/identity/"+name)
    if raw!=(root/"src/lfc_owner/identity"/name).read_bytes() or sha256(raw).hexdigest()!=pin["registered_reports_contract_sha256"]:
        raise ValueError("Exact registered report contract required")
    schema=json.loads(raw)
    if schema["command"]!="update-status" or schema["scope"]!="owner.update.reports" or schema["view"]!="recent-outcomes" or schema["maximum_rows"]!=20 or schema["operations_enabled"] is not False:
        raise ValueError("Wrong report capability")
    expected=[(c,r,code,recovery) for c,rows in sorted(schema["outcomes"].items()) for r,(code,recovery) in sorted(rows.items())]
    for file in ("native/windows/api/report_view.cpp","native/android/src/main/java/lfc/owner/android/api/ReportView.java"):
        source=(root/file).read_text()
        rows=re.findall(r'\{"([a-z-]+)","([a-z-]+)","([A-Z_]+)","([a-z-]+)"\}',source)
        if rows!=expected:raise ValueError("Native report vocabulary differs from reviewed provider")
