"""Verify the independent provider contract and both fixed native store vocabularies."""
from hashlib import sha256
from zipfile import ZipFile
import json,re


def verify_store_inventory_sources(root,provider,pin):
    name="owner-registered-store-inventory-v1.json"
    with ZipFile(provider) as archive:raw=archive.read("lfc_owner/identity/"+name)
    if raw!=(root/"src/lfc_owner/identity"/name).read_bytes() or sha256(raw).hexdigest()!=pin["registered_store_inventory_contract_sha256"]:
        raise ValueError("Exact registered owning-store inventory contract required")
    schema=json.loads(raw)
    expected={"schema_version":1,"contract_version":"1.0.0","profile":"test","command":"db-status","scope":"owner.db.inventory","view":"owning-stores",
              "target_id":"registered_event_id","response_fields":["target_id","inventory"],
              "store_owners":{"staff":"LFC-Staff-System","reg":"LFC-Reg-System","website":"LFC-Website"},
              "maximum_snapshot_bytes":16777216,"maximum_migration":1000,"maximum_age_seconds":30,"operations_enabled":False,"production_authorized":False}
    if schema!=expected:raise ValueError("Wrong registered inventory capability")
    for file in ("native/windows/api/store_inventory_view.cpp","native/android/src/main/java/lfc/owner/android/api/StoreInventoryView.java"):
        rows=re.findall(r'\{"([a-z]+)","(LFC-[A-Za-z-]+)","[A-Za-z]+"\}',(root/file).read_text())
        if len(rows)!=3 or dict(rows)!=schema["store_owners"]:raise ValueError("Native owning-store vocabulary differs from reviewed provider")
