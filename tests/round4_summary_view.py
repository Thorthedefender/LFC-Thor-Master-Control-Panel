"""Offline presentation of permitted synthetic convention business summaries."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile

staff = dict(event_state="published", event_revision=7, active_staff=4, shift_count=3,
             shift_assignments=2, volunteer_pending=1, panel_pending=2, panel_approved=8,
             vendor_pending=1, vendor_approved=3, program_published=5, as_of="2026-12-28T23:00:00.000Z")
reg = dict(reference_state="published", reference_revision=7, synthetic_only=True,
           attendee_count=20, confirmed_orders=18, pending_orders=2, badge_count=18,
           checked_in=10, as_of=staff["as_of"], finance=dict(currency="USD", captured_minor=123456,
           refunded_minor=125, net_minor=123331, pending_count=2, pending_refund_count=1,
           mismatch_count=3, reconciled=False))
ready = dict(status="ready", reference_aligned=True, providers={
    "LFC-Staff-System": dict(status="ready", data=staff),
    "LFC-Reg-System": dict(status="ready", data=reg)})
different = copy.deepcopy(ready)
different.update(status="partial", reference_aligned=False)
different["providers"]["LFC-Reg-System"]["data"].update(reference_revision=6, reference_state="closed")
staff_only = copy.deepcopy(ready)
staff_only.update(status="partial", reference_aligned=None)
staff_only["providers"]["LFC-Reg-System"] = {"status":"unavailable"}
reg_only = copy.deepcopy(ready)
reg_only.update(status="partial", reference_aligned=None)
reg_only["providers"]["LFC-Staff-System"] = {"status":"unavailable"}
neither = copy.deepcopy(reg_only)
neither.update(status="unavailable")
neither["providers"]["LFC-Reg-System"] = {"status":"unavailable"}
cases = [
    ("aligned", ready, ["Sources available: 2 / 2", "Event reference: aligned",
                        "Registration reference: published / revision 7", "Ledger mismatches: 3",
                        "USD 1234.56", "USD 1.25", "USD 1233.31", "Badges not checked in: 8"], []),
    ("different", different, ["Sources available: 2 / 2", "Event reference: differs; review before using combined figures",
                              "Registration reference: closed / revision 6"], ["Event reference: aligned"]),
    ("staff only", staff_only, ["Sources available: 1 / 2", "Event reference: unavailable for comparison",
                               "Registration/finance unavailable; no cached figures."], ["Ledger mismatches:", "Badges not checked in:"]),
    ("reg only", reg_only, ["Sources available: 1 / 2", "Event reference: unavailable for comparison",
                           "Staff operations unavailable; no cached figures.", "Ledger mismatches: 3"], ["Active staff:"]),
    ("neither", neither, ["Sources available: 0 / 2", "Event reference: unavailable for comparison"], ["Active staff:", "Ledger mismatches:"])
]
# Both native displays must reject an incoherent aggregate instead of
# rendering an invented "ready", aligned or reconciled status.
def variant(base,change):
    row=copy.deepcopy(base);change(row);return row

invalid = [
    ("ready with missing provider", variant(staff_only,lambda r:r.update(status="ready"))),
    ("partial with no providers", variant(neither,lambda r:r.update(status="partial"))),
    ("alignment claimed despite revision mismatch", variant(different,lambda r:r.update(reference_aligned=True,status="ready"))),
    ("alignment denied despite agreement", variant(ready,lambda r:r.update(reference_aligned=False,status="partial"))),
    ("alignment claimed with one provider", variant(staff_only,lambda r:r.update(reference_aligned=True))),
    ("unavailable with cached data", variant(staff_only,lambda r:r["providers"]["LFC-Reg-System"].update(data=reg))),
    ("extra provider", variant(ready,lambda r:r["providers"].update(extra={"status":"ready"}))),
    ("reconciled despite pending and mismatch", variant(ready,lambda r:r["providers"]["LFC-Reg-System"]["data"]["finance"].update(reconciled=True))),
    ("invalid event state", variant(ready,lambda r:r["providers"]["LFC-Staff-System"]["data"].update(event_state="unknown"))),
    ("ready source includes extra wrapper field", variant(ready,lambda r:r["providers"]["LFC-Staff-System"].update(cached=True))),
]
commands = [[sys.argv[1]], ["java","-cp",sys.argv[2],"lfc.owner.android.api.Round4SummaryViewTest"]]
failed = []
checks = 0
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)/"summary.json"
    for name,row,required,forbidden in cases:
        path.write_text(json.dumps(row))
        for cmd in commands:
            p = subprocess.run([*cmd,str(path)], capture_output=True,text=True,timeout=10)
            for phrase in required:
                checks += 1
                if p.returncode or phrase not in p.stdout:
                    failed.append((name,cmd[0],phrase))
            for phrase in forbidden:
                checks += 1
                if p.returncode or phrase in p.stdout:
                    failed.append((name,cmd[0],"unexpected "+phrase))
    for name,row in invalid:
        path.write_text(json.dumps(row))
        for cmd in commands:
            p=subprocess.run([*cmd,str(path)],capture_output=True,text=True,timeout=10)
            checks+=1
            if p.returncode!=2 or p.stdout:failed.append((name,cmd[0],"invalid summary displayed"))
print(f"{checks-len(failed)}/{checks} synthetic summary presentation checks passed")
for failure in failed:
    print(*failure)
sys.exit(bool(failed))
