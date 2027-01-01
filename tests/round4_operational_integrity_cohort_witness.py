"""Current exact Staff/Reg source to actual Master TEST summary and portable views.
The disposable fixture verifies operational coverage and pending-payment expiry.
"""
from pathlib import Path
import sys
from round4_two_convention_summary_witness import main

STAFF_TREE="54dc5fbb850b05ae5678cfd34d0df9c7844bcc45"
REG_TREE="8062833540fa2efca04cb75d30a3e8a212324b9c"

if __name__=="__main__":
    if len(sys.argv)!=6:raise SystemExit("Usage: witness SIGNED_FOUNDATION EXACT_STAFF EXACT_REG CPP JAVA_CLASSES")
    main(*(Path(p).resolve(strict=True) for p in sys.argv[1:]),
         staff_tree=STAFF_TREE,reg_tree=REG_TREE,operational_integrity=True)
