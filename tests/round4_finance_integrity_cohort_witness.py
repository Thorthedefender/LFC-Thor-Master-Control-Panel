"""Actual current Staff/Registration -> Master finance integrity across two TEST conventions.

Historical witness source pins remain unchanged. This scenario uses current
owning source, existing portable renderer binaries, and no real payments.
"""
from pathlib import Path
import sys
from round4_two_convention_summary_witness import main

STAFF_TREE="86c4c715882428aaa7367772307e357f8dd802a6"
REG_TREE="de3a813cc87bf453b9d88c7d5fa01a72e1f48721"

if __name__=="__main__":
    if len(sys.argv)!=6:raise SystemExit("Usage: witness SIGNED_FOUNDATION EXACT_STAFF EXACT_REG CPP JAVA_CLASSES")
    main(*(Path(p).resolve(strict=True) for p in sys.argv[1:]),
         staff_tree=STAFF_TREE,reg_tree=REG_TREE,finance_integrity=True)
