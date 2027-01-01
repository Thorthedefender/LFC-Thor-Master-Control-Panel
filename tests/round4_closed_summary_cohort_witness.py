"""Exact current closing-event and synthetic refund reconciliation witness.

Historical source witness and signed package admission retain their pins.
No real users, financial rails, native builds or production operations.
"""
from pathlib import Path
import sys
from round4_current_summary_cohort_witness import main

if __name__=="__main__":
    if len(sys.argv)!=6:raise SystemExit("Usage: witness SIGNED_FOUNDATION EXACT_STAFF EXACT_REG CPP JAVA_CLASSES")
    main(*(Path(p).resolve(strict=True) for p in sys.argv[1:]),
        staff_tree="586e125a917ee71608a6352c425d30796b724893",
        reg_tree="0a1e118ee0a39d327eb1e17c2491b2d79d8afbce",
        closure_reconciliation=True)
