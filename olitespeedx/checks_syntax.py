from __future__ import annotations

from .finding import finding
from .helpers import Findings
from .lsconf_model import Install

def check_syntax(inst: Install) -> Findings:
    ff: Findings = []
    for disp, msg, ln in inst.syntax:
        ff.append(finding("OLS-143", evidence=msg, file=disp, line=ln))
    for disp, ns, ln in inst.missing_vh:
        ff.append(finding("OLS-144", evidence=ns, file=disp, line=ln))
    return ff
