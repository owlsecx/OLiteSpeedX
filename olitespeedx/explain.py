from __future__ import annotations

import re
import textwrap
from typing import List, Optional

from .finding_model import CATEGORIES
from .rule_registry import RULES

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OLS-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)

def detection_rules() -> List[str]:
    return [k for k, v in RULES.items() if v["severity"] not in ("info", "pass") and v["category"] != "parser"]

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════
