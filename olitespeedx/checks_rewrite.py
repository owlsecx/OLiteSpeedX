from __future__ import annotations

import re

from .finding import finding
from .helpers import Findings, host_scope
from .lsconf_model import Install

_REWRITE_RULE_RE = re.compile(r"^\s*RewriteRule\s+(\S+)\s+(\S+)(?:\s+\[([^\]]*)\])?", re.I)

def _check_rules_text(text: str, file: str, base_line: int, label: str) -> Findings:
    ff: Findings = []
    for i, ln in enumerate(text.splitlines(), 1):
        m = _REWRITE_RULE_RE.match(ln)
        if not m:
            continue
        target, flags = m.group(2), (m.group(3) or "").upper()
        fl = [f.strip() for f in flags.split(",")]
        line = base_line + i if base_line else i
        ev = label + ": " + ln.strip()[:120]
        hm = re.match(r"^(https?://)?([^/]*)", target, re.I)
        host = hm.group(2) if hm and hm.group(1) else ""
        dyn_host = bool(target.startswith(("$", "%")) or re.search(r"[$%]", host))
        is_proxy = "P" in fl
        is_redirect = any(f == "R" or f.startswith("R=") for f in fl)
        if is_proxy and dyn_host:
            ff.append(finding("OLS-100", evidence=ev, file=file, line=line))
        elif is_proxy and host and host_scope(host.split(":")[0]) in ("loopback", "metadata", "private"):
            ff.append(finding("OLS-102", evidence=ev, file=file, line=line))
        elif is_redirect and dyn_host and "%{HTTP_HOST}" not in host.upper() and "%{SERVER_NAME}" not in host.upper():
            ff.append(finding("OLS-101", evidence=ev, file=file, line=line))
        if re.search(r"(\.git|\.env|\.svn|\.bak|\.sql|\.old)(\b|/|$)", target, re.I) and target != "-":
            ff.append(finding("OLS-103", evidence=ev, file=file, line=line))
    return ff

def check_rewrite(inst: Install) -> Findings:
    ff: Findings = []
    for n in inst.all_nodes():
        if n.lname == "rewrite" and n.block:
            for r in n.items("rules"):
                ff.extend(_check_rules_text(r.value, r.file, r.line, "rewrite"))
    return ff
