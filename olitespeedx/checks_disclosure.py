from __future__ import annotations

import os
import re
from pathlib import Path
from typing import List, Set, Tuple

from .checks_rewrite import _check_rules_text
from .checks_tls import _vh_text
from .config_store import CONFIG
from .context import read_text
from .finding import _PHPINFO_NAMES, _SENSITIVE_DOC_RE, finding
from .helpers import F, Findings, is_on
from .lsconf_model import Install, Node, to_int

def check_disclosure(inst: Install) -> Findings:
    ff: Findings = []
    h = inst.httpd
    sv = h.item("showVersionNumber")
    if sv is not None and (to_int(sv.value, 0) or 0) > 0:
        ff.append(F("OLS-080", sv, "showVersionNumber " + sv.value))
    srcs: List[Tuple[str, Node]] = [("server", h)]
    for ib in h.blocks("index"):
        srcs.append(("server index", ib))
    for vh in inst.vhosts:
        for n in vh.nodes():
            srcs.append(("vhost " + vh.name, n))
            for ib in n.blocks("index"):
                srcs.append(("vhost " + vh.name + " index", ib))
    for label, n in srcs:
        ai = n.item("autoIndex")
        if ai is not None and is_on(ai.value):
            ff.append(F("OLS-081", ai, label + ": autoIndex 1"))
    mapped = inst.mapped()
    for vh in inst.vhosts:
        if vh.name.lower() == "example" and vh.name in mapped:
            ff.append(F("OLS-082", vh.decl, "vhost Example mapped on " +
                        ", ".join(lb.label for lb in mapped[vh.name])))
        t = _vh_text(vh)
        if not re.search(r"X-Content-Type-Options", t, re.I) or not re.search(
                r"X-Frame-Options|frame-ancestors", t, re.I):
            ff.append(F("OLS-084", vh.conf or vh.decl, "vhost " + vh.name + ": missing nosniff / framing header"))
    if CONFIG.get("scan_docroots", True):
        ff.extend(_scan_docroots(inst))
    return ff

def _iter_tree(base: Path, depth: int, limit: int = 3000) -> List[Tuple[Path, bool]]:
    out: List[Tuple[Path, bool]] = []
    stack = [(base, 0)]
    while stack and len(out) < limit:
        d, lv = stack.pop()
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError:
            continue
        for e in entries:
            try:
                isdir = e.is_dir(follow_symlinks=False)
            except OSError:
                continue
            out.append((Path(e.path), isdir))
            if isdir and lv + 1 < depth and e.name not in (".git", "node_modules", "vendor", ".svn"):
                stack.append((Path(e.path), lv + 1))
    return out

def _scan_docroots(inst: Install) -> Findings:
    ff: Findings = []
    done: Set[str] = set()
    for vh in inst.vhosts:
        if not vh.doc_ns or vh.doc_ns in done:
            continue
        done.add(vh.doc_ns)
        base = inst.real(vh.doc_ns)
        if not base.is_dir():
            continue
        sens: List[str] = []
        for p, isdir in _iter_tree(base, 3):
            name = p.name
            rel = inst.disp(p)
            if not isdir and name.lower() in _PHPINFO_NAMES:
                ff.append(finding("OLS-064", evidence="vhost " + vh.name + ": " + rel, file=rel))
                continue
            if not isdir and name.lower().endswith(".php"):
                try:
                    if p.stat().st_size < 65536 and re.search(r"\bphpinfo\s*\(", read_text(p, 65536)):
                        ff.append(finding("OLS-064", evidence="vhost " + vh.name + ": phpinfo() in " + rel,
                                          file=rel))
                        continue
                except OSError:
                    pass
            if _SENSITIVE_DOC_RE.search(name):
                sens.append(name + ("/" if isdir else ""))
            if not isdir and name == ".htaccess":
                ff.extend(_check_rules_text(read_text(p, 262144), rel, 0, "htaccess " + rel))
        if sens:
            ff.append(finding("OLS-083", evidence="vhost " + vh.name + ": " + ", ".join(sens[:6]) +
                              (" (+" + str(len(sens) - 6) + ")" if len(sens) > 6 else ""), file=vh.doc_ns))
    return ff
