from __future__ import annotations

from typing import Dict, List, Optional, Set, Tuple

from .config_store import CONFIG
from .context import is_group_writable, is_world_writable, mode_str
from .helpers import F, Findings, is_off, is_on, path_under
from .lsconf_model import Install, Node, VHost, heredoc_pairs

def _cache_params(n: Node) -> Dict[str, Tuple[str, Node]]:
    out: Dict[str, Tuple[str, Node]] = {}
    for c in n.children:
        if not c.block and c.lname != "param":
            out[c.lname] = (c.value, c)
    for c in n.items("param"):
        for k, v, _ in heredoc_pairs(c.value):
            out[k.lower()] = (v, c)
    return out

def check_cache(inst: Install) -> Findings:
    ff: Findings = []
    mods: List[Tuple[Node, Optional[VHost]]] = [(n, None) for n in inst.httpd.walk()]
    seen: Set[int] = set()
    for vh in inst.vhosts:
        if vh.conf is not None and id(vh.conf) not in seen:
            seen.add(id(vh.conf))
            mods += [(n, vh) for n in vh.conf.walk()]
    for n, mvh in mods:
        if not (n.lname == "module" and n.label.strip().lower() == "cache"):
            continue
        p = _cache_params(n)
        if is_off(n.get("ls_enabled")):
            continue
        for key, rid in (("respcookiecache", "OLS-110"), ("ignorerespcachectrl", "OLS-113"),
                         ("reqcookiecache", "OLS-115")):
            if key in p and is_on(p[key][0]):
                ff.append(F(rid, p[key][1], "module cache: " + key + " " + p[key][0]))
        if "storagepath" in p:
            ns = inst.ns(p["storagepath"][0], mvh)
            rp_ = inst.real(ns)
            node = p["storagepath"][1]
            raw = p["storagepath"][0].strip()
            lit = inst.ns(raw, mvh) if not raw.startswith("$") else ""
            if any(path_under(lit, t) for t in ("/tmp", "/var/tmp", "/dev/shm")):
                ff.append(F("OLS-112", node, "storagePath " + ns))
            for vh in inst.vhosts:
                if vh.doc_ns and path_under(ns, vh.doc_ns):
                    ff.append(F("OLS-112", node, "storagePath " + ns + " inside docRoot of " + vh.name))
            if CONFIG.get("check_perms", True) and rp_.is_dir() and (is_world_writable(rp_) or
                                                                     is_group_writable(rp_)):
                ff.append(F("OLS-111", node, ns + " mode " + mode_str(rp_)))
    return ff
