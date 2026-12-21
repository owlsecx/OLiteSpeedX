from __future__ import annotations

import re
from typing import List, Tuple

from .checks_cache import _cache_params
from .config_store import CONFIG
from .context import is_world_readable, mode_str
from .finding import _CACHE_URI_RE, _SENSITIVE_FS, _SENSITIVE_URI_RE
from .helpers import F, Findings, is_off, is_on, path_under
from .lsconf_model import Install, Node, VHost, heredoc_pairs, parse_size, to_int

def check_security(inst: Install) -> Findings:
    ff: Findings = []
    h = inst.httpd
    for key in ("user", "group"):
        n = h.item(key)
        if n is not None and n.value.strip() in ("root", "0", "wheel"):
            ff.append(F("OLS-053", n, key + " " + n.value))
    fac = h.node("fileAccessControl")
    src: Node = fac if fac is not None else h
    fsl = to_int(src.get("followSymbolLink"), 1)
    csl = to_int(src.get("checkSymbolLink"), 0)
    fnode = (src.item("followSymbolLink") if fac is not None else None) or fac or h
    if fsl == 1 and not csl:
        ff.append(F("OLS-040", fnode, "followSymbolLink 1, checkSymbolLink " + str(csl) +
                    ("" if fac is not None else " (defaults — no fileAccessControl block)")))
    elif fsl == 1:
        ff.append(F("OLS-041", fnode, "followSymbolLink 1"))
    for vh in inst.vhosts:
        n = vh.item("allowSymbolLink")
        if n is not None and to_int(n.value, 0) == 1 and not csl:
            ff.append(F("OLS-040", n, "vhost " + vh.name + ": allowSymbolLink 1, checkSymbolLink 0"))
    rpm = src.item("restrictedPermissionMask") if fac is not None else None
    mask = int(rpm.value, 8) if rpm is not None and re.fullmatch(r"[0-7]{1,4}", rpm.value.strip()) else 0
    if not (mask & 0o002 and mask & 0o001):
        ff.append(F("OLS-042", rpm or fac or h, "restrictedPermissionMask " +
                    (rpm.value if rpm is not None else "unset (000)")))
    pc = h.node("perClientConnLimit")
    if pc is None:
        ff.append(F("OLS-043", h, "no perClientConnLimit block", line=1))
    else:
        soft, hard = pc.ival("softLimit", 0) or 0, pc.ival("hardLimit", 0) or 0
        if soft == 0 or hard == 0 or soft >= 1000 or hard >= 1000:
            ff.append(F("OLS-043", pc, "softLimit " + str(soft) + " hardLimit " + str(hard)))
        if not (pc.ival("staticReqPerSec", 0) or pc.ival("dynReqPerSec", 0)):
            ff.append(F("OLS-044", pc, "staticReqPerSec / dynReqPerSec 0"))
        bp = pc.item("banPeriod")
        if bp is None or (to_int(bp.value, 0) or 0) == 0:
            ff.append(F("OLS-045", bp or pc, "banPeriod " + (bp.value if bp is not None else "unset")))
    cg = h.node("CGIRLimit")
    if cg is None:
        ff.append(F("OLS-046", h, "no CGIRLimit block", line=1))
    else:
        zero = [k for k in ("memHardLimit", "procHardLimit", "CPUHardLimit")
                if (parse_size(cg.get(k)) or 0) == 0]
        if zero:
            ff.append(F("OLS-046", cg, ", ".join(zero) + " unlimited"))
        mu, mg = cg.ival("minUID"), cg.ival("minGID")
        if (mu is not None and mu < 11) or (mg is not None and mg < 10):
            ff.append(F("OLS-047", cg.item("minUID") or cg, "minUID " + str(mu) + " minGID " + str(mg)))
    # WAF
    waf = False
    cc = h.node("censorshipControl")
    if cc is not None and is_on(cc.get("enableCensorship")):
        waf = True
        if not is_on(cc.get("scanPOST")):
            ff.append(F("OLS-049", cc.item("scanPOST") or cc, "scanPOST " + (cc.get("scanPOST") or "unset")))
    for n in inst.all_nodes():
        if n.lname == "module" and n.label.strip().lower() == "mod_security":
            on = n.get("modsecurity") or ""
            for k, v, _ in heredoc_pairs(n.get("param") or ""):
                if k.lower() == "modsecurity":
                    on = v
            if is_off(n.get("ls_enabled")) or on.lower() == "off":
                ff.append(F("OLS-054", n, "module mod_security: modsecurity " + (on or "unset") +
                            (" ls_enabled 0" if is_off(n.get("ls_enabled")) else "")))
            elif on.lower() == "on":
                waf = True
        if n.value and re.search(r"SecRuleEngine\s+(DetectionOnly|Off)\b", n.value, re.I):
            ff.append(F("OLS-054", n, re.search(r"SecRuleEngine\s+\S+", n.value, re.I).group(0)))  # type: ignore
    if waf:
        ff.append(F("OLS-152", cc or h, "request filtering active"))
    else:
        ff.append(F("OLS-048", h, "no censorshipControl / mod_security", line=1))
    # accessDenyDir
    ad = h.node("accessDenyDir")
    if ad is None:
        ff.append(F("OLS-051", h, "no accessDenyDir block", line=1))
    else:
        dirs = [inst.ns(x.value) for x in ad.items("dir")]
        need = {"/": "/", "/etc/*": "/etc", "conf/*": inst.ns("conf"), "admin/conf/*": inst.ns("admin/conf")}
        missing = [k for k, v in need.items() if not any(d.rstrip("/*") == v.rstrip("/") or
                                                         (v == "/" and d == "/") for d in dirs)]
        if missing:
            ff.append(F("OLS-050", ad, "missing: " + ", ".join(missing)))
    # contexts
    ff.extend(_check_contexts(inst))
    tun = h.node("tuning")
    if tun is not None:
        mb = parse_size(tun.get("maxReqBodySize"))
        if mb is not None and (mb == 0 or mb > 2 * 1024 ** 3):
            ff.append(F("OLS-055", tun.item("maxReqBodySize"), "maxReqBodySize " + str(tun.get("maxReqBodySize"))))
        ct = tun.ival("connTimeout")
        if ct is not None and ct > 300:
            ff.append(F("OLS-056", tun.item("connTimeout"), "connTimeout " + str(ct)))
    # .htaccess
    srcs: List[Tuple[str, Node]] = [("server", h)]
    for hb in h.blocks("htAccess"):
        srcs.append(("server htAccess", hb))
    for vh in inst.vhosts:
        for n in vh.nodes():
            srcs.append(("vhost " + vh.name, n))
            for hb in n.blocks("htAccess"):
                srcs.append(("vhost " + vh.name, hb))
    for label, n in srcs:
        ao = n.item("allowOverride")
        if ao is not None and ((to_int(ao.value, 0) or 0) & (4 | 16)):
            ff.append(F("OLS-057", ao, label + ": allowOverride " + ao.value))
    for n in inst.all_nodes():
        if n.lname == "rewrite" and n.block:
            al = n.item("autoLoadHtaccess")
            if al is not None and is_on(al.value):
                ff.append(F("OLS-058", al, "autoLoadHtaccess 1"))
    # realms
    for vh in inst.vhosts:
        for rb in vh.blocks("realm"):
            for key in ("userDB", "groupDB"):
                db = rb.node(key)
                loc = db.get("location") if db is not None else None
                if not loc:
                    continue
                ns = inst.ns(loc, vh)
                rp_ = inst.real(ns)
                bad = []
                if vh.doc_ns and path_under(ns, vh.doc_ns):
                    bad.append("inside docRoot")
                if CONFIG.get("check_perms", True) and rp_.is_file() and is_world_readable(rp_):
                    bad.append("mode " + mode_str(rp_))
                if bad:
                    ff.append(F("OLS-059", db.item("location") if db is not None else rb,
                                "realm " + rb.label + " " + key + " " + ns + ": " + ", ".join(bad)))
    return ff

def _contexts(inst: Install) -> List[Tuple[VHost, Node]]:
    out = []
    for vh in inst.vhosts:
        for n in vh.nodes():
            for c in n.blocks("context"):
                out.append((vh, c))
    return out

def _cache_paths(inst: Install) -> List[Tuple[str, Node]]:
    out = []
    for n in inst.all_nodes():
        if n.lname == "module" and n.label.strip().lower() == "cache":
            params = _cache_params(n)
            sp = params.get("storagepath")
            if sp:
                out.append((inst.ns(sp[0]), sp[1]))
    return out

def _check_contexts(inst: Install) -> Findings:
    ff: Findings = []
    cache_dirs = [p for p, _ in _cache_paths(inst)]
    admin_ns = inst.ns("admin")
    conf_ns = inst.ns("conf")
    for vh, c in _contexts(inst):
        uri = c.label
        loc = c.get("location")
        typ = (c.get("type") or "null").lower()
        if loc:
            ns = inst.ns(loc, vh)
            if any(path_under(ns, cd) for cd in cache_dirs):
                ff.append(F("OLS-114", c.item("location"), "context " + uri + " → " + ns + " (cache storage)"))
            elif path_under(ns, admin_ns):
                ff.append(F("OLS-114", c.item("location"), "context " + uri + " → " + ns + " (admin tree)"))
            elif ns in _SENSITIVE_FS or path_under(ns, conf_ns) or any(
                    path_under(ns, s) for s in ("/etc", "/root", "/proc", "/sys", "/boot")):
                ff.append(F("OLS-052", c.item("location"), "context " + uri + " → " + ns))
            if typ == "cgi" and vh.doc_ns and path_under(ns, vh.doc_ns):
                ff.append(F("OLS-068", c, "cgi context " + uri + " → " + ns + " inside docRoot"))
        if typ == "cgi" and is_on(c.get("allowBrowse")) and not loc:
            ff.append(F("OLS-068", c, "cgi context " + uri + " allowBrowse 1"))
        if is_on(c.get("autoIndex")):
            ff.append(F("OLS-081", c.item("autoIndex"), "context " + uri + " autoIndex 1"))
        if is_on(c.get("allowBrowse")) and _SENSITIVE_URI_RE.search(uri) and typ != "cgi":
            ff.append(F("OLS-085", c.item("allowBrowse"), "context " + uri + " allowBrowse 1"))
        if _CACHE_URI_RE.search(uri):
            acn = c.node("accessControl")
            allow = " ".join(x.value for x in acn.items("allow")) if acn is not None else (c.get("allow") or "")
            if not allow or re.search(r"(^|[\s,])(ALL|\*)([\s,]|$)", allow, re.I):
                ff.append(F("OLS-116", c, "context " + uri + " allow " + (allow or "(none)")))
    return ff
