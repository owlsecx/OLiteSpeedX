from __future__ import annotations

import re
from pathlib import Path
from typing import List, Optional, Set, Tuple

from .config_store import CONFIG
from .context import is_group_writable, is_reference, is_world_writable, mask_secret, mode_str
from .finding import _SCRIPT_BAD_EXT, _SECRET_KEY_RE
from .helpers import F, Findings, addr_split, host_scope, is_off
from .lsconf_model import Install, Node, VHost, parse_size, to_int

def check_exec(inst: Install) -> Findings:
    ff: Findings = []
    procs: List[Tuple[Node, Optional[VHost]]] = [(n, None) for n in inst.httpd.blocks("extprocessor")]
    seen: Set[int] = set()
    for vh in inst.vhosts:
        if vh.conf is not None and id(vh.conf) not in seen:
            seen.add(id(vh.conf))
            procs += [(n, vh) for n in vh.conf.blocks("extprocessor")]
    has_global_cgir = inst.httpd.node("CGIRLimit") is not None
    for ep, vh in procs:
        name = "extprocessor " + ep.label
        typ = (ep.get("type") or "").lower()
        for key in ("extUser", "extGroup"):
            n = ep.item(key)
            if n is not None and n.value.strip() in ("root", "0", "wheel"):
                ff.append(F("OLS-060", n, name + ": " + key + " " + n.value))
        an = ep.item("address")
        if an is not None:
            host, port = addr_split(an.value)
            scope = host_scope(host)
            if scope in ("any", "public") and typ in ("lsapi", "fcgi", "fcgiauth", "servlet", "logger"):
                ff.append(F("OLS-069", an, name + " (" + typ + "): " + an.value))
            elif scope in ("any",) and typ == "proxy":
                ff.append(F("OLS-069", an, name + " (proxy): " + an.value))
            if scope == "uds":
                sock = inst.ns(an.value)
                if str(Path(sock).parent) == "/tmp":
                    ff.append(F("OLS-070", an, name + ": " + sock))
            if typ == "proxy" and scope in ("public", "private") and not an.value.lower().startswith("https"):
                ff.append(F("OLS-071", an, name + ": http → " + an.value))
        for en in ep.items("env"):
            k, _, v = en.value.partition("=")
            if _SECRET_KEY_RE.search(k) and v.strip() and not is_reference(v):
                ff.append(F("OLS-073", en, name + ": env " + k.strip() + "=" + mask_secret(v.strip())))
        if typ == "lsapi" and not has_global_cgir and not (
                (parse_size(ep.get("memHardLimit")) or 0) and (to_int(ep.get("procHardLimit"), 0) or 0)):
            ff.append(F("OLS-074", ep, name + ": memHardLimit / procHardLimit unset"))
        pth = ep.get("path")
        if pth and CONFIG.get("check_perms", True):
            ns = inst.ns(pth.split()[0], vh)
            rp_ = inst.real(ns)
            if rp_.is_file() and (is_world_writable(rp_) or is_group_writable(rp_)):
                ff.append(F("OLS-124", ep.item("path"), ns + " mode " + mode_str(rp_)))
    # suEXEC / isolation
    script_vh = [vh for vh in inst.vhosts if not is_off(vh.get("enableScript"))]
    if len(script_vh) > 1:
        bad = [vh for vh in script_vh if (to_int(vh.get("setUIDMode"), 0) or 0) == 0 and
               not any(e.get("extUser") for e in (vh.conf.blocks("extprocessor") if vh.conf else []))]
        for vh in bad:
            ff.append(F("OLS-061", vh.item("setUIDMode") or vh.decl, "vhost " + vh.name + ": setUIDMode " +
                        (vh.get("setUIDMode") or "unset (0)")))
        if not bad:
            ff.append(F("OLS-153", inst.httpd, str(len(script_vh)) + " script vhosts isolated", line=1))
        if inst.httpd.blocks("extprocessor") and not any(
                vh.conf is not None and vh.conf.blocks("extprocessor") for vh in script_vh):
            ff.append(F("OLS-063", inst.httpd.blocks("extprocessor")[0],
                        str(len(script_vh)) + " vhosts share " + inst.httpd.blocks("extprocessor")[0].label))
    for vh in inst.vhosts:
        rn = vh.item("restrained")
        if rn is not None and is_off(rn.value):
            ff.append(F("OLS-062", rn, "vhost " + vh.name + ": restrained 0"))
        ff.extend(_check_php_ini(inst, vh))
    # script handlers
    handlers: List[Node] = []
    for n in inst.all_nodes():
        if n.lname == "scripthandler" and n.block:
            handlers.extend(n.items("add"))
        elif n.lname == "addmimetype":
            handlers.append(n)
    for hn in handlers:
        toks = [t for t in re.split(r"[\s,]+", hn.value) if t]
        if not toks:
            continue
        if ":" in toks[0]:
            exts = toks[1:]
        else:
            exts = toks[1:] if hn.lname == "addmimetype" else toks
        bad = [e.lstrip(".") for e in exts if e.lstrip(".").lower() in _SCRIPT_BAD_EXT]
        if bad and (":" in toks[0] and re.search(r"php|lsapi|fcgi|cgi", toks[0], re.I) or
                    hn.lname == "addmimetype" and re.search(r"php", hn.value, re.I)):
            ff.append(F("OLS-072", hn, hn.value))
    return ff

def _php_ini_lines(vh: VHost) -> List[Tuple[str, str, Node]]:
    out = []
    for n in vh.nodes():
        for pb in n.blocks("phpIniOverride"):
            for c in pb.children:
                out.append((c.name, c.value, c))
        for c in n.items("phpIniOverride"):
            for ln in c.value.splitlines():
                parts = ln.strip().split(None, 1)
                if parts:
                    out.append((parts[0], parts[1] if len(parts) > 1 else "", c))
    return out

def _check_php_ini(inst: Install, vh: VHost) -> Findings:
    ff: Findings = []
    lines = _php_ini_lines(vh)
    have_obd = False
    for d, rest, n in lines:
        if not d.lower().startswith("php_"):
            continue
        kv = rest.split(None, 1)
        if not kv:
            continue
        k, v = kv[0].lower(), (kv[1] if len(kv) > 1 else "").strip().strip('"').lower()
        if k in ("display_errors", "expose_php", "display_startup_errors") and v in ("on", "1", "true", "yes"):
            ff.append(F("OLS-065", n, "vhost " + vh.name + ": " + k + " " + v))
        if k in ("allow_url_include",) and v in ("on", "1", "true", "yes"):
            ff.append(F("OLS-066", n, "vhost " + vh.name + ": " + k + " " + v))
        if k == "open_basedir" and v:
            have_obd = True
    rn = vh.item("restrained")
    if not is_off(vh.get("enableScript")) and rn is not None and is_off(rn.value) and not have_obd:
        ff.append(F("OLS-067", rn, "vhost " + vh.name + ": restrained 0 and no open_basedir"))
    return ff
