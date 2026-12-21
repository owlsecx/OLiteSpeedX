from __future__ import annotations

import stat
from typing import List, Optional, Tuple

from .config_store import CONFIG
from .context import file_mode, is_world_readable, is_world_writable, mode_str
from .helpers import F, Findings, is_off, is_on
from .lsconf_model import Install, Node, VHost, parse_size, to_int

def check_logging(inst: Install) -> Findings:
    ff: Findings = []
    h = inst.httpd
    dl = h.item("debugLevel")
    if dl is not None and (to_int(dl.value, 0) or 0) > 0:
        ff.append(F("OLS-090", dl, "debugLevel " + dl.value))
    logs: List[Tuple[str, Node, Optional[VHost]]] = []
    for b in h.blocks("errorlog"):
        logs.append(("server errorlog", b, None))
    access = h.blocks("accesslog") + h.blocks("accessLog")
    for b in access:
        logs.append(("server accesslog", b, None))
    if not access:
        ff.append(F("OLS-091", h, "no server-level accesslog block", line=1))
    for vh in inst.vhosts:
        if vh.conf is None:
            continue
        for b in vh.conf.blocks("errorlog"):
            logs.append(("vhost " + vh.name + " errorlog", b, vh))
        for b in vh.conf.blocks("accesslog"):
            logs.append(("vhost " + vh.name + " accesslog", b, vh))
            if is_off(b.get("useServer")) and not (b.label or b.get("fileName")):
                ff.append(F("OLS-091", b, "vhost " + vh.name + ": useServer 0 without fileName"))
    keep_min = int(CONFIG.get("log_keep_days_min", 7))
    for label, b, vh in logs:
        lv = b.item("logLevel")
        if lv is not None and lv.value.strip().upper() == "DEBUG" and "errorlog" in label:
            ff.append(F("OLS-090", lv, label + ": logLevel DEBUG"))
        if is_on(b.get("useServer")):
            continue
        rs = b.item("rollingSize")
        if rs is None or (parse_size(rs.value) or 0) == 0:
            ff.append(F("OLS-092", rs or b, label + ": rollingSize " + (rs.value if rs is not None else "unset")))
        kd = b.item("keepDays")
        if kd is not None and (to_int(kd.value, 0) or 0) < keep_min:
            ff.append(F("OLS-094", kd, label + ": keepDays " + kd.value))
        path = b.label or b.get("fileName") or ""
        if path and CONFIG.get("check_perms", True):
            ns = inst.ns(path.split()[0], vh)
            rp_ = inst.real(ns)
            if rp_.is_file() and is_world_readable(rp_):
                ff.append(F("OLS-093", b, label + ": " + ns + " mode " + mode_str(rp_)))
            par = rp_.parent
            if par.is_dir() and is_world_writable(par) and not (file_mode(par) or 0) & stat.S_ISVTX:
                ff.append(F("OLS-093", b, label + ": dir " + inst.disp(par) + " mode " + mode_str(par)))
    for n in inst.all_nodes():
        if n.lname == "rewrite" and n.block:
            ll = n.item("logLevel")
            if ll is not None and (to_int(ll.value, 0) or 0) > 0:
                ff.append(F("OLS-095", ll, "rewrite logLevel " + ll.value))
    return ff
