from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Set

from .config_store import CONFIG
from .context import file_mode, is_group_readable, is_group_writable, is_world_readable, is_world_writable, mode_str
from .finding import _CONF_BACKUP_RE, finding
from .helpers import Findings, passwd_uid
from .lsconf_model import Install

def check_perms(inst: Install) -> Findings:
    ff: Findings = []
    if not CONFIG.get("check_perms", True):
        return ff
    srv_user = (inst.httpd.get("user") or "nobody").strip()
    srv_uid = passwd_uid(inst.ctx, srv_user) if srv_user not in ("root", "0") else None
    for p, kind in inst.files:
        d = inst.disp(p)
        if is_world_writable(p) or is_group_writable(p):
            ff.append(finding("OLS-120", evidence=kind + " config mode " + mode_str(p), file=d))
        elif is_world_readable(p):
            ff.append(finding("OLS-121", evidence=kind + " config mode " + mode_str(p), file=d))
        if srv_uid is not None:
            try:
                if p.stat().st_uid == srv_uid:
                    ff.append(finding("OLS-125", evidence=kind + " config owned by " + srv_user, file=d))
            except OSError:
                pass
    dirs = [inst.server_root / "conf", inst.server_root / "conf" / "vhosts", inst.server_root / "admin" / "conf"]
    dirs += sorted({p.parent for p, k in inst.files if k == "vhost"})
    seen: Set[str] = set()
    for dp in dirs:
        if str(dp) in seen or not dp.is_dir():
            continue
        seen.add(str(dp))
        if is_world_writable(dp) or is_group_writable(dp):
            ff.append(finding("OLS-122", evidence=inst.disp(dp) + " mode " + mode_str(dp), file=inst.disp(dp)))
        try:
            for e in os.scandir(dp):
                if e.is_file(follow_symlinks=False) and _CONF_BACKUP_RE.search(e.name):
                    bp = Path(e.path)
                    if is_world_readable(bp) or is_group_readable(bp):
                        ff.append(finding("OLS-127", evidence=e.name + " mode " + mode_str(bp),
                                          file=inst.disp(bp)))
        except OSError:
            pass
    for vh in inst.vhosts:
        for ns_ in {vh.doc_ns, vh.root_ns}:
            rp_ = inst.real(ns_)
            if rp_.is_dir() and is_world_writable(rp_) and not (file_mode(rp_) or 0) & stat.S_ISVTX:
                ff.append(finding("OLS-123", evidence="vhost " + vh.name + ": " + ns_ + " mode " + mode_str(rp_),
                                  file=ns_))
    bindir = inst.server_root / "bin"
    if bindir.is_dir():
        try:
            for e in os.scandir(bindir):
                bp = Path(e.path)
                if e.is_file(follow_symlinks=False) and (is_world_writable(bp) or is_group_writable(bp)):
                    ff.append(finding("OLS-124", evidence=inst.disp(bp) + " mode " + mode_str(bp),
                                      file=inst.disp(bp)))
        except OSError:
            pass
    return ff
