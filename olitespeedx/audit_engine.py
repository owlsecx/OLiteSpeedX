from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .checks_admin import check_admin
from .checks_cache import check_cache
from .checks_disclosure import check_disclosure
from .checks_exec import check_exec
from .checks_logging import check_logging
from .checks_perms import check_perms
from .checks_rewrite import check_rewrite
from .checks_secrets import check_secrets
from .checks_security import check_security
from .checks_syntax import check_syntax
from .checks_tls import check_tls
from .config_store import CONFIG
from .context import read_text
from .helpers import is_on
from .lsconf_model import Install

def install_summary(inst: Install) -> Dict[str, Any]:
    ver = ""
    vp = inst.server_root / "VERSION"
    if vp.is_file():
        try:
            ver = read_text(vp, 200).strip().splitlines()[0]
        except (OSError, IndexError):
            ver = ""
    edition = "OpenLiteSpeed" if (inst.server_root / "conf" / "httpd_config.conf").is_file() else "LiteSpeed"
    if inst.httpd_path.suffix == ".xml":
        edition = "LiteSpeed Enterprise"
    adm = ", ".join((lb.get("address") or "?") + (" tls" if is_on(lb.get("secure")) else " plain")
                    for lb in inst.admin_listeners()) or "n/a"
    lst = ", ".join(lb.label + "=" + (lb.get("address") or "?") + ("/tls" if is_on(lb.get("secure")) else "")
                    for lb in inst.listeners())
    return {
        "role": edition + (" " + ver if ver else ""),
        "server_root": inst.sr_ns,
        "user/group": (inst.httpd.get("user") or "nobody") + "/" + (inst.httpd.get("group") or "nogroup"),
        "listeners": lst or "none",
        "vhosts": ", ".join(vh.name for vh in inst.vhosts) or "none",
        "webadmin": adm,
        "extprocessors": ", ".join(e.label for e in inst.httpd.blocks("extprocessor")) or "none",
        "files": str(len(inst.files)),
    }

_CHECKS: List[Tuple[str, Any]] = [
    ("tls", check_tls), ("admin", check_admin), ("security", check_security), ("exec", check_exec),
    ("disclosure", check_disclosure), ("logging", check_logging), ("rewrite", check_rewrite),
    ("cache", check_cache), ("perms", check_perms), ("secrets", check_secrets), ("syntax", check_syntax),
]

# ═══════════════════════════════════════════════════════════════
# DISCOVERY
# ═══════════════════════════════════════════════════════════════

_SKIP_DIRS: Set[str] = {"proc", "sys", "dev", "run", "snap", "node_modules", ".git", "lost+found", "tmp",
                        "cachedata", "lscache", "logs", "html", "public_html"}
_SCAN_BASES: Tuple[str, ...] = ("/usr/local/lsws", "/opt/lsws", "/usr/local/openlitespeed", "/etc/openlitespeed",
                                "/opt/openlitespeed", "/srv/lsws")

def discover(base: Path, max_depth: Optional[int] = None, limit: Optional[int] = None) -> List[Path]:
    """Find httpd_config.conf files under base (read-only walk, no symlink following)."""
    max_depth = int(max_depth or CONFIG.get("max_depth", 7))
    limit = int(limit or CONFIG.get("max_files", 400))
    found: List[Path] = []
    direct = base / "conf" / "httpd_config.conf"
    if direct.is_file():
        return [direct]
    if base.is_file() and base.name == "httpd_config.conf":
        return [base]
    stack = [(base, 0)]
    visited = 0
    while stack and len(found) < 50 and visited < limit * 50:
        d, lv = stack.pop()
        visited += 1
        try:
            entries = list(os.scandir(d))
        except OSError:
            continue
        for e in entries:
            try:
                if e.is_dir(follow_symlinks=False):
                    if lv + 1 <= max_depth and e.name not in _SKIP_DIRS and not (
                            e.name == "vhosts" or e.name == "admin" and lv > 0):
                        stack.append((Path(e.path), lv + 1))
                elif e.name == "httpd_config.conf" and Path(e.path).parent.name == "conf":
                    found.append(Path(e.path))
            except OSError:
                continue
    return sorted(set(found))

def scan_host_bases() -> List[Path]:
    out: List[Path] = []
    for b in _SCAN_BASES:
        out.extend(discover(Path(b)))
    return sorted(set(out))
