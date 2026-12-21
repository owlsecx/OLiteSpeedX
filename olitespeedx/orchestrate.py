from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any, Dict, List, Set

from .audit_engine import _CHECKS, discover, install_summary
from .constants import __version__
from .context import Ctx
from .finding import finding
from .finding_model import _SEV_RANK, sev_at_least
from .lsconf_model import Install
from .scoring import compute_score, dedupe, sort_findings
from .ui_primitives import stamp

def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OLS-142", file=display, evidence=type(e).__name__ + ": " + str(e)))

def audit_install(httpd_path: Path, ctx: Ctx) -> Dict[str, Any]:
    t0 = time.time()
    inst = Install(httpd_path, ctx).load()
    ff: List[Dict[str, Any]] = []
    for disp, e in inst.read_errors:
        ff.append(finding("OLS-141", file=disp, evidence=e))
    summary: Dict[str, Any] = {}
    if inst.files:
        for _name, fn in _CHECKS:
            _safe_run(ff, lambda fn=fn: fn(inst), inst.disp(httpd_path))
        try:
            summary = install_summary(inst)
        except Exception as e:
            ff.append(finding("OLS-142", file=inst.disp(httpd_path), evidence=type(e).__name__ + ": " + str(e)))
        ff.append(finding("OLS-140", file=inst.disp(httpd_path),
                          evidence=str(len(inst.files)) + " file(s), " + str(len(inst.listeners())) +
                          " listener(s), " + str(len(inst.vhosts)) + " vhost(s), admin " +
                          ("present" if inst.admin is not None else "absent")))
    ff = sort_findings(dedupe(ff))
    return {
        "target": inst.sr_ns, "path": str(inst.server_root), "kind": "litespeed",
        "role": summary.get("role", "LiteSpeed"), "summary": summary, "findings": ff,
        "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }

def audit_targets(paths: List[Path], ctx: Ctx) -> Dict[str, Any]:
    """paths: httpd_config.conf files (or server roots / conf dirs)."""
    reports: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for p in paths:
        cands = [p] if p.is_file() else discover(p)
        for c in cands:
            key = str(Path(os.path.abspath(c)))
            if key in seen:
                continue
            seen.add(key)
            reports.append(audit_install(c, ctx))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OLiteSpeedX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best

# ═══════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════
