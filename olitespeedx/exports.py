from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from .colours import C, color
from .config_store import CONFIG
from .constants import __version__, __website__
from .finding_model import SEVERITIES, _SARIF_LEVEL
from .rule_registry import RULES
from .ui_primitives import _APP_DIR, _inp, err, info, ok, warn

def _summary_line(r: Dict[str, Any]) -> str:
    s = r.get("summary") or {}
    return "  " + "  ".join(str(k) + "=" + str(v) for k, v in s.items() if k != "role")

def report_to_txt(result: Dict[str, Any]) -> str:
    L: List[str] = []
    L.append("OLiteSpeedX " + __version__ + " — OpenLiteSpeed / LiteSpeed configuration audit")
    L.append("Generated: " + result["generated"] + "   Website: " + __website__)
    if result.get("root"):
        L.append("Root     : " + result["root"])
    L.append("=" * 78)
    for r in result["reports"]:
        sc = r["score"]
        L.append("")
        L.append("TARGET: " + r["target"] + "   role=" + str(r.get("role")) +
                 "   score=" + str(sc["score"]) + "/100 grade=" + sc["grade"])
        L.append("-" * 78)
        if r.get("summary"):
            L.append(_summary_line(r))
        for f in r["findings"]:
            loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
            L.append("  [" + f["severity"].upper() + "] " + f["rule"] + " " + f["title"])
            if f["evidence"]:
                L.append("      evidence : " + f["evidence"])
            if loc:
                L.append("      location : " + loc)
            if f["cwe"] or f["mitre"]:
                L.append("      refs     : " + " ".join(x for x in (f["cwe"], f["mitre"]) if x))
            if f["fix"] and f["severity"] not in ("info", "pass"):
                L.append("      fix      : " + f["fix"])
    ov = result["overall"]
    L.append("")
    L.append("=" * 78)
    L.append("OVERALL: " + str(ov["score"]) + "/100 grade " + ov["grade"] + "  " +
             ", ".join(k + "=" + str(v) for k, v in ov["counts"].items() if v))
    return "\n".join(L) + "\n"

def _md_esc(s: Any) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_md(result: Dict[str, Any]) -> str:
    L: List[str] = ["# OLiteSpeedX audit report", ""]
    L.append("*Generated " + result["generated"] + " by OLiteSpeedX " + __version__ +
             " — " + __website__ + "*")
    L.append("")
    ov = result["overall"]
    L.append("**Overall:** " + str(ov["score"]) + "/100 — grade **" + ov["grade"] + "**")
    L.append("")
    L.append("| Severity | Count |")
    L.append("|---|---|")
    for s in SEVERITIES[:5]:
        L.append("| " + s + " | " + str(ov["counts"].get(s, 0)) + " |")
    for r in result["reports"]:
        sc = r["score"]
        L.append("")
        L.append("## " + _md_esc(r["target"]))
        L.append("")
        L.append("Server: `" + str(r.get("role")) + "` · Score: **" + str(sc["score"]) +
                 "** · Grade: **" + sc["grade"] + "**")
        s = r.get("summary") or {}
        if s:
            L.append("")
            L.append("| Setting | Value |")
            L.append("|---|---|")
            for k, v in s.items():
                if k != "role":
                    L.append("| " + _md_esc(k) + " | `" + _md_esc(v) + "` |")
        L.append("")
        L.append("| Sev | Rule | Finding | Evidence | Location | CWE | ATT&CK |")
        L.append("|---|---|---|---|---|---|---|")
        for f in r["findings"]:
            loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
            L.append("| " + f["severity"] + " | " + f["rule"] + " | " + _md_esc(f["title"]) +
                     " | " + _md_esc(f["evidence"]) + " | " + _md_esc(loc) + " | " +
                     f["cwe"] + " | " + f["mitre"] + " |")
        fixes = [f for f in r["findings"] if f["severity"] not in ("info", "pass")]
        if fixes:
            L.append("")
            L.append("### Remediation")
            L.append("")
            done: Set[str] = set()
            for f in fixes:
                if f["rule"] in done:
                    continue
                done.add(f["rule"])
                L.append("- **" + f["rule"] + " " + _md_esc(f["title"]) + "** — " + _md_esc(f["fix"]))
    return "\n".join(L) + "\n"

def report_to_json(result: Dict[str, Any]) -> str:
    return json.dumps(result, indent=2, default=str)

def report_to_csv(result: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["target", "role", "rule", "severity", "category", "title", "evidence", "file",
                "line", "cwe", "mitre", "remediation"])
    for r in result["reports"]:
        for f in r["findings"]:
            w.writerow([r["target"], r.get("role", ""), f["rule"], f["severity"], f["category"],
                        f["title"], f["evidence"], f["file"], f["line"], f["cwe"], f["mitre"], f["fix"]])
    return buf.getvalue()

def report_to_sarif(result: Dict[str, Any]) -> str:
    used: List[str] = []
    for r in result["reports"]:
        for f in r["findings"]:
            if f["rule"] not in used:
                used.append(f["rule"])
    rules = []
    for rid in used:
        m = RULES.get(rid, {})
        tags = [t for t in (m.get("cwe", ""), ("attack/" + m["mitre"]) if m.get("mitre") else "",
                            m.get("category", ""), "litespeed") if t]
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]+", "", m.get("title", rid).title())[:60],
            "shortDescription": {"text": m.get("title", rid)},
            "fullDescription": {"text": m.get("description", "")},
            "help": {"text": m.get("remediation", "")},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(m.get("severity", "info"), "note")},
            "properties": {"tags": tags, "security-severity": str(
                {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 3.0}.get(
                    m.get("severity", ""), 0.0))},
        })
    results = []
    for r in result["reports"]:
        for f in r["findings"]:
            if f["severity"] == "pass":
                continue
            loc: Dict[str, Any] = {"physicalLocation": {"artifactLocation": {
                "uri": (f["file"] or r["target"]).lstrip("/")}}}
            if f["line"]:
                loc["physicalLocation"]["region"] = {"startLine": f["line"]}
            results.append({
                "ruleId": f["rule"], "ruleIndex": used.index(f["rule"]),
                "level": _SARIF_LEVEL.get(f["severity"], "note"),
                "message": {"text": f["title"] + (" — " + f["evidence"] if f["evidence"] else "")},
                "locations": [loc],
                "properties": {"severity": f["severity"], "cwe": f["cwe"], "mitre": f["mitre"]},
            })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "OLiteSpeedX", "version": __version__,
                                      "informationUri": "https://" + __website__,
                                      "rules": rules}},
                  "results": results}],
    }
    return json.dumps(doc, indent=2)

EXPORTERS: Dict[str, Tuple[Any, str]] = {
    "txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"),
    "json": (report_to_json, ".json"), "csv": (report_to_csv, ".csv"),
    "sarif": (report_to_sarif, ".sarif"),
}

def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        save_r = _inp(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = _inp(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = _inp(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = _inp(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        ow = _inp(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False

def offer_export(result: Dict[str, Any], label: str = "") -> None:
    """Format picker → save chooser."""
    if not result or not result.get("reports"):
        return
    print()
    if _inp(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    keys = list(EXPORTERS)
    for i, k in enumerate(keys, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {k.upper()}")
    ch = _inp(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    try:
        fmt = keys[int(ch) - 1]
    except (ValueError, IndexError):
        warn("Invalid choice — using TXT.")
        fmt = "txt"
    fn, ext = EXPORTERS[fmt]
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = "olitespeedx-" + (label or "audit") + "-" + ts
    offer_save(fn(result), base + ext, ask_first=False)

def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", Path(s).name or "audit")[:60]

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST  — weak + hardened sample trees in temp dirs
# ═══════════════════════════════════════════════════════════════
