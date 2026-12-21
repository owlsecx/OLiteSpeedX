from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path
from typing import List, Optional, Tuple

from .audit_engine import _SCAN_BASES, discover, scan_host_bases
from .colours import set_no_color
from .config_store import CONFIG
from .constants import __version__, __website__
from .context import Ctx
from .demo import run_demo
from .explain import detection_rules, explain_rule
from .exports import EXPORTERS, _md_esc
from .finding_model import SEVERITIES, sev_at_least
from .orchestrate import audit_targets, filter_min, worst_severity
from .rendering import render_result
from .rule_registry import RULES
from .templates import template_text

_EPILOG = """examples:
  OLiteSpeedX --conf /usr/local/lsws                     audit a server root (or httpd_config.conf)
  OLiteSpeedX --root /mnt/image                          discover & audit an offline filesystem tree
  OLiteSpeedX --scan                                     audit known LiteSpeed paths on this host
  OLiteSpeedX --root /mnt/img --sarif -o olsx.sarif --min-severity medium --fail-on high
  OLiteSpeedX --list-rules --format md
  OLiteSpeedX --explain OLS-020
  OLiteSpeedX --template admin > admin_config.conf
  OLiteSpeedX --demo                                     self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["title"], r["cwe"], r["mitre"], r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["category"].ljust(12) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    L.append("")
    L.append(str(len(RULES)) + " rules, " + str(len(detection_rules())) + " detection rules")
    return "\n".join(L)

def _root_targets(root: Path) -> Tuple[Ctx, List[Path]]:
    """A root that *is* a server root (has conf/httpd_config.conf) is audited in place;
    otherwise it is treated as an offline filesystem image."""
    if (root / "conf" / "httpd_config.conf").is_file():
        return Ctx(None), [root / "conf" / "httpd_config.conf"]
    ctx = Ctx(str(root))
    base = ctx.root or root
    found: List[Path] = []
    for b in _SCAN_BASES:
        rb = ctx.real(b)
        if rb.is_dir():
            found.extend(discover(rb))
    found.extend(discover(base))
    return ctx, sorted(set(found))

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OLiteSpeedX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OLiteSpeedX — offline, read-only OpenLiteSpeed / LiteSpeed configuration auditor")
    parser.add_argument("-c", "--conf", metavar="FILE/DIR", action="append",
                        help="httpd_config.conf or server root (e.g. /usr/local/lsws); repeatable")
    parser.add_argument("-r", "--root", metavar="DIR",
                        help="offline filesystem root (or a server root); discover and resolve paths inside it")
    parser.add_argument("--scan", action="store_true", help="audit known LiteSpeed install paths on this host")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--txt", action="store_true", help="shortcut for --format txt")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip file ownership / permission checks")
    parser.add_argument("--no-docroot", action="store_true", help="skip docRoot content scanning")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OLS-020)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all", "httpd", "vhost", "admin"],
                        help="print a hardened configuration template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OLiteSpeedX {__version__} — Professional Edition ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.no_docroot:
        CONFIG["scan_docroots"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    fmt = ("json" if args.json else "sarif" if args.sarif else "md" if args.md else
           "csv" if args.csv else "txt" if args.txt else (args.format or "txt"))

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)

    ctx = Ctx(None)
    paths: List[Path] = []
    if args.root:
        rp = Path(args.root).expanduser()
        if not rp.is_dir():
            print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
            return 1
        ctx, found = _root_targets(rp)
        paths.extend(found)
        if not found:
            print(f"[!] no httpd_config.conf discovered under {rp}", file=sys.stderr)
    for c in args.conf or []:
        p = Path(c).expanduser()
        if ctx.root and c.startswith("/") and not p.exists():
            p = ctx.real(c)
        if not (p.is_file() or p.is_dir()):
            print(f"[ERROR] not found: {c}", file=sys.stderr)
            return 1
        paths.append(p)
    if args.scan:
        found = scan_host_bases()
        paths.extend(found)
        if not found:
            print("[!] no LiteSpeed installation found in " + ", ".join(_SCAN_BASES), file=sys.stderr)
    if not paths:
        if args.root or args.scan:
            return 0
        parser.print_help()
        return 0

    result = audit_targets(paths, ctx)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
