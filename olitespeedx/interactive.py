from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit_engine import _SCAN_BASES, discover, scan_host_bases
from .cli import _root_targets
from .colours import C, clear, color, no_color, pause, terminal_width
from .config_store import CONFIG, save_config
from .constants import __author__, __version__, __website__
from .context import Ctx
from .demo import run_demo
from .explain import detection_rules, explain_rule
from .exports import _safe_name, offer_export, offer_save
from .finding_model import CATEGORIES, SEVERITIES, _SEV_PENALTY, sev_label
from .orchestrate import audit_targets, filter_min
from .rendering import render_findings, render_result, top_actions
from .rule_registry import RULES
from .templates import HARDENED_TEMPLATES, template_text
from .ui_primitives import _CONFIG_FILE, _DEFAULT_CONFIG, ask, banner, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, spinner_run, table, warn

_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not (p.is_file() or p.is_dir()):
        err("Not found: " + str(p))
        return None
    return p

def _show_result(res: Dict[str, Any], label: str) -> None:
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    if not res["reports"]:
        warn("No LiteSpeed configuration found.")
        return
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

def _run(paths: List[Path], ctx: Ctx, label: str) -> None:
    if not paths:
        warn("Nothing to audit.")
        return
    for i, p in enumerate(paths, 1):
        print(progress_bar(i, len(paths), label=ctx.display(p)[-40:]), end="\r")
    print()
    res = spinner_run(lambda: audit_targets(paths, ctx), "auditing")
    _show_result(res, label)

def module_audit_server() -> None:
    print_header("Audit a LiteSpeed server root / httpd_config.conf")
    hint("e.g. /usr/local/lsws  or  /usr/local/lsws/conf/httpd_config.conf  (read-only)")
    p = _ask_path("Server root or httpd_config.conf")
    if not p:
        return
    found = [p] if p.is_file() else discover(p)
    if not found:
        warn("No conf/httpd_config.conf found under " + str(p))
        return
    _run(found, Ctx(None), _safe_name(str(p)))

def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("A mounted image, container export or backup — absolute paths resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    ctx, found = _root_targets(p)
    for f in found:
        ok("found " + ctx.display(f))
    _run(found, ctx, _safe_name(str(p)))

def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Looks in " + ", ".join(_SCAN_BASES) + " — read-only, no network.")
    found = spinner_run(scan_host_bases, "discovering")
    if not found:
        warn("No OpenLiteSpeed / LiteSpeed installation found.")
        return
    _run(found, Ctx(None), "localhost")

def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    opts = {str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])

def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in sorted(RULES.items()):
        rows.append([rid, sev_label(r["severity"]), r["category"], r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Category", "Title", "CWE", "ATT&CK"], rows, max_col=56)
    print()
    info(str(len(RULES)) + " rules (" + str(len(detection_rules())) + " detection rules).")

def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OLS-020 or 20)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print(color(txt, C.WHITE))

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    opts = {"1": "httpd_config.conf", "2": "vhconf.conf", "3": "admin_config.conf"}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    key = {"1": "httpd", "2": "vhost", "3": "admin"}[ch]
    fname = HARDENED_TEMPLATES[key][0]
    text = template_text(key)
    print(color(text, C.GREEN))
    offer_save(text, fname)

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear()
            CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG)
            ok("Defaults restored.")
            continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice.")
            continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 0 <= nv <= 10 ** 9:
                        raise ValueError("value out of range")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES[:5] + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}")
                continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OLiteSpeedX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)} ({len(detection_rules())} detection rules)")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print("  │ repeated findings of one rule have diminishing penalties; any critical caps the grade at E")
    print()
    hint("Offline by design: files are only read — never modified, no commands, no network connections.")
    hint("Covers OpenLiteSpeed / LiteSpeed Web Server: httpd_config.conf, vhconf.conf, admin_config.conf.")
    hint("Apache httpd, nginx, Varnish and HAProxy are out of scope (covered by other OWL tools).")
    hint("Secrets (htpasswd hashes, env passwords) are masked unless show_secrets is enabled.")
    hint("Audit only systems you own or are authorised to assess.")

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1", C.GREEN,   "Audit Server Root",   "/usr/local/lsws or httpd_config.conf"),
    ("2", C.GREEN,   "Audit Offline Root",  "discover & audit a mounted tree"),
    ("3", C.GREEN,   "Scan This Host",      "known LiteSpeed paths (read-only)"),
    ("4", C.CYAN,    "Category View",       "re-show last findings by category"),
    ("5", C.MAGENTA, "Hardened Templates",  "httpd / vhost / admin baselines"),
    ("R", C.MAGENTA, "Rule Catalogue",      "IDs, severity, CWE, ATT&CK"),
    ("E", C.MAGENTA, "Explain Rule",        "details & remediation for one rule"),
    ("D", C.BLUE,    "Self-Test Demo",      "weak vs hardened sample trees"),
    ("S", C.YELLOW,  "Settings",            "thresholds, filters, masking ..."),
    ("A", C.YELLOW,  "About",               "version & scoring model"),
    ("X", C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1": module_audit_server,
    "2": module_audit_root,
    "3": module_scan_local,
    "4": module_category_view,
    "5": module_hardening_template,
    "R": module_rules,
    "E": module_explain,
    "D": module_demo,
    "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear()
        banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                return
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
