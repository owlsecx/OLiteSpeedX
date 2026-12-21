from __future__ import annotations

import re

from .config_store import CONFIG
from .context import is_group_readable, is_world_readable, mask_secret, mode_str, read_text
from .finding import finding
from .helpers import F, Findings, addr_split, host_scope, is_on
from .lsconf_model import Install, to_int

def check_admin(inst: Install) -> Findings:
    ff: Findings = []
    if inst.admin is None:
        return ff
    a = inst.admin
    any_exposed = False
    lbs = inst.admin_listeners()
    for lb in lbs:
        an = lb.item("address")
        host, port = addr_split(an.value if an is not None else "*:7080")
        scope = host_scope(host)
        if scope in ("any", "public"):
            any_exposed = True
            ff.append(F("OLS-020", an or lb, "listener " + lb.label + " address " +
                        (an.value if an is not None else "unset (*:7080)")))
        elif scope == "loopback":
            ff.append(F("OLS-150", an or lb, "address " + (an.value if an is not None else "")))
        else:
            any_exposed = True
        if not is_on(lb.get("secure")):
            ff.append(F("OLS-021", lb.item("secure") or lb, "listener " + lb.label + " secure " +
                        (lb.get("secure") or "unset")))
    ac = a.node("accessControl")
    if any_exposed:
        if ac is None:
            ff.append(F("OLS-022", a, "no accessControl block in admin_config.conf", file=a.file, line=1))
        else:
            allow = " ".join(x.value for x in ac.items("allow"))
            toks = [t.strip() for t in re.split(r"[,\s]+", allow) if t.strip()]
            if not toks or any(t.upper() in ("ALL", "*", "0.0.0.0/0", "::/0", "*.*.*.*") for t in toks):
                ff.append(F("OLS-022", ac.item("allow") or ac, "allow " + (allow or "(empty)")))
    st = a.item("sessionTimeout")
    if st is not None and (to_int(st.value, 0) or 0) > int(CONFIG.get("admin_timeout_max", 3600)):
        ff.append(F("OLS-027", st, "sessionTimeout " + st.value + "s"))
    for src in (a, inst.httpd):
        cd = src.item("enableCoreDump")
        if cd is not None and is_on(cd.value):
            ff.append(F("OLS-029", cd, "enableCoreDump 1"))
    ff.extend(check_htpasswd(inst))
    return ff

def check_htpasswd(inst: Install) -> Findings:
    ff: Findings = []
    p = inst.htpasswd_path
    disp = inst.disp(p)
    if not p.is_file():
        ff.append(finding("OLS-030", evidence=disp + " not found", file=disp))
        return ff
    try:
        lines = read_text(p, 256 * 1024).splitlines()
    except OSError as e:
        ff.append(finding("OLS-141", evidence=str(e), file=disp))
        return ff
    users = []
    for i, ln in enumerate(lines, 1):
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        user, _, h = s.partition(":")
        h = h.split(":")[0].strip()
        users.append(user)
        if not h:
            ff.append(finding("OLS-023", evidence="user " + user + ": empty password", file=disp, line=i))
        elif re.fullmatch(r"[./0-9A-Za-z]{13}", h):
            ff.append(finding("OLS-025", evidence="user " + user + ": DES crypt " + mask_secret(h),
                              file=disp, line=i))
        elif h.startswith(("$1$", "$apr1$", "{SHA}", "{MD5}")):
            ff.append(finding("OLS-025", evidence="user " + user + ": MD5/SHA1 hash " + mask_secret(h),
                              file=disp, line=i))
        elif not h.startswith(("$2", "$5$", "$6$", "$y$", "$argon2", "$7$")):
            ff.append(finding("OLS-023", evidence="user " + user + ": unhashed value " + mask_secret(h),
                              file=disp, line=i))
        if user.lower() == "admin":
            ff.append(finding("OLS-024", evidence="user admin", file=disp, line=i))
    if len(users) > 1:
        ff.append(finding("OLS-031", evidence=str(len(users)) + " accounts: " + ", ".join(users[:6]), file=disp))
    if CONFIG.get("check_perms", True) and (is_world_readable(p) or is_group_readable(p)):
        ff.append(finding("OLS-026", evidence="mode " + mode_str(p), file=disp))
    return ff
