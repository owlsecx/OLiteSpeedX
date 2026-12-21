from __future__ import annotations

import re
from typing import List, Optional, Set, Tuple

from .config_store import CONFIG
from .context import is_group_readable, is_world_readable, mode_str
from .helpers import F, Findings, addr_split, host_scope, is_off, is_on, path_under, proto_bits, proto_names, weak_ciphers
from .lsconf_model import Install, Node, VHost, to_int

def _secure_contexts(inst: Install) -> List[Tuple[str, Node, Optional[VHost]]]:
    """(label, node, vhost) for every TLS endpoint: secure listeners, vhssl blocks, admin listener."""
    out: List[Tuple[str, Node, Optional[VHost]]] = []
    for lb in inst.listeners():
        if is_on(lb.get("secure")):
            out.append(("listener " + lb.label, lb, None))
    seen: Set[int] = set()
    for vh in inst.vhosts:
        for vs in vh.blocks("vhssl"):
            if id(vs) in seen:
                continue
            seen.add(id(vs))
            out.append(("vhssl " + vh.name, vs, vh))
    for lb in inst.admin_listeners():
        if is_on(lb.get("secure")):
            out.append(("admin listener " + lb.label, lb, None))
    return out

def check_tls(inst: Install) -> Findings:
    ff: Findings = []
    endpoints = _secure_contexts(inst)
    all_modern = bool(endpoints)
    for label, n, vh in endpoints:
        is_admin = label.startswith("admin")
        pn = n.item("sslProtocol")
        bits = proto_bits(pn.value) if pn is not None else None
        if bits is not None and bits & 7:
            ff.append(F("OLS-001", pn, label + ": sslProtocol " + pn.value + " (" + proto_names(bits) + ")"))
            all_modern = False
        elif bits is None:
            all_modern = False
        cn = n.item("ciphers")
        if cn is not None:
            weak = weak_ciphers(cn.value)
            if weak:
                ff.append(F("OLS-002", cn, label + ": " + ", ".join(weak[:6])))
        st = n.item("enableStapling")
        if not is_admin and (st is None or not is_on(st.value)):
            ff.append(F("OLS-007", st or n, label + ": enableStapling " + (st.value if st else "unset")))
        ec = n.item("enableECDHE")
        if ec is not None and is_off(ec.value):
            ff.append(F("OLS-008", ec, label + ": enableECDHE 0"))
        rp = n.item("renegProtection")
        if rp is not None and is_off(rp.value):
            ff.append(F("OLS-009", rp, label + ": renegProtection 0"))
        sp = n.item("enableSpdy")
        if sp is not None and not is_admin:
            b = to_int(sp.value, 0) or 0
            if not b & 4:
                ff.append(F("OLS-010", sp, label + ": enableSpdy " + sp.value))
            if b & 3:
                ff.append(F("OLS-011", sp, label + ": enableSpdy " + sp.value + " (SPDY bits set)"))
            if not is_admin and n.lname == "listener":
                quic = inst.httpd.get("enableQuic")
                ff.append(F("OLS-012", sp, label + ": HTTP/3 " +
                            ("enabled" if (b & 8 and is_on(quic)) else "not enabled")))
        tk = n.item("sslSessionTickets")
        if tk is not None and is_on(tk.value) and not (n.get("sslSessionTicketKeyFile") or
                                                       n.get("sslSessionTicketLifetime")):
            ff.append(F("OLS-017", tk, label + ": tickets on, no key file / lifetime"))
        for key in ("keyFile", "certFile"):
            kn = n.item(key)
            if kn is None:
                if key == "keyFile" and n.lname == "listener":
                    ff.append(F("OLS-014", n, label + ": no " + key + " configured"))
                continue
            ns = inst.ns(kn.value, vh)
            rp_ = inst.real(ns)
            if not rp_.is_file():
                ff.append(F("OLS-014", kn, label + ": " + key + " " + ns + " not found"))
                continue
            base = rp_.name.lower()
            if key == "keyFile":
                if CONFIG.get("check_perms", True) and (is_world_readable(rp_) or is_group_readable(rp_)):
                    ff.append(F("OLS-013", kn, ns + " mode " + mode_str(rp_)))
                for v2 in inst.vhosts:
                    if v2.doc_ns and path_under(ns, v2.doc_ns):
                        ff.append(F("OLS-126", kn, ns + " is inside docRoot of " + v2.name))
            if not is_admin and any(w in base for w in ("webadmin", "example", "snakeoil", "selfsigned",
                                                        "self-signed", "sample", "dummy", "test")):
                ff.append(F("OLS-015", kn, label + ": " + key + " " + rp_.name))
            if is_admin and "webadmin" in base and key == "certFile":
                ff.append(F("OLS-028", kn, label + ": " + rp_.name))
        if not is_admin and n.lname == "listener":
            if not is_on(n.get("certChain")) and not n.get("CACertFile") and not n.get("CACertPath"):
                ff.append(F("OLS-016", n, label + ": certChain " + (n.get("certChain") or "unset")))
    if endpoints and all_modern:
        ff.append(F("OLS-151", None, str(len(endpoints)) + " TLS endpoint(s) restricted to TLS1.2+",
                    file=inst.httpd.file))
    # plaintext listeners
    mapped = inst.mapped()
    for lb in inst.listeners():
        if is_on(lb.get("secure")):
            continue
        host, port = addr_split(lb.get("address") or "")
        scope = host_scope(host)
        if scope in ("any", "public") and port not in (80, None):
            ff.append(F("OLS-003", lb.item("address") or lb, "listener " + lb.label + " " +
                        (lb.get("address") or "") + " secure 0"))
    secure_vh: Set[str] = set()
    for lb in inst.listeners():
        if is_on(lb.get("secure")):
            for m in lb.items("map"):
                secure_vh.add((m.value.split() or [""])[0])
    for vh in inst.vhosts:
        if vh.blocks("vhssl"):
            secure_vh.add(vh.name)
    for vh in inst.vhosts:
        lbs = mapped.get(vh.name, [])
        plain = [lb for lb in lbs if not is_on(lb.get("secure"))]
        if plain and not _has_https_redirect(vh):
            ff.append(F("OLS-004", plain[0], "vhost " + vh.name + " on " + (plain[0].get("address") or "?") +
                        " without HTTPS redirect"))
        if vh.name in secure_vh:
            ff.extend(_check_hsts(inst, vh))
    return ff

def _vh_text(vh: VHost) -> str:
    parts = []
    for n in vh.nodes():
        for c in n.walk():
            parts.append(c.name + " " + c.label + " " + c.value)
    return "\n".join(parts)

def _has_https_redirect(vh: VHost) -> bool:
    t = _vh_text(vh)
    return bool(re.search(r"https://[^\s]*\s*\[[^\]]*R(=30[1278])?", t, re.I)) or "redirect" in t.lower() and \
        "https://" in t.lower()

def _check_hsts(inst: Install, vh: VHost) -> Findings:
    t = _vh_text(vh) + "\n" + "\n".join(c.value for c in inst.httpd.walk() if c.lname == "extraheaders")
    m = re.search(r"Strict-Transport-Security[\"']?\s*[:\s]\s*[\"']?([^\n\"']*)", t, re.I)
    node = vh.conf or vh.decl
    if not m:
        return [F("OLS-005", node, "vhost " + vh.name + ": no Strict-Transport-Security header")]
    ma = re.search(r"max-age\s*=\s*(\d+)", m.group(1), re.I)
    age = int(ma.group(1)) if ma else 0
    if age < int(CONFIG.get("hsts_min_age", 15552000)):
        return [F("OLS-006", node, "vhost " + vh.name + ": max-age=" + str(age))]
    return []
