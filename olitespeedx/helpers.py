from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from .context import Ctx, read_text
from .finding import _WEAK_CIPHER_RE, finding
from .lsconf_model import Node

def addr_split(addr: str) -> Tuple[str, Optional[int]]:
    a = (addr or "").strip()
    if a.lower().startswith("uds://"):
        return "uds", None
    a = re.sub(r"^[a-z]+://", "", a, flags=re.I)
    m = re.match(r"^\[([^\]]*)\]:(\d+)$", a) or re.match(r"^([^:]*):(\d+)$", a)
    if m:
        return m.group(1), int(m.group(2))
    if a.isdigit():
        return "*", int(a)
    return a, None

def host_scope(h: str) -> str:
    h = (h or "").strip().strip("[]").lower()
    if h in ("", "*", "0.0.0.0", "::", "any", "[ANY]".lower(), "all"):
        return "any"
    if h == "uds":
        return "uds"
    if h in ("localhost", "ip6-localhost") or h.startswith("127.") or h == "::1":
        return "loopback"
    if h.startswith("169.254."):
        return "metadata"
    if re.match(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fd|fc)", h):
        return "private"
    return "public"

def proto_bits(v: Optional[str]) -> Optional[int]:
    """sslProtocol as bitmask; accepts numeric or 'SSLv3 TLSv1 TLSv1.2' text."""
    if v is None:
        return None
    s = v.strip()
    if re.fullmatch(r"\d+", s):
        return int(s)
    bits = 0
    for tok in re.split(r"[\s,]+", s):
        t = tok.lower().replace("_", ".")
        if t in ("sslv3", "ssl3"):
            bits |= 1
        elif t in ("tlsv1", "tlsv1.0", "tls1", "tls1.0"):
            bits |= 2
        elif t in ("tlsv1.1", "tls1.1"):
            bits |= 4
        elif t in ("tlsv1.2", "tls1.2"):
            bits |= 8
        elif t in ("tlsv1.3", "tls1.3"):
            bits |= 16
    return bits

def proto_names(bits: int) -> str:
    names = [n for b, n in ((1, "SSLv3"), (2, "TLSv1.0"), (4, "TLSv1.1"), (8, "TLSv1.2"), (16, "TLSv1.3"))
             if bits & b]
    return "+".join(names) or "none"

def weak_ciphers(v: Optional[str]) -> List[str]:
    out = []
    for tok in re.split(r"[:\s,]+", v or ""):
        if not tok or tok[0] in "!-+@":
            continue
        if _WEAK_CIPHER_RE.search(tok):
            out.append(tok)
    return out

def is_on(v: Optional[str]) -> bool:
    return str(v or "").strip().lower() in ("1", "on", "yes", "true", "enable", "enabled")

def is_off(v: Optional[str]) -> bool:
    return v is not None and str(v).strip().lower() in ("0", "off", "no", "false", "disable", "disabled")

def path_under(child: str, parent: str) -> bool:
    if not child or not parent:
        return False
    c, p = child.rstrip("/") or "/", parent.rstrip("/") or "/"
    return c == p or c.startswith(p + "/") or p == "/"

def passwd_uid(ctx: Ctx, user: str) -> Optional[int]:
    """Look up a user in the audited tree's /etc/passwd (offline, no NSS)."""
    if not user:
        return None
    p = ctx.real("/etc/passwd")
    try:
        for ln in read_text(p, 512 * 1024).splitlines():
            parts = ln.split(":")
            if len(parts) > 2 and parts[0] == user and parts[2].isdigit():
                return int(parts[2])
    except OSError:
        return None
    return None

# ═══════════════════════════════════════════════════════════════
# CHECKS
# ═══════════════════════════════════════════════════════════════

Findings = List[Dict[str, Any]]

def F(rid: str, n: Optional[Node], evidence: str = "", file: str = "", line: int = 0,
      severity: Optional[str] = None) -> Dict[str, Any]:
    if n is not None:
        file = file or n.file
        line = line or n.line
    return finding(rid, evidence=evidence, file=file, line=line, severity=severity)
