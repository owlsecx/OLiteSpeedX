from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .context import Ctx, read_text, safe_exists

class Node:
    """One directive or block from a LiteSpeed configuration file."""

    __slots__ = ("name", "lname", "label", "value", "line", "file", "children", "block")

    def __init__(self, name: str, label: str = "", value: str = "", line: int = 0,
                 file: str = "", block: bool = False) -> None:
        self.name = name
        self.lname = name.lower()
        self.label = label
        self.value = value
        self.line = line
        self.file = file
        self.children: List["Node"] = []
        self.block = block

    def add(self, n: "Node") -> None:
        self.children.append(n)

    def item(self, key: str) -> Optional["Node"]:
        k = key.lower()
        found = None
        for c in self.children:
            if c.lname == k and not c.block:
                found = c
        return found

    def get(self, key: str, default: Optional[str] = None) -> Optional[str]:
        n = self.item(key)
        return n.value if n is not None else default

    def items(self, key: str) -> List["Node"]:
        k = key.lower()
        return [c for c in self.children if c.lname == k and not c.block]

    def node(self, key: str) -> Optional["Node"]:
        k = key.lower()
        for c in self.children:
            if c.lname == k and c.block:
                return c
        return None

    def blocks(self, key: str) -> List["Node"]:
        k = key.lower()
        return [c for c in self.children if c.lname == k and c.block]

    def walk(self) -> List["Node"]:
        out: List[Node] = []
        stack = list(reversed(self.children))
        while stack:
            n = stack.pop()
            out.append(n)
            stack.extend(reversed(n.children))
        return out

    def ival(self, key: str, default: Optional[int] = None) -> Optional[int]:
        return to_int(self.get(key), default)

def to_int(v: Any, default: Optional[int] = None) -> Optional[int]:
    if v is None:
        return default
    s = str(v).strip()
    m = re.match(r"^(-?\d+)", s)
    return int(m.group(1)) if m else default

def parse_size(v: Any) -> Optional[int]:
    """'1460M' → bytes; '0' → 0; None → None."""
    if v is None:
        return None
    m = re.match(r"^\s*(\d+)\s*([KMGT]?)B?\s*$", str(v), re.I)
    if not m:
        return None
    mult = {"": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}[m.group(2).upper()]
    return int(m.group(1)) * mult

def parse_lsconf(text: str, disp: str) -> Tuple[Node, List[Tuple[str, int]]]:
    root = Node("<root>", file=disp, block=True)
    stack: List[Node] = [root]
    errors: List[Tuple[str, int]] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        ln = i + 1
        i += 1
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^(\S+)\s+<<<\s*(\S+)\s*$", s)
        if m:
            key, term = m.group(1), m.group(2)
            body: List[str] = []
            closed = False
            while i < len(lines):
                t = lines[i]
                i += 1
                if t.strip() == term:
                    closed = True
                    break
                body.append(t)
            if not closed:
                errors.append(("unterminated heredoc " + term, ln))
            stack[-1].add(Node(key, value="\n".join(body), line=ln, file=disp))
            continue
        if s == "}":
            if len(stack) > 1:
                stack.pop()
            else:
                errors.append(("unexpected '}'", ln))
            continue
        if s.endswith("{"):
            head = s[:-1].strip()
            parts = head.split(None, 1)
            n = Node(parts[0] if parts else "", label=parts[1].strip() if len(parts) > 1 else "",
                     line=ln, file=disp, block=True)
            stack[-1].add(n)
            stack.append(n)
            continue
        closes = 0
        if s.endswith("}") and "{" not in s:
            s = s[:-1].strip()
            closes = 1
        parts = s.split(None, 1)
        if parts:
            stack[-1].add(Node(parts[0], value=parts[1].strip() if len(parts) > 1 else "", line=ln, file=disp))
        if closes and len(stack) > 1:
            stack.pop()
    if len(stack) > 1:
        errors.append(("unclosed block '" + stack[-1].name + " " + stack[-1].label + "'", stack[-1].line))
    return root, errors

def heredoc_pairs(text: str) -> List[Tuple[str, str, int]]:
    """Parse 'key value' lines inside a heredoc (module param, phpIniOverride)."""
    out = []
    for i, ln in enumerate((text or "").splitlines(), 1):
        s = ln.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        parts = s.split(None, 1)
        out.append((parts[0], parts[1].strip() if len(parts) > 1 else "", i))
    return out

# ═══════════════════════════════════════════════════════════════
# INSTALL MODEL
# ═══════════════════════════════════════════════════════════════

class VHost:
    def __init__(self, name: str, decl: Optional[Node]) -> None:
        self.name = name
        self.decl = decl                      # virtualhost block in httpd_config.conf
        self.conf: Optional[Node] = None      # parsed vhconf.conf (or template body)
        self.conf_path: Optional[Path] = None
        self.root_ns = ""                     # $VH_ROOT (server namespace)
        self.doc_ns = ""                      # docRoot (server namespace)

    def get(self, key: str, default: Optional[str] = None) -> Optional[str]:
        """vhconf.conf wins over the virtualhost declaration."""
        if self.conf is not None and self.conf.item(key) is not None:
            return self.conf.get(key)
        if self.decl is not None and self.decl.item(key) is not None:
            return self.decl.get(key)
        return default

    def item(self, key: str) -> Optional[Node]:
        for src in (self.conf, self.decl):
            if src is not None and src.item(key) is not None:
                return src.item(key)
        return None

    def nodes(self) -> List[Node]:
        return [n for n in (self.conf, self.decl) if n is not None]

    def blocks(self, key: str) -> List[Node]:
        out: List[Node] = []
        for n in self.nodes():
            out.extend(n.blocks(key))
        return out

class Install:
    """One OpenLiteSpeed / LiteSpeed server root with its parsed configuration."""

    def __init__(self, httpd_path: Path, ctx: Ctx) -> None:
        self.ctx = ctx
        httpd_path = Path(os.path.abspath(httpd_path))
        self.httpd_path = httpd_path
        self.server_root = httpd_path.parent.parent if httpd_path.parent.name == "conf" else httpd_path.parent
        self.sr_ns = ctx.display(self.server_root).rstrip("/") or "/"
        self.httpd: Node = Node("<root>", block=True)
        self.admin: Optional[Node] = None
        self.admin_path = self.server_root / "admin" / "conf" / "admin_config.conf"
        self.htpasswd_path = self.server_root / "admin" / "conf" / "htpasswd"
        self.vhosts: List[VHost] = []
        self.files: List[Tuple[Path, str]] = []
        self.syntax: List[Tuple[str, str, int]] = []
        self.read_errors: List[Tuple[str, str]] = []
        self.missing_vh: List[Tuple[str, str, int]] = []
        self.texts: Dict[str, str] = {}

    # path resolution ───────────────────────────────────────────
    def ns(self, value: str, vh: Optional[VHost] = None) -> str:
        """Resolve a config path to the server's own namespace."""
        v = (value or "").strip().strip('"').strip("'")
        if not v:
            return ""
        if v.lower().startswith("uds://"):
            v = "/" + v[6:].lstrip("/")
        v = v.replace("$SERVER_ROOT", self.sr_ns)
        if vh is not None:
            v = v.replace("$VH_ROOT", vh.root_ns.rstrip("/")).replace("$VH_NAME", vh.name)
            v = v.replace("$DOC_ROOT", vh.doc_ns.rstrip("/"))
        if not v.startswith("/"):
            v = self.sr_ns.rstrip("/") + "/" + v
        v = re.sub(r"/+", "/", v)
        return v.rstrip("/") if len(v) > 1 else v

    def real(self, ns_path: str) -> Path:
        return self.ctx.real(ns_path)

    def disp(self, p: Path) -> str:
        return self.ctx.display(p)

    # loading ───────────────────────────────────────────────────
    def _load(self, p: Path, kind: str) -> Optional[Node]:
        disp = self.disp(p)
        try:
            text = read_text(p)
        except OSError as e:
            self.read_errors.append((disp, type(e).__name__ + ": " + str(e)))
            return None
        self.texts[disp] = text
        node, errs = parse_lsconf(text, disp)
        for msg, ln in errs:
            self.syntax.append((disp, msg, ln))
        self.files.append((p, kind))
        return node

    def load(self) -> "Install":
        n = self._load(self.httpd_path, "httpd")
        if n is not None:
            self.httpd = n
        if safe_exists(self.admin_path):
            self.admin = self._load(self.admin_path, "admin")
        for vb in self.httpd.blocks("virtualhost"):
            vh = VHost(vb.label or "?", vb)
            vh.root_ns = self.ns(vb.get("vhRoot", vh.name) or vh.name)
            cf_ = vb.get("configFile")
            if cf_:
                p = self.real(self.ns(cf_, vh))
                if p.is_file():
                    vh.conf = self._load(p, "vhost")
                    vh.conf_path = p
                else:
                    self.missing_vh.append((vb.file, self.ns(cf_, vh), vb.line))
            self._docroot(vh)
            self.vhosts.append(vh)
        for tb in self.httpd.blocks("vhTemplate"):
            tf = tb.get("templateFile")
            if not tf:
                continue
            p = self.real(self.ns(tf))
            body = self._load(p, "template") if p.is_file() else None
            vc = body.node("virtualHostConfig") if body is not None else None
            for mb in tb.blocks("member") + [Node("member", label=x.value) for x in tb.items("member")]:
                name = (mb.label or "").split()[0] if mb.label else ""
                if not name:
                    continue
                vh = VHost(name, mb)
                vr = (body.get("vhRoot") if body is not None else None) or ("$SERVER_ROOT/" + name)
                vh.root_ns = self.ns(vr.replace("$VH_NAME", name))
                vh.conf = vc
                self._docroot(vh)
                self.vhosts.append(vh)
        return self

    def _docroot(self, vh: VHost) -> None:
        dr = vh.get("docRoot") or "$VH_ROOT/html"
        vh.doc_ns = self.ns(dr, vh)

    # helpers ───────────────────────────────────────────────────
    def listeners(self) -> List[Node]:
        return self.httpd.blocks("listener")

    def admin_listeners(self) -> List[Node]:
        return self.admin.blocks("listener") if self.admin is not None else []

    def all_nodes(self) -> List[Node]:
        out = self.httpd.walk()
        if self.admin is not None:
            out += self.admin.walk()
        seen: Set[int] = set()
        for vh in self.vhosts:
            if vh.conf is not None and id(vh.conf) not in seen:
                seen.add(id(vh.conf))
                out += vh.conf.walk()
        return out


    def mapped(self) -> Dict[str, List[Node]]:
        """vhost name → listeners that map it."""
        out: Dict[str, List[Node]] = {}
        for lb in self.listeners():
            for m in lb.items("map"):
                name = (m.value.split() or [""])[0]
                out.setdefault(name, []).append(lb)
        for vh in self.vhosts:
            for tb in self.httpd.blocks("vhTemplate"):
                for lst in (tb.get("listeners") or "").replace(",", " ").split():
                    for lb in self.listeners():
                        if lb.label == lst:
                            out.setdefault(vh.name, []).append(lb)
        return out
