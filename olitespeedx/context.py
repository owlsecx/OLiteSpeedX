from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Any, Optional

from .config_store import CONFIG

class Ctx:
    """Audit context: an optional filesystem root for offline image / tree audits."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None

    def real(self, p: str) -> Path:
        """Map a path as seen by the server to a path on this machine."""
        p = (p or "").strip()
        if not p:
            return Path("")
        pp = Path(p)
        if pp.is_absolute() and self.root:
            return self.root / str(pp).lstrip("/")
        return pp

    def display(self, real_path: Path) -> str:
        """Present a real path in the target's own namespace."""
        if self.root:
            try:
                rel = str(Path(os.path.abspath(real_path)).relative_to(self.root))
                return "/" if rel == "." else "/" + rel
            except (ValueError, OSError):
                return str(real_path)
        return str(real_path)

def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None

def is_world_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IROTH)

def is_group_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IRGRP)

def is_world_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWOTH)

def is_group_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWGRP)

def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].zfill(4)

def safe_exists(p: Path) -> bool:
    try:
        return p.exists()
    except OSError:
        return False

def read_text(p: Path, limit: int = 4 * 1024 * 1024) -> str:
    with open(p, "r", encoding="utf-8", errors="replace") as f:
        return f.read(limit)

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

def is_reference(v: Any) -> bool:
    """Values pulled from files / env / templates are not inline secrets."""
    s = str(v or "").strip()
    return bool(re.match(r"^(\$|\{\{|%\{|file:|env:|<|/)", s)) or s.lower() in ("", "none", "null", "-")

# ═══════════════════════════════════════════════════════════════
# LITESPEED CONFIG PARSER
#   key value                       — directive
#   name [label] {  ...  }          — block (listener, virtualhost, ...)
#   key <<<END_x ... END_x          — heredoc (rules, extraHeaders, param)
# ═══════════════════════════════════════════════════════════════
