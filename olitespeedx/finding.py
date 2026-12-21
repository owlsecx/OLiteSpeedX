from __future__ import annotations

import re
from typing import Any, Dict, Optional, Set, Tuple

from .finding_model import _SEV_PENALTY
from .rule_registry import RULES

def finding(rule_id: str, evidence: str = "", file: str = "", line: int = 0,
            severity: Optional[str] = None, title: Optional[str] = None) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id,
                            "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": r["description"],
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": str(evidence), "file": file, "line": int(line or 0),
    }

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════

_WEAK_CIPHER_RE = re.compile(
    r"(NULL|EXPORT|EXP-|aNULL|eNULL|ADH|AECDH|RC4|RC2|\bDES\b|DES-CBC|3DES|DES-CBC3|IDEA|SEED|MD5|PSK|SRP|"
    r"CAMELLIA128|^LOW$|^MEDIUM$)", re.I)

_PHPINFO_NAMES: Set[str] = {"phpinfo.php", "info.php", "pi.php", "php_info.php", "test.php", "i.php",
                            "phpinfo.php5", "infos.php", "php-info.php", "status.php"}

_SENSITIVE_DOC_RE = re.compile(
    r"(^\.env(\..*)?$|^\.git$|^\.svn$|^\.hg$|\.sql(\.gz)?$|\.bak$|\.old$|\.orig$|\.swp$|~$|\.tar(\.gz)?$|"
    r"\.tgz$|\.zip$|^id_rsa|\.key$|^\.htpasswd$|^wp-config\.php\..+|^config\.php\..+|^\.DS_Store$|"
    r"^composer\.(json|lock)$|^\.user\.ini$|^web\.config\.bak$|\.pem$|\.p12$)", re.I)

_CONF_BACKUP_RE = re.compile(r"(\.bak|\.old|\.orig|\.save|\.swp|\.conf0|\.conf\.\d+|~|\.conf\.[0-9]{6,})$", re.I)

_SECRET_KEY_RE = re.compile(r"(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|auth[_-]?key)",
                            re.I)

_SCRIPT_BAD_EXT: Set[str] = {"html", "htm", "shtml", "txt", "jpg", "jpeg", "png", "gif", "ico", "svg", "css",
                             "js", "pdf", "xml", "json", "md", "webp", "bmp", "zip", "doc", "csv"}

_SENSITIVE_URI_RE = re.compile(r"(backup|\.git|\.svn|/logs?/|private|admin|conf|\.env|dump|sql|tmp)", re.I)
_CACHE_URI_RE = re.compile(r"(litespeed|lscache|purge|\.lsadmin|cache[-_]?admin)", re.I)

_SENSITIVE_FS: Tuple[str, ...] = ("/", "/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/var/lib",
                                  "/home", "/usr", "/bin", "/sbin", "/var/run", "/run")

# ═══════════════════════════════════════════════════════════════
# PATH HELPERS (--root aware)
# ═══════════════════════════════════════════════════════════════
