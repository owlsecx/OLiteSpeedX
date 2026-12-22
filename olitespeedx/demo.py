from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config_store import CONFIG
from .context import Ctx, mask_secret
from .exports import EXPORTERS
from .orchestrate import audit_targets
from .rendering import render_result
from .rule_registry import RULES
from .templates import HARDENED_TEMPLATES
from .ui_primitives import err, info, ok, print_header, section

def _cfg(text: str) -> str:
    """Demo configs are stored compactly: ';' and newlines both separate directives."""
    return "\n".join(x.strip() for x in re.split(r";|\n|(?<=\{) ", text) if x.strip()) + "\n"

_DEMO_SECRETS: List[str] = ["Sup3rS3cretDemoPass!", "Pl41nDemoAuthValue77", "$1$demo$Xs8bP3wWq1nCq2D5Fk9xY/"]

_DEMO_WEAK_HTTPD = _cfg("""
serverName demo-weak; user root; group root; showVersionNumber 1; enableCoreDump 1; debugLevel 10
autoIndex 1; allowOverride 31; enableQuic 0; errorlog $SERVER_ROOT/logs/error.log { logLevel DEBUG
rollingSize 0; keepDays 1; }; fileAccessControl { followSymbolLink 1; checkSymbolLink 0
requiredPermissionMask 000; restrictedPermissionMask 000; }; perClientConnLimit { staticReqPerSec 0
dynReqPerSec 0; softLimit 10000; hardLimit 10000; banPeriod 0; }; CGIRLimit { maxCGIInstances 20; minUID 0
minGID 0; CPUHardLimit 0; memHardLimit 0; procHardLimit 0; }; accessDenyDir { dir /etc/*; }
tuning { maxReqBodySize 4G; connTimeout 900; }; module mod_security { ls_enabled 1; modsecurity off; }
module cache { ls_enabled 1; param <<<END_param; storagePath $SERVER_ROOT/cachedata; respCookieCache 1
reqCookieCache 1; ignoreRespCacheCtrl 1; END_param; }; extprocessor lsphp { type lsapi; address *:9000
maxConns 35; path $SERVER_ROOT/fcgi-bin/lsphp; extUser root; extGroup root
env DB_PASSWORD=Sup3rS3cretDemoPass!; env PHP_LSAPI_CHILDREN=35; }; extprocessor backend { type proxy
address 10.0.0.9:8080; authPassword Pl41nDemoAuthValue77; }; extprocessor sockapp { type lsapi
address uds://tmp/app.sock; }; scripthandler { add lsapi:lsphp php,html,jpg; }; virtualhost Example { vhRoot Example/
configFile $SERVER_ROOT/conf/vhosts/Example/vhconf.conf; allowSymbolLink 1; enableScript 1; restrained 0
setUIDMode 0; }; virtualhost Shop { vhRoot Shop/; configFile $SERVER_ROOT/conf/vhosts/Shop/vhconf.conf
enableScript 1; restrained 1; setUIDMode 0; }; listener Default { address *:8088; secure 0; map Example *
}; listener HTTP { address *:80; secure 0; map Shop shop.demo; }; listener SSL { address *:443; secure 1
keyFile $SERVER_ROOT/conf/cert/example.key; certFile $SERVER_ROOT/conf/cert/example.crt; certChain 0
sslProtocol 30; ciphers RC4-SHA:DES-CBC3-SHA:ECDHE-RSA-AES128-GCM-SHA256; enableECDHE 0; renegProtection 0
enableStapling 0; enableSpdy 3; sslSessionTickets 1; map Shop shop.demo; }; listener Test { address *:8443
secure 1; keyFile $SERVER_ROOT/conf/cert/missing.key; certFile $SERVER_ROOT/conf/cert/missing.crt
sslProtocol 24; }
""")

_DEMO_WEAK_EXAMPLE = _cfg("""
docRoot $VH_ROOT/html/; index { useServer 0; indexFiles index.html; autoIndex 1; }
errorlog $VH_ROOT/logs/error.log { useServer 0; logLevel DEBUG; rollingSize 10M; keepDays 30; }
accesslog { useServer 0; }; phpIniOverride <<<END_php; php_flag display_errors on
php_admin_flag allow_url_include on; END_php; context /cgi-bin/ { type cgi
location $VH_ROOT/html/cgi-bin/; }; context /conf/ { location $SERVER_ROOT/conf/; allowBrowse 1; }
context /backup/ { location $VH_ROOT/backup/; allowBrowse 1; autoIndex 1; }; context /lscache/ { location $SERVER_ROOT/cachedata/
allowBrowse 1; }; realm SampleProtectedArea { userDB { location $VH_ROOT/html/.htpasswd; }; }
rewrite { enable 1; autoLoadHtaccess 1; logLevel 9; rules <<<END_rules
RewriteRule ^proxy/(.*)$ http://$1 [P,L]; RewriteRule ^meta/(.*)$ http://169.254.169.254/$1 [P,L]
RewriteRule ^go$ %{QUERY_STRING} [R=302,L]; RewriteRule ^cfg$ /.env [L]; END_rules; }
vhssl { keyFile $VH_ROOT/html/site.key; certFile $VH_ROOT/html/site.crt; sslProtocol 24; enableStapling 1
}
""")

_DEMO_WEAK_SHOP = _cfg("""
docRoot $VH_ROOT/html/; extraHeaders <<<END_extraHeaders; Strict-Transport-Security: max-age=300
END_extraHeaders; module cache { storagePath $VH_ROOT/html/cache; }
""")

_DEMO_WEAK_ADMIN = _cfg("""
enableCoreDump 1; sessionTimeout 86400; errorlog $SERVER_ROOT/admin/logs/error.log { useServer 0
logLevel INFO; }; accessControl { allow ALL; }; listener adminListener { address *:7080; secure 0; }
""")

_DEMO_WEAK2_HTTPD = _cfg("""
user nobody; group nogroup; fileAccessControl { followSymbolLink 1; checkSymbolLink 1
restrictedPermissionMask 3133; }; censorshipControl { enableCensorship 1; scanPOST 0; }
perClientConnLimit { staticReqPerSec 100; dynReqPerSec 10; softLimit 100; hardLimit 150; banPeriod 300; }
accessDenyDir { dir /; dir /etc/*; dir /dev/*; dir conf/*; dir admin/conf/*; }
accesslog $SERVER_ROOT/logs/access.log { rollingSize 10M; keepDays 30; }; extprocessor lsphp { type lsapi
address uds://tmp/lshttpd/lsphp.sock; path $SERVER_ROOT/fcgi-bin/lsphp; }; virtualhost Blog { vhRoot Blog/
configFile $SERVER_ROOT/conf/vhosts/Blog/vhconf.conf; }; virtualhost Ghost { vhRoot Ghost/
configFile $SERVER_ROOT/conf/vhosts/Ghost/vhconf.conf; }
""")

_DEMO_WEAK2_BLOG = _cfg("""
docRoot $VH_ROOT/html/; context /x/ { location $VH_ROOT/html/x/
""")

_DEMO_WEAK2_ADMIN = _cfg("""
sessionTimeout 1800; accessControl { allow 127.0.0.1; }; listener adminListener { address 127.0.0.1:7080
secure 1; keyFile $SERVER_ROOT/admin/conf/webadmin.key; certFile $SERVER_ROOT/admin/conf/webadmin.crt
sslProtocol 24; }
""")

_DEMO_EXPECT: Dict[str, List[Tuple[str, str]]] = {
    "weak": [
        ("OLS-001", "sslProtocol 30 enables TLS 1.0/1.1"), ("OLS-002", "RC4 / 3DES ciphers"),
        ("OLS-003", "plaintext listener on *:8088"), ("OLS-004", "no HTTPS redirect"),
        ("OLS-005", "Example vhssl without HSTS"), ("OLS-006", "HSTS max-age=300"), ("OLS-007", "stapling off"),
        ("OLS-008", "ECDHE off"), ("OLS-009", "renegotiation unprotected"), ("OLS-010", "HTTP/2 bit missing"),
        ("OLS-011", "SPDY enabled"), ("OLS-012", "HTTP/3 status"), ("OLS-013", "key mode 0644"),
        ("OLS-014", "missing key file"), ("OLS-015", "example certificate"), ("OLS-016", "certChain 0"),
        ("OLS-017", "tickets without rotation"), ("OLS-020", "admin on *:7080"), ("OLS-021", "admin plaintext"),
        ("OLS-022", "admin allow ALL"), ("OLS-023", "empty admin password"), ("OLS-024", "username admin"),
        ("OLS-025", "MD5-crypt hash"), ("OLS-026", "htpasswd 0644"), ("OLS-027", "sessionTimeout 86400"),
        ("OLS-029", "core dumps"), ("OLS-031", "two admin accounts"), ("OLS-040", "symlinks unchecked"),
        ("OLS-042", "restrictedPermissionMask 000"), ("OLS-043", "connection limits 10000"),
        ("OLS-044", "no request throttling"), ("OLS-045", "banPeriod 0"), ("OLS-046", "unlimited CGI resources"),
        ("OLS-047", "minUID 0"), ("OLS-048", "no active WAF"), ("OLS-050", "accessDenyDir incomplete"),
        ("OLS-052", "context → conf/"), ("OLS-053", "user root"), ("OLS-054", "modsecurity off"),
        ("OLS-055", "maxReqBodySize 4G"), ("OLS-056", "connTimeout 900"), ("OLS-057", "allowOverride 31"),
        ("OLS-058", "autoLoadHtaccess 1"), ("OLS-059", "realm DB in docroot"), ("OLS-060", "lsphp extUser root"),
        ("OLS-061", "setUIDMode 0"), ("OLS-062", "restrained 0"), ("OLS-063", "shared lsphp"),
        ("OLS-064", "phpinfo.php"), ("OLS-065", "display_errors on"), ("OLS-066", "allow_url_include on"),
        ("OLS-067", "no open_basedir"), ("OLS-068", "cgi in docroot"), ("OLS-069", "lsphp on *:9000"),
        ("OLS-070", "socket in /tmp"), ("OLS-071", "proxy over http"), ("OLS-072", "html/jpg mapped to PHP"),
        ("OLS-073", "DB_PASSWORD in env"), ("OLS-080", "showVersionNumber 1"), ("OLS-081", "autoIndex 1"),
        ("OLS-082", "Example vhost"), ("OLS-083", ".env / backup.sql in docroot"),
        ("OLS-084", "no security headers"), ("OLS-085", "browsable /backup/"), ("OLS-090", "DEBUG logging"),
        ("OLS-091", "no access log"), ("OLS-092", "rollingSize 0"), ("OLS-093", "world-readable log"),
        ("OLS-094", "keepDays 1"), ("OLS-095", "rewrite logLevel 9"), ("OLS-100", "open proxy rule"),
        ("OLS-101", "open redirect rule"), ("OLS-102", "metadata proxy rule"), ("OLS-103", "rule maps /.env"),
        ("OLS-110", "respCookieCache 1"), ("OLS-111", "cachedata 0777"), ("OLS-112", "cache inside docroot"),
        ("OLS-113", "ignoreRespCacheCtrl"), ("OLS-114", "context → cache storage"), ("OLS-115", "reqCookieCache 1"),
        ("OLS-116", "/lscache/ open"), ("OLS-120", "httpd_config.conf 0666"), ("OLS-121", "vhconf 0644"),
        ("OLS-123", "docroot 0777"), ("OLS-124", "lsphp 0777"), ("OLS-126", "key inside docroot"),
        ("OLS-127", "config backup"), ("OLS-128", "authPassword inline"),
    ],
    "weak2": [
        ("OLS-028", "admin uses webadmin.crt"), ("OLS-030", "htpasswd missing"),
        ("OLS-041", "followSymbolLink 1"), ("OLS-046", "no CGIRLimit"), ("OLS-049", "scanPOST 0"),
        ("OLS-074", "lsphp without limits"), ("OLS-122", "conf dir 0777"), ("OLS-143", "unclosed block"),
        ("OLS-144", "Ghost vhconf missing"), ("OLS-150", "admin on 127.0.0.1"),
    ],
}

_DEMO_EXPECT_PASS: List[str] = ["OLS-150", "OLS-151", "OLS-152", "OLS-153"]

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

_CERT = "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n"
_KEY = "DEMO PRIVATE KEY PLACEHOLDER\n"

def _demo_weak(w: Path) -> Path:
    _demo_write(w / "conf" / "httpd_config.conf", _DEMO_WEAK_HTTPD, 0o666)
    _demo_write(w / "conf" / "httpd_config.conf.bak", _DEMO_WEAK_HTTPD, 0o644)
    _demo_write(w / "conf" / "vhosts" / "Example" / "vhconf.conf", _DEMO_WEAK_EXAMPLE, 0o644)
    _demo_write(w / "conf" / "vhosts" / "Shop" / "vhconf.conf", _DEMO_WEAK_SHOP, 0o640)
    _demo_write(w / "conf" / "cert" / "example.key", _KEY, 0o644)
    _demo_write(w / "conf" / "cert" / "example.crt", _CERT, 0o644)
    _demo_write(w / "admin" / "conf" / "admin_config.conf", _DEMO_WEAK_ADMIN, 0o640)
    _demo_write(w / "admin" / "conf" / "htpasswd", "admin:" + _DEMO_SECRETS[2] + "\nops:\n", 0o644)
    _demo_write(w / "Example" / "html" / "index.html", "<h1>demo</h1>\n", 0o644)
    _demo_write(w / "Example" / "html" / "phpinfo.php", "Inert diagnostic file placeholder\n", 0o644)
    _demo_write(w / "Example" / "html" / ".env", "APP_KEY=demo\n", 0o644)
    _demo_write(w / "Example" / "html" / "backup.sql", "-- demo\n", 0o644)
    _demo_write(w / "Example" / "html" / ".htpasswd", "u:$2y$10$demo\n", 0o644)
    _demo_write(w / "Example" / "html" / "site.key", _KEY, 0o600)
    _demo_write(w / "Example" / "html" / "site.crt", _CERT, 0o644)
    _demo_write(w / "Example" / "html" / "cgi-bin" / "run.cgi", "#!/bin/sh\n", 0o755)
    os.chmod(w / "Example" / "html", 0o777)
    _demo_write(w / "Shop" / "html" / "index.php", "<?php echo 'shop'; ?>\n", 0o644)
    _demo_write(w / "logs" / "error.log", "demo\n", 0o644)
    _demo_write(w / "fcgi-bin" / "lsphp", "#!/bin/sh\n", 0o777)
    _demo_write(w / "bin" / "lswsctrl", "#!/bin/sh\n", 0o755)
    (w / "cachedata").mkdir(parents=True, exist_ok=True)
    os.chmod(w / "cachedata", 0o777)
    return w / "conf" / "httpd_config.conf"

def _demo_weak2(w: Path) -> Path:
    _demo_write(w / "conf" / "httpd_config.conf", _DEMO_WEAK2_HTTPD, 0o640)
    _demo_write(w / "conf" / "vhosts" / "Blog" / "vhconf.conf", _DEMO_WEAK2_BLOG, 0o640)
    _demo_write(w / "admin" / "conf" / "admin_config.conf", _DEMO_WEAK2_ADMIN, 0o640)
    _demo_write(w / "admin" / "conf" / "webadmin.key", _KEY, 0o600)
    _demo_write(w / "admin" / "conf" / "webadmin.crt", _CERT, 0o644)
    _demo_write(w / "fcgi-bin" / "lsphp", "#!/bin/sh\n", 0o755)
    os.chmod(w / "conf", 0o777)
    return w / "conf" / "httpd_config.conf"

def _demo_hard(h: Path) -> Path:
    _demo_write(h / "conf" / "httpd_config.conf", HARDENED_TEMPLATES["httpd"][1], 0o640)
    for site in ("site1", "site2"):
        _demo_write(h / "conf" / "vhosts" / site / "vhconf.conf",
                    HARDENED_TEMPLATES["vhost"][1].replace("@SITE@", site), 0o640)
        _demo_write(h / site / "html" / "index.php", "<?php echo 'ok'; ?>\n", 0o644)
        os.chmod(h / site / "html", 0o755)
        _demo_write(h / site / "logs" / "access.log", "", 0o640)
        os.chmod(h / site / "logs", 0o750)
    _demo_write(h / "admin" / "conf" / "admin_config.conf", HARDENED_TEMPLATES["admin"][1], 0o640)
    _demo_write(h / "admin" / "conf" / "htpasswd",
                "opsadmin:$2y$12$" + "Q" * 53 + "\n", 0o600)
    _demo_write(h / "admin" / "conf" / "admin.key", _KEY, 0o600)
    _demo_write(h / "admin" / "conf" / "admin.crt", _CERT, 0o644)
    _demo_write(h / "conf" / "cert" / "site.key", _KEY, 0o600)
    _demo_write(h / "conf" / "cert" / "fullchain.crt", _CERT, 0o644)
    _demo_write(h / "lsphp83" / "bin" / "lsphp", "#!/bin/sh\n", 0o755)
    _demo_write(h / "bin" / "lswsctrl", "#!/bin/sh\n", 0o755)
    _demo_write(h / "logs" / "error.log", "", 0o640)
    _demo_write(h / "logs" / "access.log", "", 0o640)
    os.chmod(h / "logs", 0o750)
    (h / "cachedata").mkdir(parents=True, exist_ok=True)
    os.chmod(h / "cachedata", 0o700)
    for d in (h / "conf", h / "conf" / "vhosts", h / "admin" / "conf"):
        os.chmod(d, 0o750)
    return h / "conf" / "httpd_config.conf"

def _demo_check(rep: Optional[Dict[str, Any]], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    if rep is None:
        err("report missing")
        missed.append("report")
        return
    got = {f["rule"] for f in rep["findings"]}
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="olitespeedx-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        wp = _demo_weak(tmp / "weak" / "lsws")
        w2 = _demo_weak2(tmp / "weak2" / "lsws")
        hp = _demo_hard(tmp / "hard" / "lsws")
        ctx = Ctx(None)
        res_w = audit_targets([wp, w2], ctx)
        res_h = audit_targets([hp], ctx)
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        by = {"weak": res_w["reports"][0] if res_w["reports"] else None,
              "weak2": res_w["reports"][1] if len(res_w["reports"]) > 1 else None}
        for key, exp in _DEMO_EXPECT.items():
            section("sample tree " + key)
            _demo_check(by.get(key), exp, missed)
        r = by.get("weak")
        if r and r["score"]["grade"] not in ("E", "F"):
            err("weak tree graded " + r["score"]["grade"] + " (expected E/F)")
            missed.append("grade-weak")
        section("hardened tree")
        for r in res_h["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp")
            else:
                ok("hardened tree: no medium/high/critical findings (score " + str(r["score"]["score"]) +
                   ", grade " + r["score"]["grade"] + ")")
            got = {f["rule"] for f in r["findings"]}
            for rid in _DEMO_EXPECT_PASS:
                if rid in got:
                    ok(rid + "  recognised — " + RULES[rid]["title"])
                else:
                    err(rid + "  not recognised — " + RULES[rid]["title"])
                    missed.append(rid + "-pass")
        if not res_h["reports"]:
            missed.append("hardened-report")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            total = sum(len(v) for v in _DEMO_EXPECT.values())
            ok("Self-test passed — " + str(total) + " expected detections present, hardened tree clean.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════
