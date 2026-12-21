from __future__ import annotations

from typing import Dict, Tuple

def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str) -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix}

RULES: Dict[str, Dict[str, str]] = dict([
    # ── Listeners / TLS ─────────────────────────────────────────
    _rule("OLS-001", "tls", "high", "Legacy SSL/TLS protocol enabled (SSLv3 / TLS 1.0 / TLS 1.1)", "CWE-327", "T1557",
          "sslProtocol is a bitmask (1=SSLv3, 2=TLSv1.0, 4=TLSv1.1, 8=TLSv1.2, 16=TLSv1.3). Enabling the legacy "
          "protocols exposes clients to POODLE/BEAST-class downgrade and padding-oracle attacks and fails PCI DSS.",
          "Set sslProtocol 24 (TLS 1.2 + TLS 1.3) on every secure listener and vhssl block."),
    _rule("OLS-002", "tls", "high", "Weak cipher suites allowed", "CWE-327", "T1557",
          "The ciphers directive enables NULL, EXPORT, anonymous, RC4, DES/3DES, MD5 or similar broken suites that "
          "allow traffic decryption or man-in-the-middle attacks.",
          "Use an AEAD-only list, e.g. ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-"
          "CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256 and "
          "never include !aNULL exceptions."),
    _rule("OLS-003", "tls", "medium", "Plaintext HTTP listener on a non-standard public port", "CWE-319", "T1040",
          "A non-TLS listener bound to all interfaces on a port other than 80 serves application traffic in clear text "
          "and is often a forgotten test / backend listener.",
          "Bind internal-only listeners to 127.0.0.1, convert them to secure 1, or remove them."),
    _rule("OLS-004", "tls", "low", "No HTTP→HTTPS redirect for vhosts served on port 80", "CWE-319", "T1557",
          "A vhost mapped on a plaintext listener has no rewrite rule redirecting to HTTPS, so users can stay on HTTP "
          "and session cookies may travel unencrypted.",
          "Add rewrite { enable 1 rules <<<END_rules RewriteCond %{HTTPS} !on / RewriteRule (.*) "
          "https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L] END_rules }."),
    _rule("OLS-005", "tls", "medium", "HSTS (Strict-Transport-Security) header not configured", "CWE-319", "T1557",
          "No Strict-Transport-Security header is added for a TLS-enabled vhost; SSL-stripping attacks can downgrade "
          "the first request.",
          "In the vhost context / add: extraHeaders <<<END_extraHeaders  Header always set Strict-Transport-Security "
          "\"max-age=31536000; includeSubDomains\"  END_extraHeaders."),
    _rule("OLS-006", "tls", "low", "HSTS max-age too short", "CWE-319", "T1557",
          "Strict-Transport-Security max-age is below the recommended minimum (default 180 days), shrinking the "
          "protection window.",
          "Use max-age=31536000 (one year) and includeSubDomains once all subdomains serve HTTPS."),
    _rule("OLS-007", "tls", "low", "OCSP stapling disabled", "CWE-299", "T1557",
          "enableStapling is off for a secure listener. Clients must query the CA themselves (privacy leak, soft-fail "
          "revocation) and revoked certificates may still be accepted.",
          "Set enableStapling 1 and ocspRespMaxAge 86400 on the listener / vhssl block."),
    _rule("OLS-008", "tls", "low", "ECDHE key exchange disabled (no forward secrecy)", "CWE-327", "T1557",
          "enableECDHE 0 removes elliptic-curve ephemeral key exchange; recorded traffic can be decrypted later if the "
          "private key leaks.",
          "Set enableECDHE 1 (default) and prefer ECDHE suites."),
    _rule("OLS-009", "tls", "medium", "TLS renegotiation protection disabled", "CWE-400", "T1499.002",
          "renegProtection 0 allows client-initiated renegotiation, a cheap CPU exhaustion vector and historically a "
          "prefix-injection vector.",
          "Set renegProtection 1 on all secure listeners."),
    _rule("OLS-010", "tls", "low", "HTTP/2 disabled on secure listener", "CWE-1104", "T1499",
          "enableSpdy does not include the HTTP/2 bit (4). Besides performance, modern HTTP/2 stacks receive the "
          "security fixes and hardening that legacy protocols do not.",
          "Set enableSpdy 12 (HTTP/2 + HTTP/3) or at least 4."),
    _rule("OLS-011", "tls", "low", "Deprecated SPDY protocol enabled", "CWE-1104", "T1190",
          "enableSpdy includes SPDY/2 (1) or SPDY/3 (2): obsolete, unmaintained protocols that widen the attack "
          "surface.",
          "Remove the SPDY bits: enableSpdy 12."),
    _rule("OLS-012", "tls", "info", "HTTP/3 (QUIC) status", "", "",
          "Informational: HTTP/3 / QUIC enablement for the listener.",
          "Optional: enableQuic 1 at server level and enableSpdy 12 on the listener."),
    _rule("OLS-013", "tls", "high", "SSL private key readable by group / others", "CWE-732", "T1552.004",
          "The keyFile of a listener or vhost is group/world readable. Any local user or compromised web process can "
          "steal the key and impersonate the site.",
          "chown root:root key && chmod 600 key (or 0640 root:lsadm when required)."),
    _rule("OLS-014", "tls", "medium", "Configured certificate / key file not found", "CWE-295", "T1557",
          "The keyFile / certFile referenced by a secure listener does not exist in the audited tree; the server may "
          "fail to start or fall back to a default certificate.",
          "Fix the path or deploy the certificate; verify with a config test before restarting."),
    _rule("OLS-015", "tls", "medium", "Default / sample certificate used on a production listener", "CWE-295", "T1557",
          "The listener uses the bundled webadmin / example certificate or a file named like a self-signed sample, "
          "teaching users to click through certificate warnings.",
          "Issue a CA-signed certificate (e.g. ACME / Let's Encrypt) for every public listener."),
    _rule("OLS-016", "tls", "low", "Secure listener without certificate chain", "CWE-295", "T1557",
          "certChain is 0/absent and no CACertFile is set; clients missing the intermediate certificate will fail "
          "validation and users get used to warnings.",
          "Set certChain 1 and use a full-chain certificate file."),
    _rule("OLS-017", "tls", "low", "TLS session tickets enabled without key rotation", "CWE-324", "T1557",
          "sslSessionTickets is on but sslSessionTicketKeyFile / sslSessionTicketLifetime are not set, weakening "
          "forward secrecy for resumed sessions.",
          "Set sslSessionTicketLifetime 3600 and rotate the ticket key file, or disable tickets."),
    # ── WebAdmin ────────────────────────────────────────────────
    _rule("OLS-020", "admin", "high", "WebAdmin console listening on all interfaces", "CWE-1327", "T1133",
          "adminListener address is *:7080 / 0.0.0.0:7080. The console can rewrite server configuration and run "
          "external apps; exposing it to the network invites brute force and exploitation.",
          "Bind it to 127.0.0.1:7080 and reach it over SSH tunnel / VPN, or restrict accessControl to admin IPs."),
    _rule("OLS-021", "admin", "high", "WebAdmin console served without TLS", "CWE-319", "T1040",
          "adminListener has secure 0, so admin credentials and session cookies travel in clear text.",
          "Set secure 1 with keyFile / certFile on the admin listener."),
    _rule("OLS-022", "admin", "high", "WebAdmin access control allows any IP", "CWE-284", "T1133",
          "admin_config.conf accessControl allows ALL / * (or is absent), so the console login is reachable from any "
          "source address.",
          "accessControl { allow 127.0.0.1, 10.0.0.0/8T  deny ALL } — list only admin networks."),
    _rule("OLS-023", "admin", "critical", "WebAdmin htpasswd entry with empty or plaintext password",
          "CWE-521", "T1078.001",
          "An admin entry in admin/conf/htpasswd has an empty or non-hashed password field, allowing trivial login to "
          "the console.",
          "Run $SERVER_ROOT/admin/misc/admpass.sh to set a strong password; remove stray entries."),
    _rule("OLS-024", "admin", "medium", "WebAdmin uses the default 'admin' username", "CWE-1392", "T1078.001",
          "The console account is still called admin; attackers only have to guess the password.",
          "Re-create the account with a non-default username via admpass.sh."),
    _rule("OLS-025", "admin", "high", "WebAdmin password uses a legacy DES / MD5-crypt hash", "CWE-916", "T1110.002",
          "The htpasswd hash is a 13-char DES crypt or $1$/$apr1$ MD5-crypt, both cheap to crack offline (DES also "
          "truncates passwords to 8 characters).",
          "Reset the password with a current admpass.sh (bcrypt / SHA-512) and choose a long passphrase."),
    _rule("OLS-026", "admin", "high", "WebAdmin htpasswd file readable by group / others", "CWE-732", "T1552.001",
          "admin/conf/htpasswd is group/world readable; any local account can copy the hash for offline cracking.",
          "chmod 600 admin/conf/htpasswd; chown lsadm (or root)."),
    _rule("OLS-027", "admin", "low", "WebAdmin session timeout too long", "CWE-613", "T1078",
          "sessionTimeout exceeds the configured maximum; a stolen or unattended admin session stays valid longer.",
          "Set sessionTimeout 1800 (or lower) in admin_config.conf."),
    _rule("OLS-028", "admin", "low", "WebAdmin uses the bundled self-signed certificate", "CWE-295", "T1557",
          "The admin listener uses webadmin.crt/webadmin.key generated at install time; users will learn to accept "
          "certificate warnings for the console.",
          "Install a trusted certificate for the admin listener or reach it only via SSH tunnel."),
    _rule("OLS-029", "admin", "medium", "Core dumps enabled for the admin server", "CWE-528", "T1003",
          "enableCoreDump 1 writes process memory (sessions, passwords, TLS keys) to disk on crash.",
          "Set enableCoreDump 0 in admin_config.conf and httpd_config.conf."),
    _rule("OLS-030", "admin", "high", "WebAdmin htpasswd missing", "CWE-306", "T1078.001",
          "admin/conf/htpasswd could not be found; the console may be uninitialised (first-run password) or use an "
          "unexpected credential store.",
          "Run admpass.sh to initialise a strong admin credential."),
    _rule("OLS-031", "admin", "medium", "Multiple WebAdmin accounts", "CWE-1220", "T1078.001",
          "More than one account can administer the server; stale accounts are rarely rotated.",
          "Keep a single named admin account and remove unused htpasswd lines."),
    # ── Security section ────────────────────────────────────────
    _rule("OLS-040", "security", "medium", "Symlinks followed without ownership check", "CWE-59", "T1083",
          "fileAccessControl followSymbolLink 1 with checkSymbolLink 0 lets one tenant symlink to another tenant's "
          "files or to /etc and have the server serve them.",
          "Set followSymbolLink 2 (owner match) or 0, and checkSymbolLink 1."),
    _rule("OLS-041", "security", "low", "followSymbolLink allows any symlink target", "CWE-59", "T1083",
          "followSymbolLink 1 follows symlinks regardless of owner. Even with checkSymbolLink, owner-match mode is "
          "safer on shared hosting.",
          "Use followSymbolLink 2 (\"If Owner Match\")."),
    _rule("OLS-042", "security", "medium", "Weak restrictedPermissionMask (world-writable / executable files served)",
          "CWE-732", "T1565.001",
          "restrictedPermissionMask does not block world-writable (002) or executable (111) files. Writable files "
          "served as static content are a defacement / malware hosting channel.",
          "Set requiredPermissionMask 000 and restrictedPermissionMask 000 → recommended 3133 (OLS default)."),
    _rule("OLS-043", "security", "medium", "Per-client connection limit missing or effectively unlimited",
          "CWE-770", "T1499",
          "perClientConnLimit is absent or softLimit/hardLimit are huge, so a single client can exhaust worker "
          "connections.",
          "perClientConnLimit { softLimit 100  hardLimit 150  gracePeriod 15  banPeriod 300 }."),
    _rule("OLS-044", "security", "low", "No per-client request rate throttling", "CWE-770", "T1499.002",
          "staticReqPerSec and dynReqPerSec are 0 (unlimited) — no throttling of request floods or brute force.",
          "Set dynReqPerSec (e.g. 20) and staticReqPerSec (e.g. 200)."),
    _rule("OLS-045", "security", "low", "Abusive clients are never banned", "CWE-799", "T1110",
          "banPeriod is 0, so clients exceeding hardLimit are throttled but never blocked.",
          "Set banPeriod 300 (seconds) and a gracePeriod of 15."),
    _rule("OLS-046", "security", "medium", "CGI resource limits missing or unlimited", "CWE-400", "T1499",
          "CGIRLimit is absent or memHardLimit / procHardLimit / CPUHardLimit are 0 (unlimited); a runaway or malicious"
          " script can exhaust the host (fork bomb, memory).",
          "CGIRLimit { maxCGIInstances 20 CPUSoftLimit 10 CPUHardLimit 50 memSoftLimit 1460M memHardLimit 1470M "
          "procSoftLimit 400 procHardLimit 450 }."),
    _rule("OLS-047", "security", "high", "CGI may run as system / root accounts (minUID / minGID too low)",
          "CWE-250", "T1068",
          "CGIRLimit minUID / minGID below 11 / 10 allow suEXEC scripts to run as root or system accounts.",
          "Set minUID 11 and minGID 10 (or the first unprivileged UID/GID, e.g. 1000)."),
    _rule("OLS-048", "security", "medium", "Request filtering / mod_security not enabled", "CWE-693", "T1190",
          "Neither censorshipControl (enableCensorship 1) nor module mod_security is enabled; no WAF layer inspects "
          "requests.",
          "Enable module mod_security { modsecurity on modsecurity_rules_file .../owasp-crs/... } or censorshipControl "
          "{ enableCensorship 1 }."),
    _rule("OLS-049", "security", "low", "Request filter does not scan POST bodies", "CWE-693", "T1190",
          "censorshipControl is enabled but scanPOST is 0; injection payloads in bodies are not inspected.",
          "Set scanPOST 1."),
    _rule("OLS-050", "security", "medium", "accessDenyDir does not protect sensitive directories", "CWE-552", "T1083",
          "accessDenyDir lacks /, /etc/*, /dev/*, $SERVER_ROOT/conf/* or $SERVER_ROOT/admin/conf/*; a mis-mapped "
          "context or symlink can serve server configuration and secrets.",
          "accessDenyDir { dir / dir /etc/* dir /dev/* dir conf/* dir admin/conf/* }."),
    _rule("OLS-051", "security", "high", "accessDenyDir missing", "CWE-552", "T1083",
          "No accessDenyDir block exists, so nothing prevents the server from serving files from system directories "
          "through a symlink or context mistake.",
          "Add the default accessDenyDir block from the OpenLiteSpeed distribution."),
    _rule("OLS-052", "security", "high", "Context maps a sensitive filesystem location", "CWE-552", "T1083",
          "A context location points at /, /etc, /root, $SERVER_ROOT/conf or $SERVER_ROOT/admin — server configuration "
          "or system files become downloadable.",
          "Remove the context or point it at a dedicated, non-sensitive directory."),
    _rule("OLS-053", "security", "critical", "Server worker processes run as root", "CWE-250", "T1068",
          "httpd_config.conf user / group is root. Any request-handling bug becomes full host compromise.",
          "user nobody / group nogroup (or a dedicated lsws user)."),
    _rule("OLS-054", "security", "medium", "mod_security in detection-only / off mode", "CWE-693", "T1190",
          "SecRuleEngine is DetectionOnly / Off or modsecurity is off — attacks are logged at best, never blocked.",
          "Set SecRuleEngine On after tuning false positives."),
    _rule("OLS-055", "security", "low", "Very large request body size allowed", "CWE-770", "T1499",
          "maxReqBodySize exceeds 2 GB (or is unlimited), easing upload-based resource exhaustion.",
          "Lower maxReqBodySize to what the application needs (e.g. 64M)."),
    _rule("OLS-056", "security", "low", "Generous connection timeouts (slow-request DoS)", "CWE-400", "T1499.002",
          "connTimeout above 300 s lets slowloris-style clients hold connections for long periods.",
          "Set connTimeout 300 or lower and keepAliveTimeout 5."),
    _rule("OLS-057", "rewrite", "medium", ".htaccess may override Options / FileInfo", "CWE-15", "T1505.003",
          "allowOverride includes FileInfo (4) or Options (16); a web-writable .htaccess can map new handlers, re-"
          "enable indexes or turn uploads into executable scripts.",
          "Set allowOverride 0, or keep it to Limit/Auth (1|2) and move rules into vhconf.conf."),
    _rule("OLS-058", "rewrite", "low", ".htaccess files auto-loaded by rewrite engine", "CWE-15", "T1505.003",
          "rewrite autoLoadHtaccess 1 lets any writable .htaccess change rewrite behaviour without an admin reload.",
          "Set autoLoadHtaccess 0 and keep rewrite rules in vhconf.conf."),
    _rule("OLS-059", "security", "medium", "Realm user database readable by group / others", "CWE-732", "T1552.001",
          "The htpasswd/htgroup file of a realm (userDB / groupDB location) is group/world readable or lives under the "
          "docRoot.",
          "Move user DBs out of the docRoot and chmod 640 owner:lsws."),
    # ── PHP / LSAPI / scripts ───────────────────────────────────
    _rule("OLS-060", "exec", "critical", "External app (lsphp / proxy) runs as root", "CWE-250", "T1068",
          "An extprocessor sets extUser/extGroup root (or runs under a root-owned vhost with setUIDMode). A PHP RCE "
          "immediately becomes root.",
          "Use a dedicated unprivileged user (extUser nobody or per-vhost suEXEC user) and never root."),
    _rule("OLS-061", "exec", "medium", "No suEXEC isolation between virtual hosts (setUIDMode 0)", "CWE-269", "T1068",
          "Several vhosts run PHP as the shared server user; one compromised site can read and modify every other "
          "site's files.",
          "Set setUIDMode 2 (DocRoot UID) per vhost or a dedicated extUser per vhost (suEXEC)."),
    _rule("OLS-062", "exec", "medium", "Virtual host not restrained to its own root", "CWE-22", "T1083",
          "restrained 0 lets the vhost (contexts, scripts launched by the server) access files outside $VH_ROOT.",
          "Set restrained 1 for every vhost (OLS default for new vhosts)."),
    _rule("OLS-063", "exec", "low", "Single shared PHP extprocessor for all vhosts", "CWE-653", "T1068",
          "Multiple vhosts use the same server-level lsphp extprocessor; opcode cache and process memory are shared "
          "between tenants.",
          "Define an extprocessor per vhost (in vhconf.conf) with its own extUser."),
    _rule("OLS-064", "exec", "medium", "phpinfo() page exposed in a document root", "CWE-200", "T1592.002",
          "A phpinfo / info / test PHP file is reachable in a docRoot. It discloses paths, modules, environment "
          "variables and sometimes credentials.",
          "Delete the file; if diagnostics are needed, restrict by IP and remove afterwards."),
    _rule("OLS-065", "exec", "high", "PHP display_errors / expose_php enabled via phpIniOverride",
          "CWE-209", "T1592.002",
          "phpIniOverride sets display_errors on or expose_php on; stack traces, SQL errors and paths reach visitors.",
          "php_admin_flag display_errors off ; php_admin_flag expose_php off ; log_errors on."),
    _rule("OLS-066", "exec", "high", "PHP allow_url_include / allow_url_fopen enabled", "CWE-98", "T1190",
          "phpIniOverride enables allow_url_include (remote file inclusion) — a classic RFI → RCE primitive.",
          "php_admin_flag allow_url_include off (and allow_url_fopen off where possible)."),
    _rule("OLS-067", "exec", "medium", "PHP open_basedir not set for an unrestrained vhost", "CWE-22", "T1083",
          "The vhost runs scripts, is not restrained and phpIniOverride does not pin open_basedir; PHP can read any "
          "file the process user can.",
          "php_admin_value open_basedir \"$VH_ROOT:/tmp\" and restrained 1."),
    _rule("OLS-068", "exec", "high", "CGI context inside the document root", "CWE-94", "T1505.003",
          "A context of type cgi points into the docRoot (or allows browsing); uploaded files may be executed as CGI "
          "programs.",
          "Keep CGI programs in $VH_ROOT/cgi-bin outside the docRoot and set allowBrowse 0 on other paths."),
    _rule("OLS-069", "exec", "medium", "External app listens on a network address", "CWE-668", "T1210",
          "An extprocessor (lsapi / fcgi / proxy backend) is bound to *:port or 0.0.0.0 instead of a UNIX socket or "
          "127.0.0.1; the LSAPI/FastCGI protocol has no authentication.",
          "Use address uds://tmp/lshttpd/APP.sock or 127.0.0.1:port."),
    _rule("OLS-070", "exec", "low", "External app socket in a world-writable directory", "CWE-377", "T1574",
          "The UNIX socket lives directly under /tmp; another local user can pre-create or hijack it.",
          "Keep sockets in a dedicated directory (e.g. /tmp/lshttpd owned by the server, mode 0750)."),
    _rule("OLS-071", "exec", "medium", "Proxy external app to a remote host over plain HTTP", "CWE-319", "T1557",
          "A proxy extprocessor forwards traffic to a non-local address without TLS.",
          "Use a private network / VPN or terminate TLS at the backend."),
    _rule("OLS-072", "exec", "high", "Script handler maps non-script extensions to PHP", "CWE-434", "T1505.003",
          "scripthandler/addMIMEType routes html, htm, txt, jpg, png, gif or similar to lsphp; uploaded images or text "
          "files become executable.",
          "Map only php (and specific php7x/php8x suffixes) to the PHP handler."),
    _rule("OLS-073", "exec", "medium", "Environment variable holds a plaintext secret", "CWE-798", "T1552.001",
          "An extprocessor env or setEnvIf line embeds a password / key / token in the config file.",
          "Load secrets from a 0600 file or the application's secret store instead of env lines in configs."),
    _rule("OLS-074", "exec", "low", "PHP extprocessor without memory / process limits", "CWE-400", "T1499",
          "An lsapi extprocessor has memHardLimit/procHardLimit 0 or unset and no global CGIRLimit default.",
          "Set memSoftLimit/memHardLimit and procSoftLimit/procHardLimit per extprocessor."),
    # ── Disclosure ──────────────────────────────────────────────
    _rule("OLS-080", "disclosure", "low", "Server version disclosed (showVersionNumber)", "CWE-200", "T1592.002",
          "showVersionNumber 1/2 adds the exact LiteSpeed version to the Server header, helping attackers map known "
          "CVEs.",
          "Set showVersionNumber 0 (and hide 'Server' header if supported)."),
    _rule("OLS-081", "disclosure", "medium", "Automatic directory listing enabled", "CWE-548", "T1083",
          "autoIndex 1 at server, vhost or context level lists directory contents (backups, uploads, source).",
          "Set autoIndex 0 and provide index files."),
    _rule("OLS-082", "disclosure", "low", "Sample 'Example' virtual host still configured", "CWE-1188", "T1190",
          "The default Example vhost (with sample scripts, protected realm demo and CGI) is still mapped.",
          "Remove the Example vhost and its listener mapping."),
    _rule("OLS-083", "disclosure", "medium", "Sensitive files inside a document root", "CWE-538", "T1552.001",
          "Files such as .env, .git/, *.sql, *.bak, wp-config.php.bak or private keys live under the docRoot and may be"
          " downloadable.",
          "Move them outside the docRoot or deny them with a context / rewrite rule."),
    _rule("OLS-084", "disclosure", "low", "Security response headers not set", "CWE-693", "T1189",
          "No X-Content-Type-Options / X-Frame-Options (or CSP frame-ancestors) extraHeaders are configured for the "
          "vhost.",
          "extraHeaders: X-Content-Type-Options nosniff ; X-Frame-Options SAMEORIGIN ; Referrer-Policy strict-origin-"
          "when-cross-origin."),
    _rule("OLS-085", "disclosure", "low", "Directory browsing allowed on a sensitive context", "CWE-548", "T1083",
          "allowBrowse 1 on a context whose URI targets backups, logs, .git or admin paths.",
          "Set allowBrowse 0 on that context."),
    # ── Logging ─────────────────────────────────────────────────
    _rule("OLS-090", "logging", "medium", "Error log at DEBUG level / debugLevel enabled", "CWE-532", "T1005",
          "logLevel DEBUG or debugLevel > 0 writes request headers, cookies and auth data to the error log and degrades"
          " performance.",
          "Use logLevel WARN (or NOTICE) and debugLevel 0 in production."),
    _rule("OLS-091", "logging", "medium", "Access logging disabled", "CWE-778", "T1562.002",
          "No accessLog is configured (or it is disabled) — attacks cannot be investigated.",
          "accesslog $SERVER_ROOT/logs/access.log { rollingSize 10M keepDays 30 compressArchive 1 }."),
    _rule("OLS-092", "logging", "low", "Log rotation not configured", "CWE-779", "T1499",
          "rollingSize is 0/absent: logs grow without bound until the disk fills.",
          "Set rollingSize 10M and keepDays 30."),
    _rule("OLS-093", "logging", "medium", "Log files or directories world-accessible", "CWE-532", "T1005",
          "Log files are world-readable or the log directory is world-writable (log injection / symlink attacks).",
          "chmod 750 logs dir, 640 files; owner root/lsadm, group nogroup."),
    _rule("OLS-094", "logging", "low", "Logs kept for too few days", "CWE-778", "T1070",
          "keepDays is below the configured minimum; evidence disappears before incidents are detected.",
          "Set keepDays 30 (or per policy) and ship logs to a central store."),
    _rule("OLS-095", "logging", "low", "Rewrite engine logging enabled", "CWE-532", "T1005",
          "rewrite logLevel > 0 writes detailed rewrite traces (including query strings) to the error log.",
          "Set rewrite logLevel 0 except while debugging."),
    # ── Rewrite ─────────────────────────────────────────────────
    _rule("OLS-100", "rewrite", "high", "Rewrite rule creates an open proxy", "CWE-918", "T1090",
          "A RewriteRule with [P] targets a host built from the request (%{HTTP_HOST}, $1 in the host part, query "
          "string), letting clients make the server fetch arbitrary URLs.",
          "Proxy only to fixed backend names; validate the host with RewriteCond."),
    _rule("OLS-101", "rewrite", "medium", "Rewrite rule allows open redirect", "CWE-601", "T1566.002",
          "A redirect rule builds the target host from user input ($1 / %{QUERY_STRING} at the start of the URL).",
          "Redirect to fixed hosts: RewriteRule ^go/(.*)$ https://example.com/$1 [R=302,L]."),
    _rule("OLS-102", "rewrite", "high", "Rewrite proxy to internal / metadata address", "CWE-918", "T1552.005",
          "A [P] rule targets 127.0.0.1, 169.254.169.254 or a private address, exposing internal services or the cloud "
          "metadata endpoint.",
          "Remove the rule or restrict it with strong authentication and exact paths."),
    _rule("OLS-103", "rewrite", "medium", "Rewrite rule exposes hidden or backup files", "CWE-538", "T1083",
          "A rule rewrites requests to .git, .env, *.bak or *.sql paths instead of denying them.",
          "Deny with RewriteRule (^|/)\\. - [F] and avoid mapping to backup files."),
    # ── Cache ───────────────────────────────────────────────────
    _rule("OLS-110", "cache", "high", "LSCache caches responses that set cookies", "CWE-524", "T1539",
          "respCookieCache 1 stores responses carrying Set-Cookie; another visitor can be served someone else's session"
          " cookie.",
          "Set respCookieCache 0 (default) unless every cached page is anonymous."),
    _rule("OLS-111", "cache", "medium", "LSCache storage directory writable by others", "CWE-732", "T1565.001",
          "The cache storagePath is world/group writable — local users can poison cached pages.",
          "chown nobody:nogroup storage dir && chmod 700."),
    _rule("OLS-112", "cache", "medium", "LSCache storage in /tmp or inside a document root", "CWE-524", "T1083",
          "storagePath is under /tmp (shared, cleaned unpredictably) or inside a docRoot (cached private pages "
          "downloadable).",
          "Use a dedicated directory such as /usr/local/lsws/cachedata, mode 0700."),
    _rule("OLS-113", "cache", "medium", "LSCache ignores Cache-Control: private / no-store", "CWE-524", "T1539",
          "ignoreRespCacheCtrl 1 caches responses the application marked private or no-store.",
          "Set ignoreRespCacheCtrl 0."),
    _rule("OLS-114", "cache", "high", "LSCache / admin area exposed through a context", "CWE-552", "T1083",
          "A context location resolves inside the cache storagePath or the admin tree, exposing cached private pages or"
          " console files over HTTP.",
          "Remove the context; never map cache or admin directories into a vhost."),
    _rule("OLS-115", "cache", "low", "Requests with cookies are cached", "CWE-524", "T1539",
          "reqCookieCache 1 caches responses for requests carrying cookies; personalised pages can leak.",
          "Set reqCookieCache 0 or vary the cache on login cookies."),
    _rule("OLS-116", "cache", "medium", "LSCache purge / admin endpoint reachable without IP restriction",
          "CWE-284", "T1499",
          "A context for /.litespeed_*, /lscache or cache purge URLs has no accessControl allow-list; anyone can flush "
          "the cache (cache-stampede DoS).",
          "Restrict the context with accessControl { allow 127.0.0.1 ; deny ALL }."),
    # ── Permissions ─────────────────────────────────────────────
    _rule("OLS-120", "perms", "high", "Configuration file writable by group / others", "CWE-732", "T1574",
          "httpd_config.conf, admin_config.conf or a vhconf.conf is group/world writable; anyone can add an "
          "extprocessor and run code as the server user (or root).",
          "chown lsadm:lsadm (or root) and chmod 640/600 the conf files."),
    _rule("OLS-121", "perms", "medium", "Configuration file readable by others", "CWE-732", "T1552.001",
          "A configuration file is world-readable and may contain env secrets, paths and realm locations.",
          "chmod 640 (or 600) configuration files."),
    _rule("OLS-122", "perms", "high", "Configuration directory writable by others", "CWE-732", "T1574",
          "conf/, conf/vhosts/ or admin/conf is world/group writable — files can be replaced.",
          "chmod 750 configuration directories; owner lsadm/root."),
    _rule("OLS-123", "perms", "high", "Document root writable by others", "CWE-732", "T1505.003",
          "A docRoot (or the vhost root) is world-writable: any local user can plant a web shell.",
          "chmod 755 (or 750) docroot; owner = site user; never 777."),
    _rule("OLS-124", "perms", "high", "Executable used by the server is writable by others", "CWE-732", "T1574",
          "An extprocessor path (e.g. lsphp) or file in $SERVER_ROOT/bin is group/world writable; replacing it yields "
          "code execution as the server or root.",
          "chown root:root and chmod 755 every binary."),
    _rule("OLS-125", "perms", "medium", "Configuration owned by the web server user", "CWE-282", "T1574",
          "Configuration files are owned by the account the workers run as (e.g. nobody); a compromised worker can "
          "rewrite them.",
          "chown root (or lsadm) for configs; workers only need read access."),
    _rule("OLS-126", "perms", "medium", "Private key stored inside a document root", "CWE-538", "T1552.004",
          "keyFile resolves under a vhost docRoot and may be downloadable.",
          "Move keys to $SERVER_ROOT/conf/cert or /etc/ssl/private (mode 600)."),
    _rule("OLS-127", "perms", "medium", "Configuration backups left readable", "CWE-530", "T1552.001",
          "Backups such as httpd_config.conf.bak / .conf0 / .orig / .old remain in conf directories and are readable by"
          " others.",
          "Delete stale backups or chmod 600."),
    _rule("OLS-128", "secrets", "medium", "Plaintext credential in configuration", "CWE-798", "T1552.001",
          "A password / secret value is embedded in a LiteSpeed config (realm, proxy, admin email credentials).",
          "Reference external secret files instead; rotate the exposed secret."),
    # ── Parser / inventory ──────────────────────────────────────
    _rule("OLS-140", "parser", "info", "Configuration inventory", "", "",
          "Summary of the parsed LiteSpeed configuration.", "—"),
    _rule("OLS-141", "parser", "info", "File could not be read", "", "",
          "I/O error reading a configuration file.", "Check path and permissions."),
    _rule("OLS-142", "parser", "info", "Internal check error", "", "",
          "A check raised an unexpected exception; the rest of the audit continued.",
          "Please report the evidence string."),
    _rule("OLS-143", "parser", "low", "Configuration syntax problem", "CWE-1284", "T1562",
          "Unbalanced braces or an unterminated heredoc were found; the server may ignore part of the file.",
          "Fix the syntax and validate in WebAdmin before restarting."),
    _rule("OLS-144", "parser", "info", "Referenced vhost config not found", "", "",
          "A virtualhost configFile does not exist in the audited tree; its settings were not audited.",
          "Point --root at the full tree or fix the configFile path."),
    _rule("OLS-150", "admin", "pass", "WebAdmin restricted to localhost", "", "",
          "The admin listener is bound to the loopback interface.", "—"),
    _rule("OLS-151", "tls", "pass", "Only TLS 1.2 / 1.3 enabled", "", "",
          "All secure listeners restrict sslProtocol to TLS 1.2+.", "—"),
    _rule("OLS-152", "security", "pass", "WAF / request filtering enabled", "", "",
          "mod_security or censorshipControl is active.", "—"),
    _rule("OLS-153", "exec", "pass", "Per-vhost suEXEC isolation", "", "",
          "Vhosts run PHP under their own user (setUIDMode 2 / dedicated extUser).", "—"),
])
