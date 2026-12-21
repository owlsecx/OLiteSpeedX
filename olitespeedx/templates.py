from __future__ import annotations

from typing import Dict, Tuple

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "httpd": ("httpd_config.conf", """# ── OLiteSpeedX hardened baseline — $SERVER_ROOT/conf/httpd_config.conf ──
# chown lsadm:nogroup conf/ ; chmod 750 conf/ ; chmod 640 *.conf
serverName                hardened
user                      nobody
group                     nogroup
showVersionNumber         0
enableCoreDump            0
debugLevel                0
autoIndex                 0
allowOverride             0
enableQuic                1
indexFiles                index.php, index.html
errorlog $SERVER_ROOT/logs/error.log {
  logLevel                WARN
  rollingSize             10M
  keepDays                30
  compressArchive         1
}
accesslog $SERVER_ROOT/logs/access.log {
  rollingSize             10M
  keepDays                30
  compressArchive         1
}
fileAccessControl {
  followSymbolLink        2
  checkSymbolLink         1
  requiredPermissionMask  000
  restrictedPermissionMask 3133
}
perClientConnLimit {
  staticReqPerSec         200
  dynReqPerSec            20
  softLimit               100
  hardLimit               150
  gracePeriod             15
  banPeriod               300
}
CGIRLimit {
  maxCGIInstances         20
  minUID                  11
  minGID                  10
  priority                0
  CPUSoftLimit            10
  CPUHardLimit            50
  memSoftLimit            1460M
  memHardLimit            1470M
  procSoftLimit           400
  procHardLimit           450
}
accessDenyDir {
  dir                     /
  dir                     /etc/*
  dir                     /dev/*
  dir                     conf/*
  dir                     admin/conf/*
}
tuning {
  maxReqBodySize          64M
  connTimeout             300
  keepAliveTimeout        5
}
module mod_security {
  ls_enabled              1
  modsecurity             on
  modsecurity_rules_file  $SERVER_ROOT/conf/owasp/rules.conf
}
module cache {
  ls_enabled              1
  param <<<END_param
storagePath $SERVER_ROOT/cachedata
respCookieCache 0
reqCookieCache 0
ignoreRespCacheCtrl 0
END_param
}
virtualhost site1 {
  vhRoot                  site1/
  configFile              $SERVER_ROOT/conf/vhosts/site1/vhconf.conf
  allowSymbolLink         2
  enableScript            1
  restrained              1
  setUIDMode              2
}
virtualhost site2 {
  vhRoot                  site2/
  configFile              $SERVER_ROOT/conf/vhosts/site2/vhconf.conf
  allowSymbolLink         2
  enableScript            1
  restrained              1
  setUIDMode              2
}
listener HTTP {
  address                 *:80
  secure                  0
  map                     site1 site1.example
  map                     site2 site2.example
}
listener HTTPS {
  address                 *:443
  secure                  1
  keyFile                 $SERVER_ROOT/conf/cert/site.key
  certFile                $SERVER_ROOT/conf/cert/fullchain.crt
  certChain               1
  sslProtocol             24
  ciphers                 ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256
  enableECDHE             1
  renegProtection         1
  enableStapling          1
  ocspRespMaxAge          86400
  enableSpdy              12
  map                     site1 site1.example
  map                     site2 site2.example
}
"""),
    "vhost": ("vhconf.conf", """# ── OLiteSpeedX hardened baseline — conf/vhosts/@SITE@/vhconf.conf ──
docRoot                   $VH_ROOT/html/
enableGzip                1
index {
  useServer               0
  indexFiles              index.php, index.html
  autoIndex               0
}
errorlog $VH_ROOT/logs/error.log {
  useServer               1
}
accesslog $VH_ROOT/logs/access.log {
  useServer               0
  rollingSize             10M
  keepDays                30
  compressArchive         1
}
extprocessor lsphp-@SITE@ {
  type                    lsapi
  address                 uds://tmp/lshttpd/@SITE@.sock
  maxConns                10
  path                    $SERVER_ROOT/lsphp83/bin/lsphp
  extUser                 @SITE@
  extGroup                @SITE@
  memSoftLimit            2047M
  memHardLimit            2047M
  procSoftLimit           400
  procHardLimit           500
}
scripthandler {
  add                     lsapi:lsphp-@SITE@ php
}
phpIniOverride <<<END_php
php_admin_flag display_errors off
php_admin_flag expose_php off
php_admin_flag allow_url_include off
php_admin_value open_basedir "$VH_ROOT:/tmp"
END_php
extraHeaders <<<END_extraHeaders
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
Header always set X-Content-Type-Options nosniff
Header always set X-Frame-Options SAMEORIGIN
Header always set Referrer-Policy strict-origin-when-cross-origin
END_extraHeaders
context /.litespeed_purge/ {
  location                $VH_ROOT/html/
  allowBrowse             0
  accessControl {
    allow                 127.0.0.1
  }
}
rewrite {
  enable                  1
  autoLoadHtaccess        0
  logLevel                0
  rules <<<END_rules
RewriteCond %{HTTPS} !on
RewriteRule (.*) https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
RewriteRule (^|/)\\. - [F]
END_rules
}
"""),
    "admin": ("admin_config.conf", """# ── OLiteSpeedX hardened baseline — $SERVER_ROOT/admin/conf/admin_config.conf ──
# reach the console via: ssh -L 7080:127.0.0.1:7080 host ; password via admin/misc/admpass.sh
enableCoreDump            0
sessionTimeout            1800
errorlog $SERVER_ROOT/admin/logs/error.log {
  useServer               0
  logLevel                INFO
  rollingSize             10M
  keepDays                30
}
accessControl {
  allow                   127.0.0.1
  deny                    ALL
}
listener adminListener {
  address                 127.0.0.1:7080
  secure                  1
  keyFile                 $SERVER_ROOT/admin/conf/admin.key
  certFile                $SERVER_ROOT/admin/conf/admin.crt
  sslProtocol             24
  ciphers                 ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256
}
"""),
}

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1].replace("@SITE@", "site1")
    return "\n".join(HARDENED_TEMPLATES[k][1].replace("@SITE@", "site1") for k in ("httpd", "vhost", "admin"))
