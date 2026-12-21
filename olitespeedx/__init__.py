# OLiteSpeedX — OpenLiteSpeed / LiteSpeed Configuration Auditor
# Audits OpenLiteSpeed / LiteSpeed configuration off disk (read-only): a
# stdlib parser reads the LiteSpeed block format (directives, name [label] { }
# blocks and <<<heredoc>>> bodies), builds listeners / vhosts / admin into an
# install model auto-discovered under a server root or offline filesystem
# image, then rules covering TLS, WebAdmin, the security section, PHP / LSAPI,
# suEXEC, information disclosure, logging, .htaccess / rewrite, LSCache and
# file ownership / permissions. Findings map to CWE + MITRE ATT&CK with
# file:line evidence, a score and grade, and TXT / MD / JSON / CSV / SARIF
# export. Standard library only.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
