<h1 align="center">🦉 OLiteSpeedX</h1>

<p align="center"><b>OpenLiteSpeed / LiteSpeed Configuration Auditor</b><br/>
Listeners · TLS · WebAdmin · Security · PHP/LSAPI · suEXEC · LSCache · rewrite · perms · CWE · ATT&CK · SARIF</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OWeb-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OWeb"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY.** Audit server configurations only on hosts you own
> or are permitted to assess. OLiteSpeedX is read-only: it never runs commands,
> never opens a network connection and never modifies the audited files.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OLiteSpeedX audits **OpenLiteSpeed / LiteSpeed** configuration **off disk**. A
stdlib parser reads the LiteSpeed block format — directives, `name [label] { }`
blocks and `<<<heredoc>>>` bodies — and builds **listeners**, **vhosts** and the
**WebAdmin** console into an install model, auto-discovered under a server root
(`/usr/local/lsws`) or an offline filesystem image with chroot-style path
rebasing. A catalogue of rules then covers **TLS** (`sslProtocol` bitmask, weak
ciphers, HSTS), the **WebAdmin** console, the **security section** / access
control, **PHP / LSAPI** limits, **suEXEC** isolation, information
**disclosure**, **logging**, **.htaccess / rewrite** rules, **LSCache** and file
**ownership / permissions**. Findings map to **CWE** and **MITRE ATT&CK** with
severity, **file:line** evidence and remediation, carry a score and grade, and
export to TXT, Markdown, JSON, CSV and SARIF with CI gating.

## 💭 Why I built this

OpenLiteSpeed's config is its own world — a brace-block format with heredoc
bodies spread across `httpd_config.conf`, per-vhost `vhconf.conf` and
`admin_config.conf`. The dangerous settings hide in plain sight: `sslProtocol`
left as a permissive bitmask, a WebAdmin console on `*:7080` with the stock
password, an `extprocessor` with no `memHardLimit`, `showVersionNumber 1`, a
world-readable key file. I wanted one offline tool that parses LiteSpeed the way
the server does, knows the full hardening checklist, maps each gap to CWE/ATT&CK
with the exact file and line, and emits SARIF for CI — without ever touching a
running server.

## ✨ Features

- **Parser** — the LiteSpeed block format: directives, `name [label] { }` blocks and `<<<heredoc>>>` bodies
- **Model** — listeners / TLS, vhosts, WebAdmin console, extprocessors, contexts, rewrite, cache
- **Discovery** — audit a server root, or discover & resolve configs under an offline filesystem image
- **Rules** — TLS, WebAdmin, security section, PHP/LSAPI, suEXEC, disclosure, logging, rewrite, LSCache, perms
- **Mapping** — CWE + MITRE ATT&CK, severity, file:line evidence, remediation, secret masking
- **Score & grade**, CI gating (`--min-severity` / `--fail-on`), `--demo` self-test, hardened `--template`
- Export: **TXT · Markdown · JSON · CSV · SARIF**
- Interactive menu TUI and a full non-interactive CLI

## 📥 Install

```bash
git clone https://github.com/owlsecx/OLiteSpeedX.git
cd OLiteSpeedX
pip install .          # installs the `OLiteSpeedX` command
# or: python3 -m olitespeedx
```

## 🚀 Usage

```bash
OLiteSpeedX                                            # interactive menu
OLiteSpeedX --conf /usr/local/lsws                     # audit a server root (or httpd_config.conf)
OLiteSpeedX --root /mnt/image                          # discover & audit an offline filesystem tree
OLiteSpeedX --scan                                     # audit known LiteSpeed paths on this host
OLiteSpeedX --conf /usr/local/lsws --md -o report.md
OLiteSpeedX --root /mnt/img --sarif -o olsx.sarif --min-severity medium --fail-on high
OLiteSpeedX --list-rules | --explain OLS-001 | --template all | --demo
```

Exit codes: `0` ok · `1` error · `2` `--fail-on` threshold reached · `3` demo self-test failed.

## 🗂️ Project layout

A Python package (`olitespeedx/`): `colours`, `ui_primitives`, `constants`,
`config_store`, `finding_model`, `rule_registry`, `finding`, `context`,
`lsconf_model`, `helpers`, the check modules (`checks_tls`, `checks_admin`,
`checks_security`, `checks_exec`, `checks_disclosure`, `checks_logging`,
`checks_rewrite`, `checks_cache`, `checks_perms`, `checks_secrets`,
`checks_syntax`), `audit_engine`, `scoring`, `orchestrate`, `rendering`,
`exports`, `demo`, `templates`, `explain`, `interactive`, `cli` and
`entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OLiteSpeedX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
