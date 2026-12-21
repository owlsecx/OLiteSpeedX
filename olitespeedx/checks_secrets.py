from __future__ import annotations

import re

from .context import is_reference, mask_secret
from .finding import _SECRET_KEY_RE
from .helpers import F, Findings
from .lsconf_model import Install

def check_secrets(inst: Install) -> Findings:
    ff: Findings = []
    for n in inst.all_nodes():
        if n.block or n.lname in ("env", "rules", "extraheaders", "phpinioverride", "param", "add", "map",
                                  "allow", "deny", "dir"):
            continue
        if _SECRET_KEY_RE.search(n.name) and n.value and not is_reference(n.value) and \
                not re.search(r"(file|path|location|db|mask|timeout)$", n.lname):
            ff.append(F("OLS-128", n, n.name + " " + mask_secret(n.value)))
    return ff
