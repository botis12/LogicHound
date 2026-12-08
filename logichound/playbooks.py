"""Per-program playbooks: plain Markdown notes the AI summary can read.

Files live in ``<playbooks_dir>/*.md`` (default ``<project>/playbooks``). Optional
front-matter line ``hosts: a.com, b.com`` links a playbook to scope hosts. Pick
one with ``--program NAME`` (file stem) or let host-matching choose; the
``generic-web`` playbook is always the fallback. Content is redacted and capped
before it reaches a model. Dirs under ``secrets/`` are refused.
"""
from __future__ import annotations

import os
import re
from typing import List, Optional, Tuple

from .memory import refuse_secrets_path

DEFAULT_PLAYBOOKS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "playbooks")
FALLBACK = "generic-web"
MAX_CHARS = 3000
_HOSTS_RE = re.compile(r"^hosts:\s*(.+)$", re.IGNORECASE | re.MULTILINE)


def _hosts(text: str) -> List[str]:
    m = _HOSTS_RE.search(text)
    return [h.strip().lower() for h in m.group(1).split(",") if h.strip()] if m else []


def list_playbooks(directory: Optional[str] = None) -> List[str]:
    d = directory or DEFAULT_PLAYBOOKS_DIR
    refuse_secrets_path(d)
    if not os.path.isdir(d):
        return []
    return sorted(f[:-3] for f in os.listdir(d) if f.endswith(".md"))


def select_playbook(scope: List[str], program: Optional[str] = None,
                    directory: Optional[str] = None) -> Tuple[str, str]:
    """Return (name, text) or ("", "") when nothing is available."""
    d = directory or DEFAULT_PLAYBOOKS_DIR
    refuse_secrets_path(d)
    names = list_playbooks(d)
    chosen = ""
    if program:
        p = re.sub(r"[^a-z0-9_.-]", "", program.lower())
        if p in names:
            chosen = p
    if not chosen:
        for n in names:
            with open(os.path.join(d, n + ".md"), encoding="utf-8", errors="replace") as fh:
                hs = _hosts(fh.read())
            if any(s.lower() == h or s.lower().endswith("." + h)
                   for s in scope for h in hs):
                chosen = n
                break
    if not chosen and FALLBACK in names:
        chosen = FALLBACK
    if not chosen:
        return "", ""
    from .triage import redact_text
    with open(os.path.join(d, chosen + ".md"), encoding="utf-8", errors="replace") as fh:
        return chosen, redact_text(fh.read(), MAX_CHARS)
