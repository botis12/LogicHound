#!/usr/bin/env python3
"""hexstrike_guard.py - scope brake in front of HexStrike (or any external tool).

This does NOT install, download, or run HexStrike. It is a pre-flight scope
check: it refuses to launch the wrapped command unless the target host is
inside LogicHound's scope allowlist (logichound/guard.py). There is
deliberately no bypass, exactly like the rest of LogicHound.

Put it in FRONT of any HexStrike invocation so a target can only ever be one
you are authorized to test (your own lab / in-scope program), never an
out-of-scope or third-party production host.

Examples
--------
Check only (exit 0 = in scope, exit 2 = OUT OF SCOPE, no command run):
    python3 hexstrike_guard.py --config config.yaml --target https://ginandjuice.shop/

Gate a real command ({target} is replaced with the validated target):
    python3 hexstrike_guard.py --config config.yaml \
        --target https://ginandjuice.shop/ \
        -- python3 hexstrike_server.py --target {target}

Scope without a config file:
    python3 hexstrike_guard.py --scope ginandjuice.shop \
        --target https://ginandjuice.shop/ -- <your-command> {target}
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys

# Make sure we can import the logichound package whether run from the repo
# root or elsewhere.
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from logichound.guard import OutOfScopeError, check_url  # noqa: E402


def _load_scope(config_path: str | None, scope_args: list[str]) -> list[str]:
    scope: list[str] = list(scope_args or [])
    if config_path:
        from logichound.config import load_config  # lazy: needs PyYAML
        cfg = load_config(config_path)
        scope.extend(cfg.scope)
    # de-dup, keep order
    seen: set[str] = set()
    out: list[str] = []
    for s in scope:
        s = str(s).strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _as_url(target: str) -> str:
    """Accept a bare host or a full URL; default to https:// for a bare host."""
    if "://" in target:
        return target
    return "https://" + target


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="hexstrike_guard.py",
        description="Scope brake: only launch the wrapped command for in-scope targets.",
    )
    p.add_argument("--config", help="LogicHound YAML config whose scope: list is the allowlist")
    p.add_argument("--scope", action="append", default=[],
                   help="Allowlist host (repeatable). Combined with --config scope.")
    p.add_argument("--target", required=True,
                   help="Target host or URL to validate before running the command.")
    p.add_argument("cmd", nargs=argparse.REMAINDER,
                   help="After --, the command to run if the target is in scope. "
                        "Use {target} where the validated target should go.")
    args = p.parse_args(argv)

    scope = _load_scope(args.config, args.scope)
    if not scope:
        print("REFUSED: empty allowlist. Pass --config and/or --scope.", file=sys.stderr)
        return 2

    url = _as_url(args.target)
    try:
        host = check_url(url, scope)
    except OutOfScopeError as e:
        print(f"REFUSED (out of scope): {e}", file=sys.stderr)
        return 2

    print(f"OK: {host} is in scope (allowlist={scope}).", file=sys.stderr)

    cmd = args.cmd
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        # check-only mode
        return 0

    # Substitute {target} with the validated target (keep the user's scheme/url).
    cmd = [c.replace("{target}", args.target) for c in cmd]
    print(f"RUNNING: {' '.join(cmd)}", file=sys.stderr)
    return subprocess.call(cmd)


if __name__ == "__main__":
    raise SystemExit(main())
