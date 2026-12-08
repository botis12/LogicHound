"""Configuration loading for logichound.

Loads a YAML config describing:
  - scope: allowlist of hostnames that may be contacted
  - users: N named sessions (cookies / headers / token)  [legacy / default]
  - auth: optional multi-role block (static headers OR form-login) for 2-user IDOR
  - rate_limit: requests per second (float)
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, TYPE_CHECKING

try:
    import yaml
except ImportError as exc:  # pragma: no cover - import guard
    raise SystemExit(
        "PyYAML is required. Install it with: pip install pyyaml"
    ) from exc

if TYPE_CHECKING:
    from .auth import AuthConfig


class ConfigError(Exception):
    """Raised when the config file is missing or malformed."""


@dataclass
class UserSession:
    """A single authenticated (or unauthenticated) identity used for replay."""

    name: str
    cookies: Dict[str, str] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    token: Optional[str] = None

    def effective_headers(self) -> Dict[str, str]:
        """Headers for this user, including a Bearer token if one is set."""
        hdrs = dict(self.headers)
        if self.token:
            hdrs.setdefault("Authorization", f"Bearer {self.token}")
        return hdrs


@dataclass
class Config:
    scope: List[str] = field(default_factory=list)
    users: List[UserSession] = field(default_factory=list)
    rate_limit: float = 2.0  # requests per second
    timeout: float = 15.0
    verify_tls: bool = True
    auth: Optional["AuthConfig"] = None
    recon: Dict[str, Any] = field(default_factory=dict)  # optional recon: block
    ecosystem: Dict[str, Any] = field(default_factory=dict)  # optional ecosystem: block

    def user_by_name(self, name: str) -> Optional[UserSession]:
        for u in self.users:
            if u.name == name:
                return u
        return None


def _as_str_dict(value: Any, where: str) -> Dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{where} must be a mapping, got {type(value).__name__}")
    return {str(k): str(v) for k, v in value.items()}


# Intentionally-vulnerable public labs that may be scanned WITHOUT a config
# file (``--ecosystem LAB --i-am-authorized``). Anything else needs --config.
# Meta / Microsoft / any real bounty target is deliberately NOT here.
LAB_HOSTS = ("ginandjuice.shop", "testfire.net", "demo.testfire.net",
             "testphp.vulnweb.com", "testasp.vulnweb.com")


def lab_config(target: str) -> Optional[Config]:
    """Implicit config for a known authorized lab host, else None.

    Scope is exactly the lab host; a single unauthenticated baseline identity.
    """
    from urllib.parse import urlsplit
    t = (target or "").strip()
    host = (urlsplit(t if "://" in t else "https://" + t).hostname or "").lower()
    if host in LAB_HOSTS:
        return Config(scope=[host], users=[UserSession(name="baseline")])
    return None


def load_config(path: str) -> Config:
    """Load and validate a YAML config file into a Config object."""
    if not os.path.isfile(path):
        raise ConfigError(f"Config file not found: {path}")

    with open(path, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}

    if not isinstance(raw, dict):
        raise ConfigError("Top level of config must be a mapping.")

    scope_raw = raw.get("scope", [])
    if not isinstance(scope_raw, list) or not scope_raw:
        raise ConfigError(
            "config 'scope' must be a non-empty list of allowed hostnames."
        )
    scope = [str(h).strip().lower() for h in scope_raw if str(h).strip()]
    if not scope:
        raise ConfigError("config 'scope' resolved to an empty allowlist.")

    # Optional auth: block (preferred for 2-role IDOR). When present, users: may
    # be omitted; AuthSessionStore will materialize the sessions at run time.
    auth_cfg = None
    if "auth" in raw and raw.get("auth") is not None:
        from .auth import parse_auth_block
        auth_cfg = parse_auth_block(raw.get("auth"))

    users_raw = raw.get("users", [])
    # accounts: is a documented alias for multi-account IDOR sessions (same shape
    # as users:). Prefer accounts when users is empty so either key works.
    accounts_raw = raw.get("accounts")
    if (not users_raw) and accounts_raw is not None:
        users_raw = accounts_raw
    if auth_cfg is None:
        if not isinstance(users_raw, list) or not users_raw:
            raise ConfigError(
                "config 'users' (or 'accounts') must be a non-empty list of "
                "user sessions (or provide an 'auth:' block instead)."
            )
    elif users_raw and not isinstance(users_raw, list):
        raise ConfigError("config 'users' must be a list when provided.")

    users: List[UserSession] = []
    seen_names = set()
    if isinstance(users_raw, list):
        for i, u in enumerate(users_raw):
            if not isinstance(u, dict):
                raise ConfigError(f"users[{i}] must be a mapping.")
            name = str(u.get("name", "")).strip()
            if not name:
                raise ConfigError(f"users[{i}] is missing a 'name'.")
            if name in seen_names:
                raise ConfigError(f"duplicate user name: {name!r}")
            seen_names.add(name)
            token = u.get("token")
            users.append(
                UserSession(
                    name=name,
                    cookies=_as_str_dict(u.get("cookies"), f"users[{i}].cookies"),
                    headers=_as_str_dict(u.get("headers"), f"users[{i}].headers"),
                    token=str(token) if token is not None else None,
                )
            )

    # When only auth: is given, seed a placeholder users list from role names so
    # dry-run / CLI summary still have something sensible before establish().
    if auth_cfg is not None and not users:
        users = [UserSession(name=r.name) for r in auth_cfg.roles]

    try:
        rate_limit = float(raw.get("rate_limit", 2.0))
    except (TypeError, ValueError):
        raise ConfigError("config 'rate_limit' must be a number (requests/second).")
    if rate_limit <= 0:
        raise ConfigError("config 'rate_limit' must be > 0.")

    try:
        timeout = float(raw.get("timeout", 15.0))
    except (TypeError, ValueError):
        raise ConfigError("config 'timeout' must be a number (seconds).")

    verify_tls = bool(raw.get("verify_tls", True))

    recon_cfg = raw.get("recon") or {}
    if not isinstance(recon_cfg, dict):
        raise ConfigError("config 'recon' must be a mapping.")

    eco_cfg = raw.get("ecosystem") or {}
    if not isinstance(eco_cfg, dict):
        raise ConfigError("config 'ecosystem' must be a mapping.")

    return Config(
        scope=scope,
        users=users,
        rate_limit=rate_limit,
        timeout=timeout,
        verify_tls=verify_tls,
        auth=auth_cfg,
        recon=recon_cfg,
        ecosystem=eco_cfg,
    )
