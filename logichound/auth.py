"""Session authentication for multi-role access-control comparison.

Supports an optional YAML `auth:` block with up to two named roles. Each role
is either:
  - static: cookies / headers / bearer token already known to the operator
  - form-login: POST (or other method) to a login URL once, keep the session cookie
  - oauth2_password: PortSwigger-style 2-step OAuth2 resource-owner password
    grant (GET login → POST username → POST /oauth2/token → POST /auth/session)

Resolved roles become UserSession objects that http_client.HttpClient already
understands. Credentials, cookies and tokens are NEVER logged; use redact().

After ANY successful login (form or oauth2), ALL cookies from the client jar
are copied into UserSession.cookies (ALB stickiness cookies included). The
named session_cookie must still be present.

Use ONLY against targets you are explicitly authorized to test. Every login
request still goes through the scope guard.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Union
from urllib.parse import urljoin, urlparse

from .config import Config, ConfigError, UserSession, _as_str_dict

MAX_ROLES = 2
REDACT_PLACEHOLDER = "***REDACTED***"

_CSRF_RE = re.compile(
    r'name=["\']csrf["\'][^>]*value=["\']([^"\']+)["\']'
    r'|value=["\']([^"\']+)["\'][^>]*name=["\']csrf["\']',
    re.IGNORECASE,
)
_DATA_ATTR_RE = re.compile(
    r'data-(token-endpoint|session-endpoint|client-id|scope)=["\']([^"\']*)["\']',
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Specs (parsed from YAML; no network yet)
# ---------------------------------------------------------------------------

@dataclass
class StaticAuthSpec:
    cookies: Dict[str, str] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    token: Optional[str] = None


@dataclass
class FormLoginSpec:
    """Form login OR oauth2_password login (login_type selects the flow)."""

    url: str
    method: str = "POST"
    fields: Dict[str, str] = field(default_factory=dict)
    session_cookie: str = "session"
    login_type: str = "form"  # "form" | "oauth2_password"
    # Optional oauth2 overrides (auto-detected from HTML data-* when omitted)
    token_url: Optional[str] = None
    session_url: Optional[str] = None
    client_id: Optional[str] = None
    scope: Optional[str] = None


@dataclass
class AuthRoleSpec:
    """One named role from the auth: block."""

    name: str
    static: Optional[StaticAuthSpec] = None
    form: Optional[FormLoginSpec] = None

    @property
    def kind(self) -> str:
        if self.form is not None:
            if self.form.login_type == "oauth2_password":
                return "oauth2"
            return "form"
        return "static"


@dataclass
class AuthConfig:
    """Optional top-level auth: configuration (max two roles)."""

    roles: List[AuthRoleSpec] = field(default_factory=list)

    def role_names(self) -> List[str]:
        return [r.name for r in self.roles]

    def secrets(self) -> Set[str]:
        """Collect every secret string that must never appear in logs/reports."""
        out: Set[str] = set()
        for role in self.roles:
            if role.static:
                out.update(v for v in role.static.cookies.values() if v)
                out.update(v for v in role.static.headers.values() if v)
                if role.static.token:
                    out.add(role.static.token)
            if role.form:
                out.update(v for v in role.form.fields.values() if v)
        # Drop empties / trivially short values that would over-redact
        return {s for s in out if s and len(s) >= 4}


def redact(text: str, secrets: Iterable[str]) -> str:
    """Replace every known secret substring with a placeholder."""
    if not text:
        return text
    result = text
    # Longest first so a longer token that contains a shorter one redacts cleanly.
    for secret in sorted({s for s in secrets if s}, key=len, reverse=True):
        if secret in result:
            result = result.replace(secret, REDACT_PLACEHOLDER)
    return result


# ---------------------------------------------------------------------------
# HTML helpers (oauth2 auto-detect)
# ---------------------------------------------------------------------------

def extract_csrf(html: str) -> Optional[str]:
    """Return the first csrf input value found in HTML, or None."""
    if not html:
        return None
    m = _CSRF_RE.search(html)
    if not m:
        return None
    return m.group(1) or m.group(2)


def extract_oauth2_data_attrs(html: str) -> Dict[str, str]:
    """Parse data-token-endpoint / data-session-endpoint / data-client-id / data-scope."""
    out: Dict[str, str] = {}
    if not html:
        return out
    for m in _DATA_ATTR_RE.finditer(html):
        key = m.group(1).lower()
        out[key] = m.group(2)
    return out


def _absolute_url(base: str, maybe_relative: str) -> str:
    return urljoin(base, maybe_relative)


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def parse_auth_block(raw: Any) -> Optional[AuthConfig]:
    """Parse an optional `auth:` mapping from the loaded YAML.

    Returns None when the block is absent. Raises ConfigError on bad shape.
    """
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ConfigError("config 'auth' must be a mapping.")

    roles_raw = raw.get("roles")
    if roles_raw is None:
        # Also accept a shorthand: auth: { admin: {...}, user: {...} }
        # where each key (other than 'roles') is a role name.
        roles_raw = [
            {"name": name, **(spec if isinstance(spec, dict) else {})}
            for name, spec in raw.items()
            if name != "roles"
        ]
        if not roles_raw:
            raise ConfigError(
                "config 'auth' needs a 'roles' list (or named role mappings)."
            )

    if not isinstance(roles_raw, list):
        raise ConfigError("config 'auth.roles' must be a list.")
    if not roles_raw:
        raise ConfigError("config 'auth.roles' must contain at least one role.")
    if len(roles_raw) > MAX_ROLES:
        raise ConfigError(
            f"config 'auth.roles' supports at most {MAX_ROLES} roles "
            f"(got {len(roles_raw)})."
        )

    roles: List[AuthRoleSpec] = []
    seen: Set[str] = set()
    for i, entry in enumerate(roles_raw):
        roles.append(_parse_role(entry, i, seen))
    return AuthConfig(roles=roles)


def _parse_role(entry: Any, index: int, seen: Set[str]) -> AuthRoleSpec:
    if not isinstance(entry, dict):
        raise ConfigError(f"auth.roles[{index}] must be a mapping.")
    name = str(entry.get("name", "")).strip()
    if not name:
        raise ConfigError(f"auth.roles[{index}] is missing a 'name'.")
    if name in seen:
        raise ConfigError(f"duplicate auth role name: {name!r}")
    seen.add(name)

    login = entry.get("login")
    if login is not None:
        form = _parse_form_login(login, name)
        return AuthRoleSpec(name=name, form=form)

    token = entry.get("token")
    static = StaticAuthSpec(
        cookies=_as_str_dict(entry.get("cookies"), f"auth.roles[{name}].cookies"),
        headers=_as_str_dict(entry.get("headers"), f"auth.roles[{name}].headers"),
        token=str(token) if token is not None else None,
    )
    return AuthRoleSpec(name=name, static=static)


def _parse_form_login(login: Any, role_name: str) -> FormLoginSpec:
    if not isinstance(login, dict):
        raise ConfigError(f"auth role {role_name!r}: 'login' must be a mapping.")
    url = str(login.get("url", "")).strip()
    if not url:
        raise ConfigError(f"auth role {role_name!r}: login.url is required.")
    method = str(login.get("method", "POST")).strip().upper() or "POST"
    fields = _as_str_dict(login.get("fields"), f"auth role {role_name!r} login.fields")
    if not fields:
        raise ConfigError(
            f"auth role {role_name!r}: login.fields must map form field names "
            "to values (e.g. username/password)."
        )
    session_cookie = str(login.get("session_cookie", "session")).strip() or "session"

    raw_type = str(login.get("type", "form")).strip().lower() or "form"
    if raw_type in ("oauth2", "oauth2_password", "password_grant"):
        login_type = "oauth2_password"
    elif raw_type == "form":
        login_type = "form"
    else:
        raise ConfigError(
            f"auth role {role_name!r}: login.type must be 'form' or "
            f"'oauth2_password' (got {raw_type!r})."
        )

    def _opt(key: str) -> Optional[str]:
        val = login.get(key)
        if val is None:
            return None
        s = str(val).strip()
        return s or None

    return FormLoginSpec(
        url=url,
        method=method,
        fields=fields,
        session_cookie=session_cookie,
        login_type=login_type,
        token_url=_opt("token_url"),
        session_url=_opt("session_url"),
        client_id=_opt("client_id"),
        scope=_opt("scope"),
    )


# ---------------------------------------------------------------------------
# Session store (materializes UserSessions; form/oauth2 login happens here)
# ---------------------------------------------------------------------------

class AuthError(Exception):
    """Raised when a form-login / oauth2-login cannot produce a usable session."""


def _all_client_cookies(httpx_client) -> Dict[str, str]:
    """Snapshot every cookie currently in an httpx client jar."""
    out: Dict[str, str] = {}
    cookies = getattr(httpx_client, "cookies", None)
    if cookies is None:
        return out
    jar = getattr(cookies, "jar", None)
    if jar is not None:
        for c in jar:
            out[str(c.name)] = str(c.value)
        return out
    try:
        for name, value in cookies.items():
            out[str(name)] = str(value)
    except Exception:
        pass
    return out


class AuthSessionStore:
    """Holds one UserSession per configured role, plus an unauthenticated one.

    Call establish() once (performs any form/oauth2-logins through a guarded
    client) before reading sessions. Static roles need no network.
    """

    def __init__(self, auth: AuthConfig, config: Config) -> None:
        self.auth = auth
        self.config = config
        self._sessions: Dict[str, UserSession] = {}
        self._established = False
        self._secrets = auth.secrets()

    @classmethod
    def from_config(cls, config: Config) -> Optional["AuthSessionStore"]:
        if config.auth is None:
            return None
        return cls(config.auth, config)

    def secrets(self) -> Set[str]:
        # Include any cookies captured after form/oauth2-login too.
        out = set(self._secrets)
        for sess in self._sessions.values():
            out.update(v for v in sess.cookies.values() if v and len(v) >= 4)
            if sess.token and len(sess.token) >= 4:
                out.add(sess.token)
        return out

    def redact(self, text: str) -> str:
        return redact(text, self.secrets())

    def establish(self, http_client=None) -> None:
        """Resolve every role into a UserSession.

        Form/oauth2-login roles need an HttpClient (or a duck-typed stand-in
        that exposes `form_login(...)` / `oauth2_password_login(...)`).
        """
        for role in self.auth.roles:
            if role.kind == "static":
                assert role.static is not None
                self._sessions[role.name] = UserSession(
                    name=role.name,
                    cookies=dict(role.static.cookies),
                    headers=dict(role.static.headers),
                    token=role.static.token,
                )
            elif role.kind == "oauth2":
                assert role.form is not None
                self._sessions[role.name] = self._oauth2_password_login(
                    role, http_client
                )
            else:
                assert role.form is not None
                self._sessions[role.name] = self._form_login(role, http_client)
        self._established = True

    # ----- cookie normalization -----

    def _track_cookie_secrets(self, cookies: Dict[str, str]) -> None:
        for v in cookies.values():
            if v and len(str(v)) >= 4:
                self._secrets.add(str(v))

    def _normalize_login_cookies(
        self,
        result: Union[str, Dict[str, str], None],
        session_cookie: str,
        role_name: str,
        flow: str,
    ) -> Dict[str, str]:
        """Accept a single cookie value OR a full cookie dict; require session."""
        if isinstance(result, dict):
            cookies = {str(k): str(v) for k, v in result.items() if v is not None}
        elif result:
            cookies = {session_cookie: str(result)}
        else:
            cookies = {}
        if not cookies.get(session_cookie):
            raise AuthError(
                f"{flow} for role {role_name!r}: no "
                f"{session_cookie!r} cookie returned."
            )
        self._track_cookie_secrets(cookies)
        return cookies

    # ----- classic form login -----

    def _form_login(self, role: AuthRoleSpec, http_client) -> UserSession:
        form = role.form
        assert form is not None

        if http_client is None:
            raise AuthError(
                f"form-login role {role.name!r} needs an HTTP client to log in."
            )

        # Prefer a dedicated form_login helper on the client (tests can mock it).
        if hasattr(http_client, "form_login"):
            result = http_client.form_login(
                method=form.method,
                url=form.url,
                fields=form.fields,
                session_cookie=form.session_cookie,
                role_name=role.name,
            )
            cookies = self._normalize_login_cookies(
                result, form.session_cookie, role.name, "form-login"
            )
            return UserSession(name=role.name, cookies=cookies)

        # Production path: use HttpClient internals with scope guard + rate limit.
        from . import guard
        from .http_client import HttpClient

        if not isinstance(http_client, HttpClient):
            raise AuthError(
                f"form-login for role {role.name!r}: unsupported client type "
                f"{type(http_client).__name__}."
            )

        guard.check_url(form.url, self.config.scope)
        # Isolate this login from any prior role's jar cookies.
        http_client._client.cookies.clear()
        http_client.limiter.wait()

        try:
            resp = http_client._client.request(
                form.method.upper(),
                form.url,
                data=form.fields,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
        except Exception as exc:
            raise AuthError(
                f"form-login for role {role.name!r} failed: "
                f"{type(exc).__name__}: {self.redact(str(exc))}"
            ) from exc

        cookies = _all_client_cookies(http_client._client)
        # Also fold in Set-Cookie from this response if jar missed any.
        try:
            for name, value in resp.cookies.items():
                cookies.setdefault(str(name), str(value))
        except Exception:
            pass

        if not cookies.get(form.session_cookie):
            raise AuthError(
                f"form-login for role {role.name!r}: response did not set "
                f"cookie {form.session_cookie!r} "
                f"(HTTP {resp.status_code})."
            )
        self._track_cookie_secrets(cookies)
        # Clear jar so later requests only use UserSession cookies.
        http_client._client.cookies.clear()
        return UserSession(name=role.name, cookies=cookies)

    # ----- oauth2 password grant (ginandjuice-style) -----

    def _oauth2_password_login(
        self, role: AuthRoleSpec, http_client
    ) -> UserSession:
        form = role.form
        assert form is not None

        if http_client is None:
            raise AuthError(
                f"oauth2-login role {role.name!r} needs an HTTP client to log in."
            )

        # Test mock path
        if hasattr(http_client, "oauth2_password_login"):
            result = http_client.oauth2_password_login(
                login_url=form.url,
                fields=dict(form.fields),
                session_cookie=form.session_cookie,
                token_url=form.token_url,
                session_url=form.session_url,
                client_id=form.client_id,
                scope=form.scope,
                role_name=role.name,
            )
            cookies = self._normalize_login_cookies(
                result, form.session_cookie, role.name, "oauth2-login"
            )
            return UserSession(name=role.name, cookies=cookies)

        from . import guard
        from .http_client import HttpClient

        if not isinstance(http_client, HttpClient):
            raise AuthError(
                f"oauth2-login for role {role.name!r}: unsupported client type "
                f"{type(http_client).__name__}."
            )

        return self._oauth2_password_login_live(role, form, http_client)

    def _oauth2_password_login_live(
        self,
        role: AuthRoleSpec,
        form: FormLoginSpec,
        http_client,
    ) -> UserSession:
        """Live 4-step OAuth2 password grant against an authorized target."""
        from . import guard

        username = form.fields.get("username") or form.fields.get("user")
        password = form.fields.get("password") or form.fields.get("pass")
        if not username or not password:
            raise AuthError(
                f"oauth2-login for role {role.name!r}: fields must include "
                f"'username' and 'password'."
            )

        client = http_client._client
        client.cookies.clear()

        def _guarded(url: str) -> str:
            guard.check_url(url, self.config.scope)
            return url

        def _wait() -> None:
            http_client.limiter.wait()

        try:
            # 1) GET login page → CSRF
            login_url = _guarded(form.url)
            _wait()
            r1 = client.get(login_url)
            csrf1 = form.fields.get("csrf") or extract_csrf(r1.text or "")
            if not csrf1:
                raise AuthError(
                    f"oauth2-login for role {role.name!r}: no CSRF token on "
                    f"login page (HTTP {r1.status_code})."
                )

            # 2) POST username → password page with data-* attrs
            _wait()
            r2 = client.request(
                "POST",
                login_url,
                data={"csrf": csrf1, "username": username},
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            html2 = r2.text or ""
            csrf2 = extract_csrf(html2) or csrf1
            attrs = extract_oauth2_data_attrs(html2)

            token_path = form.token_url or attrs.get("token-endpoint")
            session_path = form.session_url or attrs.get("session-endpoint")
            client_id = form.client_id or attrs.get("client-id")
            scope = form.scope if form.scope is not None else attrs.get("scope")

            if not token_path or not session_path or not client_id:
                raise AuthError(
                    f"oauth2-login for role {role.name!r}: missing token/session "
                    f"endpoint or client_id (set login.token_url / session_url / "
                    f"client_id, or ensure the password page exposes data-* attrs)."
                )

            token_url = _guarded(_absolute_url(login_url, token_path))
            session_url = _guarded(_absolute_url(login_url, session_path))

            # 3) POST /oauth2/token (password grant)
            token_body: Dict[str, str] = {
                "grant_type": "password",
                "client_id": client_id,
                "username": username,
                "password": password,
            }
            if scope:
                token_body["scope"] = scope
            _wait()
            r3 = client.request(
                "POST",
                token_url,
                data=token_body,
                headers={"Accept": "application/json"},
            )
            try:
                token_json = r3.json()
            except Exception:
                try:
                    token_json = json.loads(r3.text or "")
                except Exception as exc:
                    raise AuthError(
                        f"oauth2-login for role {role.name!r}: token endpoint "
                        f"returned non-JSON (HTTP {r3.status_code})."
                    ) from exc
            access_token = token_json.get("access_token") if isinstance(token_json, dict) else None
            token_type = (
                str(token_json.get("token_type", "")).lower()
                if isinstance(token_json, dict)
                else ""
            )
            if not access_token or token_type != "bearer":
                err = ""
                if isinstance(token_json, dict):
                    err = str(
                        token_json.get("error_description")
                        or token_json.get("error")
                        or ""
                    )
                raise AuthError(
                    f"oauth2-login for role {role.name!r}: token endpoint did not "
                    f"return a bearer access_token (HTTP {r3.status_code})"
                    + (f": {self.redact(err)}" if err else ".")
                )
            access_token = str(access_token)
            if len(access_token) >= 4:
                self._secrets.add(access_token)
            refresh = token_json.get("refresh_token") if isinstance(token_json, dict) else None
            if refresh and len(str(refresh)) >= 4:
                self._secrets.add(str(refresh))

            # 4) POST /auth/session with Bearer + csrf → sets session cookie
            _wait()
            r4 = client.request(
                "POST",
                session_url,
                data={"csrf": csrf2},
                headers={
                    "Accept": "application/json",
                    "Authorization": f"Bearer {access_token}",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            if r4.status_code >= 400:
                raise AuthError(
                    f"oauth2-login for role {role.name!r}: session endpoint "
                    f"failed (HTTP {r4.status_code})."
                )

            cookies = _all_client_cookies(client)
            try:
                for name, value in r4.cookies.items():
                    cookies.setdefault(str(name), str(value))
            except Exception:
                pass

            if not cookies.get(form.session_cookie):
                raise AuthError(
                    f"oauth2-login for role {role.name!r}: session endpoint did "
                    f"not set cookie {form.session_cookie!r} "
                    f"(HTTP {r4.status_code})."
                )
            self._track_cookie_secrets(cookies)
            client.cookies.clear()
            return UserSession(name=role.name, cookies=cookies)

        except AuthError:
            client.cookies.clear()
            raise
        except Exception as exc:
            client.cookies.clear()
            # Re-raise scope errors unchanged so callers see OutOfScopeError.
            from . import guard as _guard

            if isinstance(exc, _guard.OutOfScopeError):
                raise
            raise AuthError(
                f"oauth2-login for role {role.name!r} failed: "
                f"{type(exc).__name__}: {self.redact(str(exc))}"
            ) from exc

    def _require_established(self) -> None:
        if not self._established:
            raise AuthError(
                "AuthSessionStore.establish() must be called before reading sessions."
            )

    def session_for(self, role_name: str) -> UserSession:
        self._require_established()
        try:
            return self._sessions[role_name]
        except KeyError as exc:
            raise AuthError(f"unknown auth role: {role_name!r}") from exc

    def unauthenticated(self) -> UserSession:
        return UserSession(name="unauth")

    def owner_session(self) -> UserSession:
        """First configured role = the 'owner' / baseline identity."""
        self._require_established()
        return self._sessions[self.auth.roles[0].name]

    def other_sessions(self) -> List[UserSession]:
        """Every role after the first (role B, ...)."""
        self._require_established()
        return [self._sessions[r.name] for r in self.auth.roles[1:]]

    def all_role_sessions(self) -> List[UserSession]:
        self._require_established()
        return [self._sessions[r.name] for r in self.auth.roles]
