"""Plain-English helpers behind the desktop app's "Logged-in users" section.

No widgets here, so everything is unit-testable without a display.

What it does
------------
* Finds saved session files next to the app (``sessions_full.json``,
  ``sessions.json``) and lists the user names inside, **never the secret values**.
* Reads several shapes so nobody has to edit them:
    - named map, cookie value:   ``{"carlos": "abc123", "wiener": "def456"}``
    - named map, cookie jar:     ``{"carlos": {"session": "abc", "AWSALB": "x"}}``
    - named map, structured:     ``{"carlos": {"cookies": {...}, "headers": {...}, "token": "..."}}``
    - single session object / list of them (the ``--session-a`` file format)
    - line-based file (``Cookie: ...``, ``Bearer ...``)
* Turns text pasted into the app (a cookie string, a lone cookie value, a Bearer
  token, or ``Header-Name: value``) into a session.
* Writes the chosen A / B sessions to short-lived private temp files (mode 0600)
  that are handed to the CLI by *path* (same mechanism as ``--session-a/-b``) and
  deleted when the run ends. Secret values never go on the command line.

Safety: refuses any file under a ``secrets/`` folder (shared with
``sessions.py``), never logs or returns secret values in messages.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple

from .config import UserSession
from .sessions import (SessionError, _parse_lines,
                       _refuse_secrets_path, _split_cookie_string)

# Preferred first: the full cookie jar is closer to a real browser login.
SESSION_FILE_NAMES = ("sessions_full.json", "sessions.json")
DEFAULT_COOKIE_NAME = "session"
_STRUCT_KEYS = {"cookies", "headers", "token", "name"}
_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
NO_USER = "(none)"


# ------------------------------------------------------------ small helpers

def clean_name(name: str, default: str) -> str:
    """Role names end up in reports/CLI flags: keep them short and plain."""
    out = _NAME_RE.sub("_", (name or "").strip()).strip("_.-")[:32]
    return out or default


def session_from_value(name: str, value, cookie_name: str = DEFAULT_COOKIE_NAME
                       ) -> UserSession:
    """Build a session from one value of a named map (string or object)."""
    if isinstance(value, str):
        return parse_pasted(value, name, cookie_name)
    if isinstance(value, dict):
        if value.keys() & {"cookies", "headers", "token"}:
            return _structured(value, name)
        # flat {cookie_name: value} jar (sessions_full.json style)
        cookies = {str(k): str(v) for k, v in value.items() if v is not None}
        if not cookies:
            raise SessionError(f"user {name!r} has no cookies")
        return UserSession(name=name, cookies=cookies)
    raise SessionError(f"user {name!r} has an unsupported value")


def _structured(obj: dict, name: str) -> UserSession:
    cookies = obj.get("cookies") or {}
    if isinstance(cookies, str):
        cookies = _split_cookie_string(cookies)
    headers = obj.get("headers") or {}
    token = obj.get("token")
    sess = UserSession(
        name=name,
        cookies={str(k): str(v) for k, v in dict(cookies).items()},
        headers={str(k): str(v) for k, v in dict(headers).items()},
        token=str(token) if token else None)
    if not (sess.cookies or sess.headers or sess.token):
        raise SessionError(f"user {name!r} has no cookies, headers or token")
    return sess


# ------------------------------------------------------------ pasted text

def parse_pasted(text: str, name: str, cookie_name: str = DEFAULT_COOKIE_NAME
                 ) -> UserSession:
    """Interpret what a person pastes into the app.

    Accepted: a cookie string (``a=1; b=2``), a lone cookie value (stored as the
    ``session`` cookie), ``Bearer <token>``, or ``Header-Name: value`` lines
    (a ``Cookie:`` line is fine too). Raises SessionError with an English message.
    """
    raw = (text or "").strip()
    if not raw:
        raise SessionError("Nothing was entered.")
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()
             and not ln.strip().startswith("#")]
    if not lines:
        raise SessionError("Nothing was entered.")
    if len(lines) == 1:
        line = lines[0]
        low = line.lower()
        if low.startswith("cookie:") or low.startswith("bearer ") or ":" in line.split("=", 1)[0]:
            pass                                    # explicit form -> line parser
        elif "=" in line:
            if not _split_cookie_string(line):
                raise SessionError("That does not look like a cookie.")
            return UserSession(name=name, cookies=_split_cookie_string(line))
        else:                                       # bare value
            if re.search(r"\s", line):
                raise SessionError("A cookie value can't contain spaces. Paste the "
                                   "full cookie string (name=value; ...) instead.")
            if line.count(".") == 2 and line.startswith("eyJ"):    # looks like a JWT
                return UserSession(name=name, token=line)
            return UserSession(name=name, cookies={cookie_name or DEFAULT_COOKIE_NAME: line})
    sess = _parse_lines("\n".join(lines), name)
    for hn in sess.headers:
        if not _HEADER_NAME_RE.match(hn):
            raise SessionError("A header name has odd characters. Use the form "
                               "Header-Name: value.")
    return sess


# ------------------------------------------------------------ saved files

def discover_session_files(dirs: Iterable[str]) -> List[str]:
    """Existing sessions files in the given folders (deduped, preferred first)."""
    found: List[str] = []
    seen = set()
    for d in dirs:
        for fname in SESSION_FILE_NAMES:
            p = os.path.join(d, fname)
            try:
                _refuse_secrets_path(p)
            except SessionError:
                continue
            key = os.path.normcase(os.path.realpath(p))
            if key in seen or not os.path.isfile(p):
                continue
            seen.add(key)
            found.append(p)
    return found


def load_named_sessions(path: str, cookie_name: str = DEFAULT_COOKIE_NAME
                        ) -> Dict[str, UserSession]:
    """All users in a sessions file, by name (insertion order kept)."""
    if not path:
        raise SessionError("No sessions file chosen.")
    _refuse_secrets_path(path)
    if not os.path.isfile(path):
        raise SessionError("That sessions file was not found.")
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            text = fh.read()
    except OSError:
        raise SessionError("That sessions file could not be read.") from None
    stripped = text.lstrip()
    out: Dict[str, UserSession] = {}
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            data = json.loads(text)
        except ValueError:
            raise SessionError("That sessions file is not valid JSON.") from None
        if isinstance(data, list):
            for i, item in enumerate(data):
                if not isinstance(item, dict):
                    raise SessionError("Each entry in the sessions file must be an object.")
                nm = clean_name(str(item.get("name") or ""), f"user{i + 1}")
                out[nm] = _structured(item, nm)
        elif isinstance(data, dict):
            if data.keys() & {"cookies", "headers", "token"}:      # one session
                nm = clean_name(str(data.get("name") or ""), "userA")
                out[nm] = _structured(data, nm)
            else:
                for k, v in data.items():
                    nm = clean_name(str(k), "user")
                    out[nm] = session_from_value(nm, v, cookie_name)
        else:
            raise SessionError("The sessions file must contain an object.")
    else:
        sess = _parse_lines(text, "userA")
        out[sess.name] = sess
    if not out:
        raise SessionError("The sessions file has no users in it.")
    return out


# ------------------------------------------------------------ choosing A / B

@dataclass
class SlotInput:
    """What the window knows about one slot (A or B)."""
    pick: str = NO_USER          # a name from the loaded file, or NO_USER
    manual_text: str = ""        # pasted cookie/token/header; wins over ``pick``
    manual_name: str = ""        # display name for the pasted one


@dataclass
class SessionPlan:
    a: Optional[UserSession] = None
    b: Optional[UserSession] = None

    @property
    def count(self) -> int:
        return (self.a is not None) + (self.b is not None)

    def summary(self) -> str:
        if self.a and self.b:
            return (f"A-vs-B checks ON: {self.a.name} (baseline) vs {self.b.name}. "
                    "Role and access tests will compare the two users.")
        if self.a:
            return (f"One logged-in user ({self.a.name}). Add User B to compare "
                    "two users.")
        return "No logged-in users: only anonymous checks will run."


def _fingerprint(s: UserSession) -> Tuple:
    return (tuple(sorted(s.cookies.items())), tuple(sorted(s.headers.items())), s.token)


def _resolve(slot: SlotInput, label: str, default_name: str,
             loaded: Dict[str, UserSession], cookie_name: str) -> Optional[UserSession]:
    if (slot.manual_text or "").strip():
        nm = clean_name(slot.manual_name, default_name)
        try:
            return parse_pasted(slot.manual_text, nm, cookie_name)
        except SessionError as exc:
            raise SessionError(f"User {label}: {exc}") from None
    if slot.pick and slot.pick != NO_USER:
        if slot.pick not in loaded:
            raise SessionError(f"User {label}: {slot.pick!r} is not in the sessions file.")
        return loaded[slot.pick]
    return None


def build_plan(slot_a: SlotInput, slot_b: SlotInput,
               loaded: Optional[Dict[str, UserSession]] = None,
               cookie_name: str = DEFAULT_COOKIE_NAME) -> SessionPlan:
    """Validate the two slots. Raises SessionError (English) on a bad setup."""
    loaded = loaded or {}
    a = _resolve(slot_a, "A", "userA", loaded, cookie_name)
    b = _resolve(slot_b, "B", "userB", loaded, cookie_name)
    if b and not a:
        raise SessionError("Choose User A first. A is the baseline that B is "
                           "compared against.")
    if a and b:
        if a.name == b.name:
            b = UserSession(name=f"{b.name}_B", cookies=b.cookies,
                            headers=b.headers, token=b.token)
        if _fingerprint(a) == _fingerprint(b):
            raise SessionError("User A and User B have the same login, so comparing "
                               "them would find nothing. Pick two different users.")
    return SessionPlan(a, b)


# ------------------------------------------------------------ temp files for the CLI

def session_to_json(s: UserSession) -> str:
    obj: Dict[str, object] = {"name": s.name}
    if s.cookies:
        obj["cookies"] = s.cookies
    if s.headers:
        obj["headers"] = s.headers
    if s.token:
        obj["token"] = s.token
    return json.dumps(obj)


def run_session_paths(base_dir: str) -> Dict[str, str]:
    return {"a": os.path.join(base_dir, "run_session_a.json"),
            "b": os.path.join(base_dir, "run_session_b.json")}


def write_run_sessions(plan: SessionPlan, base_dir: str) -> Dict[str, str]:
    """Write the plan's sessions as private files. Returns {"a": path, "b": path}
    for the slots in use. Raises SessionError for a ``secrets/`` location."""
    _refuse_secrets_path(base_dir)
    os.makedirs(base_dir, exist_ok=True)
    paths = run_session_paths(base_dir)
    used: Dict[str, str] = {}
    for key, sess in (("a", plan.a), ("b", plan.b)):
        if sess is None:
            continue
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        fd = os.open(paths[key], flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(session_to_json(sess))
        try:
            os.chmod(paths[key], 0o600)
        except OSError:
            pass
        used[key] = paths[key]
    return used


def cleanup_run_sessions(base_dir: str) -> None:
    for p in run_session_paths(base_dir).values():
        try:
            os.remove(p)
        except OSError:
            pass
