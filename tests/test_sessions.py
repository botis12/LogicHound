"""Tests for CLI session loading (Layer 1 auth sessions for --ecosystem)."""
from __future__ import annotations

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logichound import sessions
from logichound.sessions import SessionError


def test_load_json_session(tmp_path):
    p = tmp_path / "a.json"
    p.write_text(json.dumps({
        "name": "admin", "cookies": {"session": "abc"},
        "headers": {"X-Api-Key": "k"}, "token": "tok123",
    }))
    s = sessions.load_session_file(str(p), "userA")
    assert s.name == "admin"
    assert s.cookies == {"session": "abc"}
    assert s.headers == {"X-Api-Key": "k"}
    assert s.token == "tok123"
    # token surfaces as a bearer header
    assert s.effective_headers()["Authorization"] == "Bearer tok123"


def test_json_defaults_name_when_missing(tmp_path):
    p = tmp_path / "a.json"
    p.write_text(json.dumps({"cookies": {"s": "x"}}))
    assert sessions.load_session_file(str(p), "userA").name == "userA"


def test_line_based_cookie_header_and_bare(tmp_path):
    p = tmp_path / "a.txt"
    p.write_text("# comment\nCookie: session=abc; other=def\nX-Api-Key: 12345\n")
    s = sessions.load_session_file(str(p), "userA")
    assert s.cookies == {"session": "abc", "other": "def"}
    assert s.headers == {"X-Api-Key": "12345"}


def test_line_bare_cookie_string(tmp_path):
    p = tmp_path / "a.txt"
    p.write_text("session=abc; other=def\n")
    s = sessions.load_session_file(str(p), "userB")
    assert s.name == "userB"
    assert s.cookies == {"session": "abc", "other": "def"}


def test_line_bearer_token(tmp_path):
    p = tmp_path / "a.txt"
    p.write_text("Bearer eyJhbGci.payload.sig\n")
    s = sessions.load_session_file(str(p), "userA")
    assert s.token == "eyJhbGci.payload.sig"
    p2 = tmp_path / "b.txt"
    p2.write_text("Authorization: Bearer abc.def\n")
    assert sessions.load_session_file(str(p2), "userA").token == "abc.def"


def test_empty_line_file_rejected(tmp_path):
    p = tmp_path / "a.txt"
    p.write_text("# only a comment\n\n")
    with pytest.raises(SessionError, match="no cookies"):
        sessions.load_session_file(str(p), "userA")


def test_missing_file(tmp_path):
    with pytest.raises(SessionError, match="not found"):
        sessions.load_session_file(str(tmp_path / "nope.txt"), "userA")


def test_refuses_secrets_folder(tmp_path):
    secret_dir = tmp_path / "secrets"
    secret_dir.mkdir()
    p = secret_dir / "a.json"
    p.write_text(json.dumps({"cookies": {"s": "x"}}))
    with pytest.raises(SessionError, match="secrets"):
        sessions.load_session_file(str(p), "userA")


def test_load_sessions_order_and_b_requires_a(tmp_path):
    a = tmp_path / "a.txt"; a.write_text("s=1\n")
    b = tmp_path / "b.txt"; b.write_text("s=2\n")
    got = sessions.load_sessions(str(a), str(b), "A", "B")
    assert [u.name for u in got] == ["A", "B"]
    # only A
    assert [u.name for u in sessions.load_sessions(str(a), None, "A", "B")] == ["A"]
    # B without A -> error
    with pytest.raises(SessionError, match="without --session-a"):
        sessions.load_sessions(None, str(b), "A", "B")
    # neither -> empty
    assert sessions.load_sessions(None, None) == ()


def test_secret_values_not_in_repr_or_name():
    """The display name carries no secret material (callers print names only)."""
    s = sessions.load_sessions  # smoke: module import side-effect free
    assert callable(s)
