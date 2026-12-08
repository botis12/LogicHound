"""Tests for the desktop app's Session A/B helpers (no display, no network)."""
from __future__ import annotations

import json
import os
import stat
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logichound import cli, gui, session_ui
from logichound.config import UserSession
from logichound.sessions import SessionError, load_session_file
from logichound.session_ui import NO_USER, SlotInput


def _write(tmp_path, name, obj):
    p = tmp_path / name
    p.write_text(obj if isinstance(obj, str) else json.dumps(obj), encoding="utf-8")
    return str(p)


# ----------------------------------------------------------- saved files

def test_named_map_bare_values_become_session_cookie(tmp_path):
    p = _write(tmp_path, "sessions.json", {"carlos": "c" * 32, "wiener": "w" * 32})
    got = session_ui.load_named_sessions(p)
    assert list(got) == ["carlos", "wiener"]
    assert got["carlos"].cookies == {"session": "c" * 32}
    got = session_ui.load_named_sessions(p, cookie_name="sid")
    assert got["wiener"].cookies == {"sid": "w" * 32}


def test_named_map_cookie_jar_and_structured_and_strings(tmp_path):
    p = _write(tmp_path, "sessions_full.json", {
        "carlos": {"session": "c", "AWSALB": "x"},
        "wiener": {"cookies": {"s": "w"}, "headers": {"X-Api-Key": "k"}, "token": "t"},
        "bob": "a=1; b=2",
        "eve": "Bearer abc.def",
    })
    got = session_ui.load_named_sessions(p)
    assert got["carlos"].cookies == {"session": "c", "AWSALB": "x"}
    assert got["wiener"].headers == {"X-Api-Key": "k"} and got["wiener"].token == "t"
    assert got["bob"].cookies == {"a": "1", "b": "2"}
    assert got["eve"].token == "abc.def"


def test_single_session_object_list_and_line_files(tmp_path):
    one = _write(tmp_path, "one.json", {"name": "me", "cookies": {"s": "1"}})
    assert list(session_ui.load_named_sessions(one)) == ["me"]
    many = _write(tmp_path, "many.json", [{"name": "a", "cookies": {"s": "1"}},
                                          {"cookies": {"s": "2"}}])
    assert list(session_ui.load_named_sessions(many)) == ["a", "user2"]
    txt = _write(tmp_path, "s.txt", "Cookie: s=1; t=2\n")
    assert session_ui.load_named_sessions(txt)["userA"].cookies == {"s": "1", "t": "2"}


def test_bom_and_errors_are_english_and_leak_no_secret(tmp_path):
    p = tmp_path / "bom.json"
    p.write_bytes(b"\xef\xbb\xbf" + json.dumps({"a": "SECRETVALUE1"}).encode())
    assert "a" in session_ui.load_named_sessions(str(p))
    bad = _write(tmp_path, "bad.json", "{not json SECRETVALUE2")
    with pytest.raises(SessionError) as e:
        session_ui.load_named_sessions(bad)
    assert "SECRETVALUE2" not in str(e.value)
    with pytest.raises(SessionError):
        session_ui.load_named_sessions(str(tmp_path / "missing.json"))
    with pytest.raises(SessionError):
        session_ui.load_named_sessions(_write(tmp_path, "empty.json", {}))


def test_secrets_folder_is_refused(tmp_path):
    d = tmp_path / "secrets"
    d.mkdir()
    p = _write(d, "sessions.json", {"a": "v"})
    with pytest.raises(SessionError):
        session_ui.load_named_sessions(p)
    assert session_ui.discover_session_files([str(d)]) == []


def test_discover_prefers_full_and_dedupes(tmp_path):
    _write(tmp_path, "sessions.json", {"a": "v"})
    _write(tmp_path, "sessions_full.json", {"a": {"s": "v"}})
    found = session_ui.discover_session_files([str(tmp_path), str(tmp_path)])
    assert [os.path.basename(f) for f in found] == ["sessions_full.json", "sessions.json"]
    assert session_ui.discover_session_files([str(tmp_path / "nope")]) == []


# ----------------------------------------------------------- pasted text

@pytest.mark.parametrize("text,attr,expected", [
    ("a=1; b=2", "cookies", {"a": "1", "b": "2"}),
    ("Cookie: a=1", "cookies", {"a": "1"}),
    ("abcDEF123", "cookies", {"session": "abcDEF123"}),
    ("Bearer tok.en", "token", "tok.en"),
    ("Authorization: Bearer tok.en", "token", "tok.en"),
    ("X-Api-Key: 123", "headers", {"X-Api-Key": "123"}),
    ("eyJhbGciOi.payload.sig", "token", "eyJhbGciOi.payload.sig"),
])
def test_parse_pasted(text, attr, expected):
    s = session_ui.parse_pasted(text, "u")
    assert getattr(s, attr) == expected and s.name == "u"


def test_parse_pasted_custom_cookie_name_and_multiline():
    assert session_ui.parse_pasted("zzz", "u", "sid").cookies == {"sid": "zzz"}
    s = session_ui.parse_pasted("Cookie: a=1\nX-Api-Key: k\n", "u")
    assert s.cookies == {"a": "1"} and s.headers == {"X-Api-Key": "k"}


@pytest.mark.parametrize("text", ["", "   ", "two words", "# only comment"])
def test_parse_pasted_rejects(text):
    with pytest.raises(SessionError):
        session_ui.parse_pasted(text, "u")


def test_clean_name():
    assert session_ui.clean_name("  my user!! ", "x") == "my_user"
    assert session_ui.clean_name("", "userA") == "userA"
    assert len(session_ui.clean_name("a" * 99, "x")) == 32


# ----------------------------------------------------------- A / B plan

def _loaded():
    return {"carlos": UserSession("carlos", cookies={"s": "c"}),
            "wiener": UserSession("wiener", cookies={"s": "w"})}


def test_plan_default_is_anonymous():
    plan = session_ui.build_plan(SlotInput(), SlotInput(), _loaded())
    assert plan.count == 0 and "anonymous" in plan.summary()


def test_plan_a_vs_b_from_file():
    plan = session_ui.build_plan(SlotInput("wiener"), SlotInput("carlos"), _loaded())
    assert (plan.a.name, plan.b.name) == ("wiener", "carlos")
    assert "A-vs-B" in plan.summary() and "wiener" in plan.summary()


def test_plan_manual_wins_over_pick_and_mixes():
    plan = session_ui.build_plan(
        SlotInput("wiener", "a=1", "mine"), SlotInput("carlos"), _loaded())
    assert plan.a.name == "mine" and plan.a.cookies == {"a": "1"}
    assert plan.b.name == "carlos"


def test_plan_errors():
    with pytest.raises(SessionError) as e:
        session_ui.build_plan(SlotInput(), SlotInput("carlos"), _loaded())
    assert "User A first" in str(e.value)
    with pytest.raises(SessionError):          # identical logins
        session_ui.build_plan(SlotInput("carlos"), SlotInput("carlos"), _loaded())
    with pytest.raises(SessionError) as e:     # bad pasted text names the slot
        session_ui.build_plan(SlotInput(NO_USER, "two words"), SlotInput(), _loaded())
    assert str(e.value).startswith("User A:")
    with pytest.raises(SessionError):
        session_ui.build_plan(SlotInput("ghost"), SlotInput(), _loaded())


def test_plan_same_name_different_login_is_renamed():
    plan = session_ui.build_plan(SlotInput(NO_USER, "a=1", "u"),
                                 SlotInput(NO_USER, "a=2", "u"))
    assert plan.a.name == "u" and plan.b.name == "u_B"


# ----------------------------------------------------------- temp files + CLI wiring

def test_run_files_are_private_loadable_and_removed(tmp_path):
    plan = session_ui.build_plan(SlotInput("wiener"), SlotInput("carlos"), _loaded())
    files = session_ui.write_run_sessions(plan, str(tmp_path / "gui" / "run"))
    assert set(files) == {"a", "b"}
    if os.name != "nt":
        assert stat.S_IMODE(os.stat(files["a"]).st_mode) == 0o600
    a = load_session_file(files["a"], "x")           # same loader the CLI uses
    assert a.name == "wiener" and a.cookies == {"s": "w"}
    session_ui.cleanup_run_sessions(str(tmp_path / "gui" / "run"))
    assert not os.path.exists(files["a"]) and not os.path.exists(files["b"])
    session_ui.cleanup_run_sessions(str(tmp_path / "gui" / "run"))     # idempotent


def test_run_files_refuse_secrets_dir(tmp_path):
    plan = session_ui.build_plan(SlotInput("wiener"), SlotInput(), _loaded())
    with pytest.raises(SessionError):
        session_ui.write_run_sessions(plan, str(tmp_path / "secrets" / "run"))


def test_build_command_session_flags_are_paths_only():
    cmd = gui.build_command("https://e.com", "/c", "/o", "/m", frozen=False, exe="py",
                            session_a="/r/a.json", session_b="/r/b.json",
                            name_a="wiener", name_b="carlos")
    assert cmd[cmd.index("--session-a") + 1] == "/r/a.json"
    assert cmd[cmd.index("--session-b") + 1] == "/r/b.json"
    assert cmd[cmd.index("--session-a-name") + 1] == "wiener"
    assert cmd[cmd.index("--session-b-name") + 1] == "carlos"
    plain = gui.build_command("https://e.com", "/c", "/o", "/m", frozen=False, exe="py")
    assert "--session-a" not in plain and "--session-b" not in plain
    only_b = gui.build_command("https://e.com", "/c", "/o", "/m", frozen=False, exe="py",
                               session_b="/r/b.json")
    assert "--session-b" not in only_b          # B never goes without A


def test_cli_accepts_gui_generated_flags(tmp_path):
    """The command the GUI builds must parse with the real CLI parser."""
    plan = session_ui.build_plan(SlotInput(NO_USER, "a=1", "wiener"),
                                 SlotInput(NO_USER, "a=2", "carlos"))
    files = session_ui.write_run_sessions(plan, str(tmp_path / "run"))
    cmd = gui.build_command("https://e.com", "/c", "/o", "/m", frozen=False, exe="py",
                            session_a=files["a"], session_b=files["b"],
                            name_a="wiener", name_b="carlos")
    parser = cli.build_parser() if hasattr(cli, "build_parser") else None
    if parser is None:
        pytest.skip("cli has no build_parser")
    args = parser.parse_args(cmd[3:])
    assert args.session_a == files["a"] and args.session_b_name == "carlos"


def test_session_search_dirs_skip_secrets():
    dirs = gui.session_search_dirs("/x/secrets/app")
    assert not any("secrets" in d.lower().split(os.sep) for d in dirs)


# ----------------------------------------------------------- window (needs a display)

def _tk_or_skip():
    try:
        import tkinter
        return tkinter.Tk()
    except Exception as exc:
        pytest.skip(f"no display: {exc}")


def test_window_sessions_section(tmp_path, monkeypatch):
    root = _tk_or_skip()
    monkeypatch.setattr(gui, "check_ai_helper", lambda *a, **k: gui.AIStatus(False, []))
    monkeypatch.setattr(gui, "session_search_dirs", lambda base=None: [str(tmp_path)])
    sess_file = _write(tmp_path, "sessions.json", {"carlos": "c" * 32, "wiener": "w" * 32})
    try:
        app = gui.App(root)
        app.paths = gui.gui_paths(str(tmp_path / "data"))
        app.reload_sessions()
        assert app.sess_file_var.get() == sess_file
        assert "carlos" in app.sess_status_var.get() and "c" * 32 not in app.sess_status_var.get()
        # nothing preselected: no login is sent unless chosen
        assert app.pick_a_var.get() == NO_USER and app.pick_b_var.get() == NO_USER
        assert "anonymous" in app.sess_summary_var.get()
        assert list(app.pick_boxes[0].cget("values")) == [NO_USER, "carlos", "wiener"]

        started = []
        app.runner.start = lambda cmd, env=None, cwd=None: started.append(cmd)
        app.url_var.set("example.com")
        app.auth_var.set(True)

        app.on_start()                                  # anonymous run: no session flags
        assert "--session-a" not in started[-1]

        app.pick_b_var.set("carlos")                    # B without A is refused
        app.on_start()
        assert len(started) == 1 and "User A first" in app.err_var.get()

        app.pick_a_var.set("wiener")
        assert "A-vs-B" in app.sess_summary_var.get()
        app.on_start()
        cmd = started[-1]
        assert cmd[cmd.index("--session-a-name") + 1] == "wiener"
        assert cmd[cmd.index("--session-b-name") + 1] == "carlos"
        run_dir = os.path.join(str(tmp_path / "data"), "gui", "run")
        assert os.path.isfile(cmd[cmd.index("--session-a") + 1])
        assert "w" * 32 not in " ".join(cmd) and "c" * 32 not in " ".join(cmd)

        app.q.put(("exit", 0, False))                   # run ends -> files removed
        app._poll()
        assert not os.path.exists(os.path.join(run_dir, "run_session_a.json"))

        app.manual_a_var.set("a=1; b=2")                # pasted login wins for A
        app.name_a_var.set("me")
        app.on_start()
        cmd = started[-1]
        assert cmd[cmd.index("--session-a-name") + 1] == "me"
        app.toggle_manual()
        assert app.manual_visible
        app.toggle_manual()
        assert not app.manual_visible
        app._cleanup_run_sessions()
    finally:
        root.destroy()
