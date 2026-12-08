"""Tests for the desktop app's logic (no event loop, no network, no real scans)."""
from __future__ import annotations

import io
import json
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logichound import cli, ecosystem, gui
from logichound.config import Config, load_config


# ------------------------------------------------------------- target + config

@pytest.mark.parametrize("text,url,host", [
    ("example.com", "https://example.com", "example.com"),
    ("  HTTPS://Shop.Example.com/ ", "https://shop.example.com", "shop.example.com"),
    ("http://localhost:8080", "http://localhost:8080", "localhost"),
    ("https://example.com/app/", "https://example.com/app", "example.com"),
])
def test_normalize_target_ok(text, url, host):
    assert gui.normalize_target(text) == (url, host)


@pytest.mark.parametrize("text", [
    "", "   ", "two words.com", "ftp://example.com", "https://user:pw@example.com",
    "https://", "intranet", "https://exa mple.com", "https://-bad-.com..x", "javascript:alert(1)",
])
def test_normalize_target_rejects_with_english_message(text):
    with pytest.raises(ValueError) as e:
        gui.normalize_target(text)
    msg = str(e.value)
    assert msg and msg[0].isupper() and msg.endswith(".")


def test_scope_config_is_loadable_and_single_host(tmp_path):
    path = gui.write_scope_config("shop.example.com", str(tmp_path / "gui" / "c.yaml"))
    cfg = load_config(path)
    assert cfg.scope == ["shop.example.com"]
    with pytest.raises(ValueError):
        gui.write_scope_config("evil.com\n  - other.com", str(tmp_path / "x.yaml"))


def test_build_command_matches_requested_flags():
    cmd = gui.build_command("https://example.com", "/c.yaml", "/out", "/mem",
                            frozen=False, exe="/usr/bin/python3")
    assert cmd[:3] == ["/usr/bin/python3", "-m", "logichound"]
    for flag in ("--ecosystem", "--i-am-authorized", "--nuclei-profile", "--logic-packs",
                 "--report-draft", "--progress", "--time-budget"):
        assert flag in cmd
    assert cmd[cmd.index("--ecosystem") + 1] == "https://example.com"
    assert cmd[cmd.index("--nuclei-profile") + 1] == "fast"
    assert cmd[cmd.index("--time-budget") + 1] == "900"
    frozen = gui.build_command("https://example.com", "/c", "/o", "/m",
                               frozen=True, exe="C:/app/LogicHound.exe")
    assert frozen[:2] == ["C:/app/LogicHound.exe", "--cli"]
    assert frozen[frozen.index("--nuclei-profile") + 1] == "fast"
    assert frozen[frozen.index("--time-budget") + 1] == "900"


def test_resolve_scan_speed_maps_labels():
    assert gui.resolve_scan_speed() == ("fast", 900)
    assert gui.resolve_scan_speed("Fast") == ("fast", gui.FAST_TIME_BUDGET)
    assert gui.resolve_scan_speed("FAST") == ("fast", 900)
    assert gui.resolve_scan_speed("  balanced ") == ("balanced", None)
    assert gui.resolve_scan_speed("Thorough") == ("thorough", None)
    assert gui.resolve_scan_speed("") == ("fast", 900)
    assert gui.resolve_scan_speed("nope") == ("fast", 900)
    assert gui.DEFAULT_SCAN_SPEED == "Fast"
    assert gui.SCAN_SPEED_CHOICES == ("Fast", "Balanced", "Thorough")
    assert "lab" in gui.SCAN_SPEED_HINT.lower()
    assert "authorized" in gui.SCAN_SPEED_HINT.lower()


def test_build_command_scan_speed_wiring():
    kw = dict(frozen=False, exe="py")
    fast = gui.build_command("https://e.com", "/c", "/o", "/m", scan_speed="Fast", **kw)
    assert fast[fast.index("--nuclei-profile") + 1] == "fast"
    assert fast[fast.index("--time-budget") + 1] == "900"
    balanced = gui.build_command("https://e.com", "/c", "/o", "/m",
                                 scan_speed="Balanced", **kw)
    assert balanced[balanced.index("--nuclei-profile") + 1] == "balanced"
    assert "--time-budget" not in balanced
    thorough = gui.build_command("https://e.com", "/c", "/o", "/m",
                                 scan_speed="Thorough", **kw)
    assert thorough[thorough.index("--nuclei-profile") + 1] == "thorough"
    assert "--time-budget" not in thorough
    # explicit time_budget overrides the Fast default (0 / falsy omits the flag)
    overridden = gui.build_command("https://e.com", "/c", "/o", "/m",
                                   scan_speed="Fast", time_budget=0, **kw)
    assert overridden[overridden.index("--nuclei-profile") + 1] == "fast"
    assert "--time-budget" not in overridden
    custom = gui.build_command("https://e.com", "/c", "/o", "/m",
                               scan_speed="Balanced", time_budget=1200, **kw)
    assert custom[custom.index("--nuclei-profile") + 1] == "balanced"
    assert custom[custom.index("--time-budget") + 1] == "1200"


def test_pythonw_swapped_for_python(tmp_path):
    (tmp_path / "python.exe").write_text("")
    assert gui.subprocess_python(str(tmp_path / "pythonw.exe")) == str(tmp_path / "python.exe")
    assert gui.subprocess_python("/usr/bin/python3") == "/usr/bin/python3"


def test_paths_never_under_secrets():
    p = gui.gui_paths()
    assert not any("secrets" in v.lower().split(os.sep) for v in p.values())
    assert gui.data_dir(frozen=True).endswith("LogicHound")
    assert gui.data_dir(frozen=False) == gui.PROJECT_ROOT


# ------------------------------------------------------------- progress model

def _lines(*events):
    return [f"{gui.STAGE_PREFIX} {e}" for e in events]


def test_parse_stage_line():
    assert gui.parse_stage_line("@@LOGICHOUND_STAGE start crawl") == ("start", "crawl", "")
    assert gui.parse_stage_line("@@LOGICHOUND_STAGE end crawl ok") == ("end", "crawl", "ok")
    assert gui.parse_stage_line("random output") is None
    assert gui.parse_stage_line("@@LOGICHOUND_STAGE bogus crawl") is None


def test_every_real_stage_maps_to_a_friendly_step():
    names = {"crawl", "templates", "access_checks", "logic_packs", "memory",
             "ai_summary", "report_draft", "report"}
    assert set(gui.STAGE_TO_STEP) == names
    assert [label for _, label, _ in gui.STEPS] == [
        "Discovering pages", "Checking known issues", "Looking for access bugs",
        "AI review", "Writing report", "Report ready"]


def test_progress_flow_and_friendly_text():
    m = gui.ProgressModel()
    assert m.percent() == 0 and m.current_message() == "Getting ready..."
    m.feed("@@LOGICHOUND_STAGE start crawl")
    assert dict((k, s) for k, _, s in m.steps())["discover"] == gui.RUNNING
    assert "Exploring" in m.current_message()
    for ev in ("end crawl ok", "start templates", "end templates skipped",
               "start access_checks", "end access_checks ok", "start logic_packs"):
        m.feed(f"{gui.STAGE_PREFIX} {ev}")
    st = dict((k, s) for k, _, s in m.steps())
    assert st["discover"] == gui.DONE and st["known"] == gui.SKIPPED
    assert st["access"] == gui.RUNNING        # logic_packs still running
    for ev in ("end logic_packs ok", "start memory", "end memory ok", "start ai_summary",
               "end ai_summary skipped", "start report_draft", "end report_draft ok",
               "start report", "end report ok"):
        m.feed(f"{gui.STAGE_PREFIX} {ev}")
    assert m.feed("Report draft    : /r/report_draft_1.md (template)") is False
    m.feed("Combined report : /r/ecosystem_report_1.md")
    m.finish(0)
    assert m.succeeded and m.percent() == 100
    assert m.draft_path == "/r/report_draft_1.md" and m.combined_path.endswith("_1.md")
    assert dict((k, s) for k, _, s in m.steps())["done"] == gui.DONE
    assert "Report ready" in m.final_message() and "skipped" in m.final_message()


def test_progress_failure_stop_and_exit_codes():
    m = gui.ProgressModel()
    m.feed("@@LOGICHOUND_STAGE start crawl")
    m.feed("@@LOGICHOUND_STAGE end crawl failed")
    assert dict((k, s) for k, _, s in m.steps())["discover"] == gui.PROBLEM
    m.finish(1)
    assert not m.succeeded and "Advanced log" in m.final_message()

    m = gui.ProgressModel()
    m.feed("@@LOGICHOUND_STAGE start templates")
    m.finish(-15, stopped=True)
    assert m.final_message().startswith("Stopped")
    assert dict((k, s) for k, _, s in m.steps())["known"] == gui.PENDING

    for code in (2, 3, 4):
        m = gui.ProgressModel()
        m.finish(code)
        assert m.final_message() == gui.EXIT_MESSAGES[code]


def test_user_facing_text_has_no_tool_names():
    texts = [label for _, label, _ in gui.STEPS] + [msg for _, _, msg in gui.STEPS]
    texts += list(gui.EXIT_MESSAGES.values())
    m = gui.ProgressModel()
    m.finish(0)
    texts.append(m.final_message())
    joined = " ".join(texts).lower()
    for tool in ("katana", "nuclei", "ollama", "logichound", "idor", " cli ", "stage"):
        assert tool not in joined, tool


def test_real_pipeline_emits_stage_lines_the_model_understands(monkeypatch, tmp_path):
    """Synthetic findings, no binaries/network: hook output -> ProgressModel."""
    monkeypatch.setattr(ecosystem, "find_binary", lambda n: None)

    def fake_t(urls_file, config, out_dir, **kw):
        kw["result"].status = "ok"
        return [{"source": "nuclei", "type": "xss", "template": "x", "name": "XSS",
                 "severity": "medium", "url": "https://ginandjuice.shop/c?q=1",
                 "param": "q", "note": ""}], kw["result"]

    def fake_a(urls_file, config, out_dir, **kw):
        kw["result"].status = "ok"
        return [], kw["result"]
    monkeypatch.setattr(ecosystem, "run_templates", fake_t)
    monkeypatch.setattr(ecosystem, "run_access_checks", fake_a)
    seen = []
    monkeypatch.setattr(ecosystem, "PROGRESS_HOOK",
                        lambda ev, n, s: seen.append(f"{gui.STAGE_PREFIX} {ev} {n} {s}".rstrip()))
    res = ecosystem.run_ecosystem("https://ginandjuice.shop",
                                  Config(scope=["ginandjuice.shop"], rate_limit=2.0),
                                  True, str(tmp_path), env={})
    m = gui.ProgressModel()
    for ln in seen:
        m.feed(ln)
    buf = []
    ecosystem.print_summary(res, out=buf.append)
    for ln in buf:
        m.feed(ln)
    m.finish(0)
    assert [s for _, _, s in m.steps()].count(gui.PROBLEM) == 0
    assert m.step_state("report") == gui.DONE and m.step_state("done") == gui.DONE
    assert m.draft_path == res.report_draft_path
    assert gui.find_latest_report(str(tmp_path)) == res.report_draft_path


def test_progress_hook_failure_never_breaks_a_run(monkeypatch, tmp_path):
    monkeypatch.setattr(ecosystem, "find_binary", lambda n: None)

    def bad(*a):
        raise RuntimeError("hook exploded")
    monkeypatch.setattr(ecosystem, "PROGRESS_HOOK", bad)
    res = ecosystem.run_ecosystem("https://ginandjuice.shop",
                                  Config(scope=["ginandjuice.shop"], rate_limit=2.0),
                                  True, str(tmp_path), env={})
    assert res.stages["report"].status == "ok"


def test_cli_progress_flag_installs_hook(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(ecosystem, "PROGRESS_HOOK", None)

    def fake(target, config, authorized, out_dir, **kw):
        ecosystem.PROGRESS_HOOK("start", "crawl", "")
        return ecosystem.EcosystemResult(target=target, scope=config.scope, started="t")
    monkeypatch.setattr(ecosystem, "run_ecosystem", fake)
    cfg = gui.write_scope_config("ginandjuice.shop", str(tmp_path / "c.yaml"))
    rc = cli.main(["--config", cfg, "--ecosystem", "https://ginandjuice.shop",
                   "--i-am-authorized", "--progress", "--ecosystem-dir", str(tmp_path)])
    assert rc == 0
    assert "@@LOGICHOUND_STAGE start crawl" in capsys.readouterr().out
    assert "--progress" not in cli.build_parser().format_help()   # hidden flag


# ------------------------------------------------------------- AI helper

class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_ai_helper_online_lists_models():
    body = json.dumps({"models": [{"name": "qwen2.5:14b"}, {"name": "llama3:8b"},
                                  {"name": "qwen2.5:14b"}, {"bad": 1}]}).encode()
    seen = {}

    def opener(url, timeout):
        seen["url"] = url
        return _Resp(body)
    st = gui.check_ai_helper(opener=opener)
    assert st.online and st.models == ["llama3:8b", "qwen2.5:14b"]
    assert seen["url"] == "http://localhost:11434/api/tags"
    assert gui.pick_model(st) == "qwen2.5:14b"
    assert gui.pick_model(gui.AIStatus(True, ["llama3:8b"])) == "llama3:8b"
    assert gui.pick_model(gui.AIStatus(True, [])) == gui.DEFAULT_MODEL


@pytest.mark.parametrize("opener", [
    lambda url, timeout: (_ for _ in ()).throw(ConnectionRefusedError("down")),
    lambda url, timeout: _Resp(b"not json"),
])
def test_ai_helper_offline_never_raises(opener):
    st = gui.check_ai_helper(opener=opener)
    assert st.online is False and st.models == []


def test_ai_env_only_when_online():
    on = gui.ai_env(gui.AIStatus(True, ["qwen2.5:14b"]), "qwen2.5:14b", base_env={})
    assert on["LOGICHOUND_LLM_BASE_URL"] == "http://localhost:11434/v1"
    assert on["LOGICHOUND_LLM_MODEL"] == "qwen2.5:14b"
    off = gui.ai_env(gui.AIStatus(False, []), "qwen2.5:14b", base_env={})
    assert "LOGICHOUND_LLM_BASE_URL" not in off and off["PYTHONUNBUFFERED"] == "1"


# ------------------------------------------------------------- reports + open

def test_find_latest_report_prefers_draft_then_combined(tmp_path):
    assert gui.find_latest_report(str(tmp_path)) is None
    assert gui.find_latest_report(str(tmp_path / "missing")) is None
    comb = tmp_path / "ecosystem_report_1.md"
    comb.write_text("c")
    assert gui.find_latest_report(str(tmp_path)) == str(comb)
    d1, d2 = tmp_path / "report_draft_1.md", tmp_path / "report_draft_2.md"
    d1.write_text("1")
    d2.write_text("2")
    os.utime(d1, (time.time() - 100, time.time() - 100))
    os.utime(comb, (time.time() + 100, time.time() + 100))   # newer, but not a draft
    assert gui.find_latest_report(str(tmp_path)) == str(d2)


def test_open_path_per_platform_and_failure():
    calls = []
    assert gui.open_path("/r.md", platform="win32", startfile=calls.append)
    assert calls == ["/r.md"]
    pcalls = []
    assert gui.open_path("/r.md", platform="darwin", popen=lambda c: pcalls.append(c))
    assert gui.open_path("/r.md", platform="linux", popen=lambda c: pcalls.append(c))
    assert pcalls == [["open", "/r.md"], ["xdg-open", "/r.md"]]

    def boom(*a):
        raise OSError("no handler")
    assert gui.open_path("/r.md", platform="linux", popen=boom) is False


# ------------------------------------------------------------- process control

def _collect():
    lines, exits = [], []
    return lines, exits, gui.ProcessRunner(lines.append, lambda rc, st: exits.append((rc, st)))


def _wait(pred, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.05)
    return False


def test_runner_streams_lines_and_reports_exit():
    lines, exits, r = _collect()
    r.start([sys.executable, "-u", "-c",
             "print('hello'); print('@@LOGICHOUND_STAGE start crawl'); raise SystemExit(3)"])
    assert _wait(lambda: exits)
    assert lines == ["hello", "@@LOGICHOUND_STAGE start crawl"]
    assert exits == [(3, False)] and not r.running


@pytest.mark.skipif(os.name == "nt", reason="POSIX process-group test")
def test_runner_stop_kills_whole_process_tree(tmp_path):
    marker = tmp_path / "child.pid"
    code = (
        "import subprocess,sys,time;"
        "c=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)']);"
        f"open(r'{marker}','w').write(str(c.pid));print('started',flush=True);time.sleep(60)")
    lines, exits, r = _collect()
    r.start([sys.executable, "-u", "-c", code])
    assert _wait(lambda: "started" in lines and marker.exists())
    child = int(marker.read_text())
    assert r.running
    r.stop(grace=2.0)
    assert _wait(lambda: exits, 15)
    assert exits[0][1] is True                    # flagged as stopped by the user

    def child_gone():
        try:
            os.kill(child, 0)
            with open(f"/proc/{child}/stat") as fh:
                return fh.read().split()[2] == "Z"
        except (ProcessLookupError, FileNotFoundError):
            return True
    assert _wait(child_gone, 10)


def test_runner_stop_when_idle_is_harmless():
    _lines, _exits, r = _collect()
    r.stop()
    assert not r.running


# ------------------------------------------------------------- window (needs a display)

def _tk_or_skip():
    try:
        import tkinter
        root = tkinter.Tk()
    except Exception as exc:       # no tkinter or no display
        pytest.skip(f"no display: {exc}")
    return root


def test_window_start_requires_authorization_and_validates(tmp_path, monkeypatch):
    root = _tk_or_skip()
    monkeypatch.setattr(gui, "check_ai_helper", lambda *a, **k: gui.AIStatus(False, []))
    try:
        app = gui.App(root)
        app.paths = gui.gui_paths(str(tmp_path))
        started = []
        app.runner.start = lambda cmd, env=None, cwd=None: started.append(cmd)
        assert "disabled" in app.start_btn.state()
        assert "disabled" in app.open_btn.state()          # no report yet
        app.url_var.set("not a url!")
        app.auth_var.set(True)
        assert "disabled" not in app.start_btn.state()
        app.on_start()
        assert started == [] and app.err_var.get().startswith("The address")
        assert app.speed_var.get() == "Fast"
        app.url_var.set("example.com")
        app.on_start()
        assert started and started[0][started[0].index("--ecosystem") + 1] == "https://example.com"
        assert started[0][started[0].index("--nuclei-profile") + 1] == "fast"
        assert started[0][started[0].index("--time-budget") + 1] == "900"
        assert os.path.isfile(app.paths["config"])
        started.clear()
        app.speed_var.set("Thorough")
        app.on_start()
        assert started[0][started[0].index("--nuclei-profile") + 1] == "thorough"
        assert "--time-budget" not in started[0]
        started.clear()
        app.speed_var.set("Balanced")
        app.on_start()
        assert started[0][started[0].index("--nuclei-profile") + 1] == "balanced"
        assert "--time-budget" not in started[0]
        app.auth_var.set(False)
        assert "disabled" in app.start_btn.state()
        app.q.put(("line", "@@LOGICHOUND_STAGE start crawl"))
        app._poll()
        assert app.msg_var.get().startswith("Exploring")
        app.toggle_log()
        assert app.log_visible
        app.toggle_log()
        assert not app.log_visible
    finally:
        root.destroy()
