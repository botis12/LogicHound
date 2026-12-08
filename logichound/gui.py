"""LogicHound desktop app (tkinter, no extra dependencies).

One window, zero code: paste a target URL, tick the authorization box, press
Start. The app runs the ecosystem as a background process
(``python -m logichound --ecosystem <URL> --i-am-authorized --nuclei-profile fast
--time-budget 900 --logic-packs --report-draft ...`` when Scan speed is Fast),
follows its progress and shows it as plain English steps. Raw output and tool
names are only visible under "Advanced log". A Scan speed control (Fast /
Balanced / Thorough) maps to ``--nuclei-profile``; Fast also adds a 15-minute
``--time-budget`` so desktop runs match the unattended lab morning routine.

Scan speed defaults to Fast (recommended for desktop reliability). Balanced and
Thorough run more checks and may take longer. Authorized / lab targets only.

Optional "Logged-in users" section: pick User A / User B from a saved sessions
file (``sessions_full.json`` / ``sessions.json`` found next to the app, or browse
to one) or paste a cookie / token. Both stay in memory; private temp files are
handed to the CLI by path and deleted when the run ends. Nothing is chosen by
default, so no login is ever sent anywhere unless you pick it.

Launch:  ``python -m logichound.gui``

Everything that is not drawing widgets (URL checking, scope config, command
building, progress parsing, AI-helper probing, report lookup, process control) is
plain functions/classes below so it can be unit-tested without a display.

Safety: Start is disabled until the authorization box is ticked, the scope is
derived from the single URL typed (that host and its subdomains only), and the
CLI keeps its own ``--i-am-authorized`` + scope guards. Nothing here ever reads
or writes a ``secrets/`` folder.
"""
from __future__ import annotations

import json
import os
import queue
import re
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from . import session_ui
from .sessions import SessionError

APP_TITLE = "LogicHound"
DEFAULT_MODEL = "qwen2.5:14b"
AI_BASE = "http://localhost:11434"
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STAGE_PREFIX = "@@LOGICHOUND_STAGE"
MAX_LOG_LINES = 5000

# ------------------------------------------------------------ friendly stages

STEPS: List[Tuple[str, str, str]] = [
    ("discover", "Discovering pages",
     "Exploring the website to find pages worth checking."),
    ("known", "Checking known issues",
     "Looking for publicly known weaknesses and common mistakes."),
    ("access", "Looking for access bugs",
     "Testing whether one user could see another user's data."),
    ("ai", "AI review",
     "Reviewing the results and comparing them with past findings."),
    ("report", "Writing report",
     "Writing a plain-English report draft for you to review."),
    ("done", "Report ready",
     "Finished. Open the report and verify every finding yourself."),
]
STEP_LABEL = {k: label for k, label, _ in STEPS}
STEP_MESSAGE = {k: msg for k, _, msg in STEPS}
# underlying stage name -> friendly step key (tool names stay in Advanced only)
STAGE_TO_STEP: Dict[str, str] = {
    "crawl": "discover",
    "templates": "known",
    "access_checks": "access",
    "logic_packs": "access",
    "memory": "ai",
    "ai_summary": "ai",
    "report_draft": "report",
    "report": "report",
}
STEP_STAGES: Dict[str, List[str]] = {}
for _stage, _step in STAGE_TO_STEP.items():
    STEP_STAGES.setdefault(_step, []).append(_stage)

PENDING, RUNNING, DONE, SKIPPED, PROBLEM = "pending", "running", "done", "skipped", "problem"

_DRAFT_RE = re.compile(r"^Report draft\s*:\s*(.+?)\s*\((?:template|llm)\)\s*$")
_COMBINED_RE = re.compile(r"^Combined report\s*:\s*(.+?)\s*$")

EXIT_MESSAGES = {
    2: "The settings for this run were not accepted. Please check the website address.",
    3: "Please confirm that you are authorized to test this website.",
    4: "This website address was not accepted for testing. Check it and try again.",
}


def parse_stage_line(line: str) -> Optional[Tuple[str, str, str]]:
    """``@@LOGICHOUND_STAGE start crawl`` -> ("start", "crawl", "")."""
    line = line.strip()
    if not line.startswith(STAGE_PREFIX):
        return None
    parts = line[len(STAGE_PREFIX):].split()
    if len(parts) < 2 or parts[0] not in ("start", "end"):
        return None
    return parts[0], parts[1], (parts[2] if len(parts) > 2 else "")


class ProgressModel:
    """Turns raw CLI output lines into six friendly step states."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.started: set = set()
        self.ended: Dict[str, str] = {}
        self.finished = False
        self.exit_code: Optional[int] = None
        self.stopped = False
        self.draft_path = ""
        self.combined_path = ""

    # -- input
    def feed(self, line: str) -> bool:
        """Consume one output line; True if the visible progress changed."""
        ev = parse_stage_line(line)
        if ev:
            kind, stage, status = ev
            if stage not in STAGE_TO_STEP:
                return False
            if kind == "start":
                self.started.add(stage)
            else:
                self.started.add(stage)
                self.ended[stage] = status or "ok"
            return True
        text = line.strip()
        m = _DRAFT_RE.match(text)
        if m:
            self.draft_path = m.group(1)
            return False
        m = _COMBINED_RE.match(text)
        if m:
            self.combined_path = m.group(1)
        return False

    def finish(self, exit_code: int, stopped: bool = False) -> None:
        self.finished, self.exit_code, self.stopped = True, exit_code, stopped

    # -- output
    @property
    def succeeded(self) -> bool:
        return self.finished and self.exit_code == 0 and not self.stopped

    def step_state(self, key: str) -> str:
        if key == "done":
            if self.succeeded:
                return DONE
            return PROBLEM if self.finished and not self.stopped else PENDING
        stages = STEP_STAGES[key]
        started = [s for s in stages if s in self.started]
        if not started:
            return PENDING
        ended = [self.ended.get(s) for s in stages]
        if any(e is None for e in ended):
            if self.finished:       # process ended while the step was mid-way
                return PROBLEM if not self.stopped else PENDING
            return RUNNING
        if any(e == "failed" for e in ended):
            return PROBLEM
        if all(e == "skipped" for e in ended):
            return SKIPPED
        return DONE

    def steps(self) -> List[Tuple[str, str, str]]:
        return [(k, label, self.step_state(k)) for k, label, _ in STEPS]

    def percent(self) -> int:
        done = sum(1 for _, _, st in self.steps() if st in (DONE, SKIPPED, PROBLEM))
        return int(round(100 * done / len(STEPS)))

    def current_message(self) -> str:
        if self.finished:
            return self.final_message()
        steps = self.steps()
        for k, _label, st in steps:
            if st == RUNNING:
                return STEP_MESSAGE[k]
        if self.started:        # between two stages: show what comes next
            for k, _label, st in steps:
                if st == PENDING and k != "done":
                    return STEP_MESSAGE[k]
        return "Getting ready..."

    def any_skipped(self) -> bool:
        return any(st == SKIPPED for _, _, st in self.steps()) or any(
            v == "skipped" for v in self.ended.values())

    def final_message(self) -> str:
        if self.stopped:
            return "Stopped. No report was written for this run."
        if self.exit_code == 0:
            msg = ("Report ready. Click \"Open report\", read it carefully, and verify "
                   "every finding yourself before submitting anything.")
            if self.any_skipped():
                msg += (" Some optional checks were skipped; details are in the "
                        "Advanced log.")
            return msg
        return EXIT_MESSAGES.get(
            self.exit_code or 0,
            "Something went wrong. Open the Advanced log to see what happened.")


# ------------------------------------------------------------ target + config

_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")


def normalize_target(text: str) -> Tuple[str, str]:
    """Check what the user typed. Returns ``(url, host)`` or raises ValueError
    with a friendly English message. The scope is just ``host``."""
    raw = (text or "").strip()
    if not raw:
        raise ValueError("Please enter the website address you are allowed to test.")
    if any(c.isspace() for c in raw):
        raise ValueError("The address should be a single web address with no spaces.")
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        raise ValueError("That does not look like a valid web address.") from None
    if parts.scheme not in ("http", "https"):
        raise ValueError("The address must start with http:// or https://.")
    if "@" in parts.netloc:
        raise ValueError("Please enter the address without a username or password.")
    if not host or not _HOST_RE.match(host) or ".." in host:
        raise ValueError("That does not look like a valid web address.")
    if "." not in host and host != "localhost":
        raise ValueError("Please enter a full address such as https://example.com.")
    netloc = host + (f":{port}" if port else "")
    path = parts.path or ""
    return f"{parts.scheme}://{netloc}{path}".rstrip("/") or f"{parts.scheme}://{netloc}", host


def data_dir(frozen: Optional[bool] = None) -> str:
    """Where reports/memory/config live: the project folder, or ~/LogicHound
    when packaged as an app (the bundle itself is read-only/temporary)."""
    frozen = bool(getattr(sys, "frozen", False)) if frozen is None else frozen
    return (os.path.join(os.path.expanduser("~"), "LogicHound") if frozen
            else PROJECT_ROOT)


def gui_paths(base: Optional[str] = None) -> Dict[str, str]:
    base = base or data_dir()
    return {"base": base,
            "out_dir": os.path.join(base, "reports", "ecosystem"),
            "memory_dir": os.path.join(base, "memory"),
            "config": os.path.join(base, "gui", "gui_config.yaml")}


def write_scope_config(host: str, path: str) -> str:
    """Write the minimal config the CLI needs: scope = this host only."""
    if not _HOST_RE.match(host or ""):
        raise ValueError("invalid host for scope")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("# Written by the LogicHound app. Scope = the one site you typed.\n"
                 f"scope:\n  - {host}\n"
                 "rate_limit: 2\n"
                 "users:\n  - name: tester\n")
    return path


def subprocess_python(exe: Optional[str] = None) -> str:
    """pythonw.exe has no stdout; use python.exe next to it for the child."""
    exe = exe or sys.executable
    base = os.path.basename(exe).lower()
    if base == "pythonw.exe":
        cand = os.path.join(os.path.dirname(exe), "python.exe")
        if os.path.isfile(cand):
            return cand
    return exe



# ------------------------------------------------------------ scan speed

# Display labels (English, zero-code). Values are also accepted case-insensitively.
SCAN_SPEED_CHOICES: Tuple[str, ...] = ("Fast", "Balanced", "Thorough")
DEFAULT_SCAN_SPEED = "Fast"
# Overall wall-clock cap for Fast, matching the unattended lab morning routine.
FAST_TIME_BUDGET = 900

# hint shown under the Scan speed control (lab / authorized-target framing)
SCAN_SPEED_HINT = (
    "Fast (default) matches the lab morning routine: a 15-minute overall cap "
    "plus built-in crawl and scanner limits. Balanced and Thorough run more "
    "checks and may take longer. Authorized targets only."
)


def resolve_scan_speed(label: Optional[str] = None) -> Tuple[str, Optional[int]]:
    """Map a Scan speed label to (``--nuclei-profile``, optional ``--time-budget``).

    Fast (the default) is ``fast`` plus a 900-second overall cap — the same
    pairing as the unattended lab morning routine. Balanced and Thorough use
    the named profiles and rely on each profile's built-in per-stage caps
    (no overall ``--time-budget``). Unknown or empty labels fall back to Fast.
    """
    key = (label or DEFAULT_SCAN_SPEED).strip().lower()
    if key == "balanced":
        return "balanced", None
    if key == "thorough":
        return "thorough", None
    return "fast", FAST_TIME_BUDGET


def build_command(url: str, config_path: str, out_dir: str, memory_dir: str, *,
                  frozen: Optional[bool] = None, exe: Optional[str] = None,
                  session_a: Optional[str] = None, session_b: Optional[str] = None,
                  name_a: Optional[str] = None, name_b: Optional[str] = None,
                  scan_speed: Optional[str] = None,
                  time_budget: Optional[int] = None
                  ) -> List[str]:
    frozen = bool(getattr(sys, "frozen", False)) if frozen is None else frozen
    if frozen:      # packaged app: the exe re-runs itself in CLI mode (see main())
        head = [exe or sys.executable, "--cli"]
    else:
        head = [subprocess_python(exe), "-m", "logichound"]
    profile, budget = resolve_scan_speed(scan_speed)
    if time_budget is not None:
        budget = int(time_budget)
    cmd = head + ["--config", config_path, "--ecosystem", url, "--i-am-authorized",
                  "--nuclei-profile", profile, "--logic-packs", "--report-draft",
                  "--ecosystem-dir", out_dir, "--memory-dir", memory_dir, "--progress"]
    if budget:
        cmd += ["--time-budget", str(int(budget))]
    # Session files are passed by PATH only (never the secret values).
    if session_a:
        cmd += ["--session-a", session_a]
        if name_a:
            cmd += ["--session-a-name", name_a]
        if session_b:
            cmd += ["--session-b", session_b]
            if name_b:
                cmd += ["--session-b-name", name_b]
    return cmd


def session_search_dirs(base: Optional[str] = None) -> List[str]:
    """Folders where saved sessions files are looked for (never ``secrets/``)."""
    dirs = [base or data_dir(), PROJECT_ROOT, os.getcwd(),
            os.path.join(os.path.expanduser("~"), "logichound"),
            os.path.join(os.path.expanduser("~"), "LogicHound")]
    if getattr(sys, "frozen", False):
        exe_dir = os.path.dirname(sys.executable)
        dirs += [exe_dir, os.path.dirname(exe_dir), os.path.dirname(os.path.dirname(exe_dir))]
    out: List[str] = []
    for d in dirs:
        if d and d not in out and "secrets" not in os.path.normpath(d).lower().split(os.sep):
            out.append(d)
    return out


# ------------------------------------------------------------ AI helper

@dataclass
class AIStatus:
    online: bool = False
    models: List[str] = field(default_factory=list)


def check_ai_helper(base: str = AI_BASE, timeout: float = 1.5,
                    opener: Optional[Callable[..., object]] = None) -> AIStatus:
    """Ping the local AI service and list its models. Never raises."""
    opener = opener or urllib.request.urlopen
    try:
        with opener(base.rstrip("/") + "/api/tags", timeout=timeout) as resp:  # type: ignore[attr-defined]
            data = json.loads(resp.read().decode("utf-8", "replace"))
        names = [str(m.get("name")) for m in data.get("models", [])
                 if isinstance(m, dict) and m.get("name")]
        return AIStatus(True, sorted(set(names)))
    except Exception:
        return AIStatus(False, [])


def pick_model(status: AIStatus, preferred: str = DEFAULT_MODEL) -> str:
    if preferred in status.models or not status.models:
        return preferred
    return status.models[0]


def ai_env(status: AIStatus, model: str, base_env: Optional[Mapping[str, str]] = None
           ) -> Dict[str, str]:
    """Environment for the child process (AI settings only when the helper is up)."""
    env = dict(os.environ if base_env is None else base_env)
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    if status.online and model and (not status.models or model in status.models):
        env["LOGICHOUND_LLM_BASE_URL"] = AI_BASE + "/v1"
        env["LOGICHOUND_LLM_MODEL"] = model
    return env


# ------------------------------------------------------------ reports

def find_latest_report(out_dir: str) -> Optional[str]:
    """Newest report_draft_*.md; falls back to the newest ecosystem_report_*.md."""
    def newest(prefix: str, suffix: str) -> Optional[str]:
        try:
            names = [n for n in os.listdir(out_dir)
                     if n.startswith(prefix) and n.endswith(suffix)]
        except OSError:
            return None
        paths = [os.path.join(out_dir, n) for n in names]
        paths = [p for p in paths if os.path.isfile(p)]
        return max(paths, key=lambda p: (os.path.getmtime(p), p)) if paths else None
    return newest("report_draft_", ".md") or newest("ecosystem_report_", ".md")


def open_path(path: str, *, platform: Optional[str] = None,
              startfile: Optional[Callable[[str], object]] = None,
              popen: Optional[Callable[..., object]] = None) -> bool:
    """Open a file with the OS default handler. Returns False on failure."""
    platform = platform or sys.platform
    try:
        if platform.startswith("win"):
            (startfile or getattr(os, "startfile"))(path)
        elif platform == "darwin":
            (popen or subprocess.Popen)(["open", path])
        else:
            (popen or subprocess.Popen)(["xdg-open", path])
        return True
    except Exception:
        return False


# ------------------------------------------------------------ process control

class ProcessRunner:
    """Runs one command in the background, streaming lines to ``on_line`` and
    calling ``on_exit(returncode, stopped)`` at the end. Both callbacks run on a
    worker thread (the app forwards them through a queue)."""

    def __init__(self, on_line: Callable[[str], None],
                 on_exit: Callable[[int, bool], None]) -> None:
        self.on_line, self.on_exit = on_line, on_exit
        self.proc: Optional[subprocess.Popen] = None
        self._stopped = False
        self._lock = threading.Lock()

    @property
    def running(self) -> bool:
        p = self.proc
        return p is not None and p.poll() is None

    def start(self, cmd: Sequence[str], env: Optional[Mapping[str, str]] = None,
              cwd: Optional[str] = None) -> None:
        if self.running:
            raise RuntimeError("already running")
        self._stopped = False
        kw: Dict[str, object] = {}
        if os.name == "nt":
            kw["creationflags"] = (getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
                                   | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x200))
        else:
            kw["start_new_session"] = True      # own process group -> stop kills the tree
        self.proc = subprocess.Popen(
            list(cmd), cwd=cwd, env=dict(env) if env is not None else None,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace", bufsize=1, **kw)
        threading.Thread(target=self._pump, args=(self.proc,), daemon=True).start()

    def _pump(self, proc: subprocess.Popen) -> None:
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                try:
                    self.on_line(line.rstrip("\r\n"))
                except Exception:
                    pass
        finally:
            rc = proc.wait()
            try:
                self.on_exit(rc, self._stopped)
            except Exception:
                pass

    def stop(self, grace: float = 5.0) -> None:
        """Ask the whole process tree to end; force-kill after ``grace`` seconds.
        Non-blocking."""
        with self._lock:
            proc = self.proc
            if proc is None or proc.poll() is not None:
                return
            self._stopped = True
        threading.Thread(target=self._terminate_tree, args=(proc, grace),
                         daemon=True).start()

    @staticmethod
    def _terminate_tree(proc: subprocess.Popen, grace: float) -> None:
        pid = proc.pid
        if os.name == "nt":
            try:
                subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                               capture_output=True, timeout=15,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            except Exception:
                proc.kill()
            return
        try:
            os.killpg(pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
        deadline = time.time() + grace
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            time.sleep(0.1)
        try:
            os.killpg(pid, signal.SIGKILL)      # also reaps any stray children
        except (ProcessLookupError, PermissionError):
            pass


# ------------------------------------------------------------ the window
# Visual theme only (customtkinter). Functional / safety logic is unchanged.

# Palette — dark premium base + neon hacker accents.
BG = "#0a0c10"
PANEL = "#141b24"          # glass-card surface (solid fallback)
INPUT_BG = "#0d1117"
BORDER = "#232c38"
ACCENT = "#22e39a"
ACCENT_DIM = "#17b57c"
CYAN = "#38bdf8"
TEXT = "#e6edf3"
MUTED = "#8b949e"
DANGER = "#ff6b6b"
LOG_FG = "#c9d1d9"

BODY_FONT = "Segoe UI"
TITLE_FONT = "Consolas"
MONO_FONT = "Consolas" if sys.platform.startswith("win") else "Courier"

GLYPH = {PENDING: "\u25cb", RUNNING: "\u25cf", DONE: "\u2713",
         SKIPPED: "\u2013", PROBLEM: "!"}
# Semantic progress colors mapped onto the dark/neon palette.
COLOR = {PENDING: MUTED, RUNNING: CYAN, DONE: ACCENT,
         SKIPPED: MUTED, PROBLEM: DANGER}


def _pick_font(candidates: Sequence[str], fallback: str, root=None) -> str:
    """Return the first installed family from candidates, else fallback."""
    try:
        import tkinter.font as tkfont
        if root is None:
            return fallback
        families = {f.lower() for f in tkfont.families(root)}
        for name in candidates:
            if name.lower() in families:
                return name
    except Exception:
        pass
    return fallback


def _attach_ttk_state(widget) -> None:
    """Give CTk widgets a ttk-like ``.state()`` used by ``_sync_buttons`` + tests."""
    def state(states=None, _w=widget):
        if states is None:
            try:
                st = str(_w.cget("state"))
            except Exception:
                st = "normal"
            return ("disabled",) if st == "disabled" else ()
        disable = None
        readonly = False
        for s in states:
            if s == "disabled":
                disable = True
            elif s == "!disabled":
                disable = False
            elif s == "readonly":
                readonly = True
        if disable:
            _w.configure(state="disabled")
        elif readonly:
            try:
                _w.configure(state="readonly")
            except Exception:
                _w.configure(state="normal")
        else:
            _w.configure(state="normal")
    widget.state = state  # type: ignore[attr-defined]


def enable_acrylic_blur(root) -> bool:
    """Try real Windows acrylic / blur-behind on the root window.

    Returns True if a blur path succeeded. Always safe: wrapped in try/except
    and a solid dark background remains so the UI stays readable if blur fails,
    the host is not Windows, or CTk's frame conflicts with acrylic.
    """
    if not sys.platform.startswith("win"):
        return False
    try:
        import ctypes
        from ctypes import wintypes

        root.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(int(root.winfo_id()))
        if not hwnd:
            hwnd = int(root.winfo_id())

        class ACCENTPOLICY(ctypes.Structure):
            _fields_ = [
                ("AccentState", ctypes.c_int),
                ("AccentFlags", ctypes.c_int),
                ("GradientColor", ctypes.c_uint),
                ("AnimationId", ctypes.c_int),
            ]

        class WINDOWCOMPOSITIONATTRIBDATA(ctypes.Structure):
            _fields_ = [
                ("Attribute", ctypes.c_int),
                ("Data", ctypes.c_void_p),
                ("SizeOfData", ctypes.c_size_t),
            ]

        accent = ACCENTPOLICY()
        accent.AccentState = 4  # ACCENT_ENABLE_ACRYLICBLURBEHIND
        accent.AccentFlags = 2
        accent.GradientColor = (0xCC << 24) | (0x10 << 16) | (0x0C << 8) | 0x0A
        accent.AnimationId = 0
        root._lh_accent_policy = accent  # type: ignore[attr-defined]

        data = WINDOWCOMPOSITIONATTRIBDATA()
        data.Attribute = 19  # WCA_ACCENT_POLICY
        data.Data = ctypes.addressof(accent)
        data.SizeOfData = ctypes.sizeof(accent)
        root._lh_accent_data = data  # type: ignore[attr-defined]

        set_comp = ctypes.windll.user32.SetWindowCompositionAttribute
        set_comp.argtypes = [wintypes.HWND, ctypes.POINTER(WINDOWCOMPOSITIONATTRIBDATA)]
        set_comp.restype = wintypes.BOOL
        if set_comp(wintypes.HWND(hwnd), ctypes.byref(data)):
            return True

        class DWM_BLURBEHIND(ctypes.Structure):
            _fields_ = [
                ("dwFlags", ctypes.c_uint),
                ("fEnable", ctypes.c_bool),
                ("hRgnBlur", wintypes.HRGN),
                ("fTransitionOnMaximized", ctypes.c_bool),
            ]

        bb = DWM_BLURBEHIND()
        bb.dwFlags = 0x1
        bb.fEnable = True
        bb.hRgnBlur = None
        bb.fTransitionOnMaximized = False
        ok = ctypes.windll.dwmapi.DwmEnableBlurBehindWindow(hwnd, ctypes.byref(bb))
        return bool(ok == 0)
    except Exception:
        return False


def apply_ctk_theme(root) -> dict:
    """Configure customtkinter dark mode + resolve fonts. Returns theme info."""
    global TITLE_FONT, MONO_FONT, BODY_FONT
    import customtkinter as ctk

    BODY_FONT = _pick_font(("Segoe UI", "Arial"), "Segoe UI", root)
    TITLE_FONT = _pick_font(
        ("Cascadia Mono", "Cascadia Code", "Consolas", "Courier New"),
        "Consolas" if sys.platform.startswith("win") else "Courier", root)
    MONO_FONT = TITLE_FONT if sys.platform.startswith("win") else _pick_font(
        ("Cascadia Mono", "Courier New", "Courier"), "Courier", root)

    try:
        ctk.set_appearance_mode("dark")
    except Exception:
        pass
    try:
        # Base theme; per-widget colors override to our neon palette.
        ctk.set_default_color_theme("dark-blue")
    except Exception:
        pass

    try:
        root.configure(fg_color=BG)
    except Exception:
        try:
            root.configure(bg=BG)
        except Exception:
            pass

    return {
        "bg": BG, "panel": PANEL, "accent": ACCENT, "title_font": TITLE_FONT,
        "body_font": BODY_FONT, "mono_font": MONO_FONT,
    }


class App:
    """The one-window UI. All widgets live here; logic lives in the helpers."""

    def __init__(self, root=None) -> None:
        import tkinter as tk
        import customtkinter as ctk
        self.tk = tk
        self.ctk = ctk
        # Tests may pass a plain tk.Tk(); otherwise use a CTk root.
        if root is None:
            ctk.set_appearance_mode("dark")
            self.root = ctk.CTk()
        else:
            self.root = root
        self.root.title(APP_TITLE)
        try:
            self.root.minsize(680, 700)
        except Exception:
            pass
        self.root.geometry("760x940")
        # Visual-only: CTk dark neon theme + optional Windows acrylic glass.
        self.theme_info = apply_ctk_theme(self.root)
        self.acrylic_enabled = enable_acrylic_blur(self.root)
        self.root.after(120, self._retry_acrylic)
        self.paths = gui_paths()
        self.model = ProgressModel()
        self.q: "queue.Queue[tuple]" = queue.Queue()
        self.runner = ProcessRunner(lambda ln: self.q.put(("line", ln)),
                                    lambda rc, st: self.q.put(("exit", rc, st)))
        self.ai = AIStatus()
        self.log_lines = 0
        self.log_visible = False

        self.url_var = tk.StringVar()
        self.auth_var = tk.BooleanVar(value=False)
        self.speed_var = tk.StringVar(value=DEFAULT_SCAN_SPEED)
        self.model_var = tk.StringVar(value=DEFAULT_MODEL)
        self.ai_text = tk.StringVar(value="Checking...")
        self.msg_var = tk.StringVar(value="Enter a website address to begin.")
        self.err_var = tk.StringVar(value="")
        # logged-in users (optional)
        self.sess_file_var = tk.StringVar(value="")
        self.sess_status_var = tk.StringVar(value="")
        self.sess_summary_var = tk.StringVar(value="")
        self.pick_a_var = tk.StringVar(value=session_ui.NO_USER)
        self.pick_b_var = tk.StringVar(value=session_ui.NO_USER)
        self.manual_a_var = tk.StringVar(value="")
        self.manual_b_var = tk.StringVar(value="")
        self.name_a_var = tk.StringVar(value="userA")
        self.name_b_var = tk.StringVar(value="userB")
        self.show_secrets_var = tk.BooleanVar(value=False)
        self.cookie_name_var = tk.StringVar(value=session_ui.DEFAULT_COOKIE_NAME)
        self.manual_visible = False
        self.loaded_sessions: Dict[str, object] = {}
        self.session_files: List[str] = []
        self._build()
        self.auth_var.trace_add("write", lambda *_: self._sync_buttons())
        self.url_var.trace_add("write", lambda *_: self.err_var.set(""))
        self._cleanup_run_sessions()          # leftovers from a crashed run
        self.reload_sessions()
        for v in (self.pick_a_var, self.pick_b_var, self.manual_a_var, self.manual_b_var,
                  self.name_a_var, self.name_b_var, self.cookie_name_var):
            v.trace_add("write", lambda *_: self._update_session_summary())
        self._update_session_summary()
        self._sync_buttons()
        self.refresh_ai()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(100, self._poll)
        self.root.after(20000, self._periodic_ai)

    # ---- layout
    def _build(self) -> None:
        ctk = self.ctk
        pad_x = 22
        outer = ctk.CTkScrollableFrame(self.root, fg_color=BG, corner_radius=0,
                                      scrollbar_button_color=BORDER,
                                      scrollbar_button_hover_color=ACCENT_DIM)
        outer.pack(fill="both", expand=True, padx=0, pady=0)
        self._outer = outer

        title_font = ctk.CTkFont(family=TITLE_FONT, size=22, weight="bold")
        body = ctk.CTkFont(family=BODY_FONT, size=13)
        body_bold = ctk.CTkFont(family=BODY_FONT, size=13, weight="bold")
        small = ctk.CTkFont(family=BODY_FONT, size=12)
        mono_small = ctk.CTkFont(family=MONO_FONT, size=12)

        ctk.CTkLabel(outer, text="\u2b21  " + APP_TITLE, font=title_font,
                     text_color=ACCENT, anchor="w"
                     ).pack(anchor="w", padx=pad_x, pady=(18, 0))
        ctk.CTkLabel(outer, font=small, text_color=MUTED, anchor="w",
                     text="Authorized-target hunter  \u00b7  IDOR / access bugs  \u00b7  report draft"
                     ).pack(anchor="w", padx=pad_x, pady=(2, 14))

        ctk.CTkLabel(outer, text="Website to test", font=body_bold,
                     text_color=TEXT, anchor="w").pack(anchor="w", padx=pad_x)
        self.entry = ctk.CTkEntry(
            outer, textvariable=self.url_var, height=40, corner_radius=10,
            fg_color=INPUT_BG, border_color=BORDER, border_width=1,
            text_color=TEXT, placeholder_text="https://example.com",
            font=body)
        self.entry.pack(fill="x", padx=pad_x, pady=(6, 0))
        self.entry.bind("<Return>", lambda _e: self.on_start())
        _attach_ttk_state(self.entry)
        ctk.CTkLabel(outer, font=small, text_color=MUTED, anchor="w",
                     text="Example: https://example.com  —  only this site (and its "
                          "subdomains) will be tested."
                     ).pack(anchor="w", padx=pad_x, pady=(4, 0))
        ctk.CTkLabel(outer, textvariable=self.err_var, font=small,
                     text_color=DANGER, anchor="w"
                     ).pack(anchor="w", padx=pad_x, pady=(2, 0))

        self.auth_cb = ctk.CTkCheckBox(
            outer, text="I am authorized to test this target",
            variable=self.auth_var, onvalue=True, offvalue=False,
            font=body, text_color=TEXT, fg_color=ACCENT,
            hover_color=ACCENT_DIM, border_color=BORDER,
            checkmark_color=BG)
        self.auth_cb.pack(anchor="w", padx=pad_x, pady=(10, 12))
        _attach_ttk_state(self.auth_cb)

        self._build_sessions(outer)

        # AI helper row
        ai = ctk.CTkFrame(outer, fg_color="transparent")
        ai.pack(fill="x", padx=pad_x, pady=(0, 8))
        ctk.CTkLabel(ai, text="AI helper:", font=body_bold, text_color=TEXT
                     ).pack(side="left")
        self.ai_label = ctk.CTkLabel(ai, textvariable=self.ai_text, font=small,
                                     text_color=MUTED)
        self.ai_label.pack(side="left", padx=(8, 12))
        ctk.CTkLabel(ai, text="Model:", font=small, text_color=MUTED).pack(side="left")
        self.model_box = ctk.CTkComboBox(
            ai, variable=self.model_var, width=200, height=32,
            values=[DEFAULT_MODEL], state="disabled",
            fg_color=INPUT_BG, border_color=BORDER, button_color=PANEL,
            button_hover_color=ACCENT_DIM, dropdown_fg_color=PANEL,
            dropdown_hover_color="#1c2733", dropdown_text_color=TEXT,
            text_color=TEXT, font=small, corner_radius=8)
        self.model_box.pack(side="left", padx=8)
        _attach_ttk_state(self.model_box)
        self.ai_refresh = ctk.CTkButton(
            ai, text="Refresh", width=88, height=32, corner_radius=8,
            fg_color=PANEL, hover_color="#1c2733", border_width=1,
            border_color=BORDER, text_color=TEXT, font=small,
            command=self.refresh_ai)
        self.ai_refresh.pack(side="left")
        _attach_ttk_state(self.ai_refresh)

        # Scan speed
        speed = ctk.CTkFrame(outer, fg_color="transparent")
        speed.pack(fill="x", padx=pad_x, pady=(4, 2))
        ctk.CTkLabel(speed, text="Scan speed:", font=body_bold, text_color=TEXT
                     ).pack(side="left")
        self.speed_box = ctk.CTkComboBox(
            speed, variable=self.speed_var, width=140, height=32,
            values=list(SCAN_SPEED_CHOICES), state="readonly",
            fg_color=INPUT_BG, border_color=BORDER, button_color=PANEL,
            button_hover_color=ACCENT_DIM, dropdown_fg_color=PANEL,
            dropdown_hover_color="#1c2733", dropdown_text_color=TEXT,
            text_color=TEXT, font=small, corner_radius=8)
        self.speed_box.pack(side="left", padx=8)
        _attach_ttk_state(self.speed_box)
        ctk.CTkLabel(outer, font=small, text_color=MUTED, anchor="w",
                     justify="left", wraplength=680, text=SCAN_SPEED_HINT
                     ).pack(anchor="w", padx=pad_x, pady=(0, 10))

        # Primary actions
        btns = ctk.CTkFrame(outer, fg_color="transparent")
        btns.pack(fill="x", padx=pad_x, pady=(4, 12))
        self.start_btn = ctk.CTkButton(
            btns, text="Start", width=120, height=40, corner_radius=10,
            fg_color=ACCENT, hover_color=ACCENT_DIM, text_color=BG,
            font=body_bold, command=self.on_start)
        self.start_btn.pack(side="left")
        _attach_ttk_state(self.start_btn)
        self.stop_btn = ctk.CTkButton(
            btns, text="Stop", width=100, height=40, corner_radius=10,
            fg_color="#2a1518", hover_color="#3d1c22", border_width=1,
            border_color=DANGER, text_color=DANGER, font=body_bold,
            command=self.on_stop)
        self.stop_btn.pack(side="left", padx=10)
        _attach_ttk_state(self.stop_btn)
        self.open_btn = ctk.CTkButton(
            btns, text="Open report", width=130, height=40, corner_radius=10,
            fg_color=PANEL, hover_color="#1c2733", border_width=1,
            border_color=BORDER, text_color=TEXT, font=body,
            command=self.on_open_report)
        self.open_btn.pack(side="right")
        _attach_ttk_state(self.open_btn)

        # Glass Progress card
        box = ctk.CTkFrame(outer, fg_color=PANEL, corner_radius=14,
                           border_width=1, border_color=BORDER)
        box.pack(fill="x", padx=pad_x, pady=6, ipady=6)
        ctk.CTkLabel(box, text="Progress", font=mono_small, text_color=ACCENT,
                     anchor="w").pack(anchor="w", padx=16, pady=(12, 6))
        self.step_widgets: Dict[str, Tuple[object, object]] = {}
        for key, label, _msg in STEPS:
            row = ctk.CTkFrame(box, fg_color="transparent")
            row.pack(fill="x", padx=14, pady=3)
            g = ctk.CTkLabel(row, text=GLYPH[PENDING], width=28,
                             text_color=COLOR[PENDING],
                             font=ctk.CTkFont(family=BODY_FONT, size=14, weight="bold"))
            g.pack(side="left")
            t = ctk.CTkLabel(row, text=label, font=body, text_color=TEXT, anchor="w")
            t.pack(side="left", padx=(4, 0))
            self.step_widgets[key] = (g, t)
        self.bar = ctk.CTkProgressBar(
            box, height=10, corner_radius=5, progress_color=ACCENT,
            fg_color=INPUT_BG, border_color=BORDER, border_width=0)
        self.bar.pack(fill="x", padx=16, pady=(10, 6))
        self.bar.set(0)
        ctk.CTkLabel(box, textvariable=self.msg_var, font=small, text_color=MUTED,
                     anchor="w", justify="left", wraplength=640
                     ).pack(anchor="w", padx=16, pady=(0, 14))

        self.adv_btn = ctk.CTkButton(
            outer, text="\u25b8 Show advanced log", height=32, corner_radius=8,
            fg_color="transparent", hover_color="#1c2733", border_width=0,
            text_color=MUTED, font=small, anchor="w",
            command=self.toggle_log)
        self.adv_btn.pack(anchor="w", padx=pad_x, pady=(10, 4))
        _attach_ttk_state(self.adv_btn)

        self.log_frame = ctk.CTkFrame(outer, fg_color="transparent")
        self.log = ctk.CTkTextbox(
            self.log_frame, height=180, corner_radius=10,
            fg_color=INPUT_BG, border_color=BORDER, border_width=1,
            text_color=LOG_FG, font=ctk.CTkFont(family=MONO_FONT, size=12),
            scrollbar_button_color=BORDER,
            scrollbar_button_hover_color=ACCENT_DIM,
            activate_scrollbars=True)
        self.log.pack(fill="both", expand=True)
        self.log.configure(state="disabled")

    def _build_sessions(self, outer) -> None:
        """Optional "Logged-in users" box: User A / User B for access checks."""
        ctk = self.ctk
        body = ctk.CTkFont(family=BODY_FONT, size=13)
        body_bold = ctk.CTkFont(family=BODY_FONT, size=13, weight="bold")
        small = ctk.CTkFont(family=BODY_FONT, size=12)
        mono_small = ctk.CTkFont(family=MONO_FONT, size=12)

        box = ctk.CTkFrame(outer, fg_color=PANEL, corner_radius=14,
                           border_width=1, border_color=BORDER)
        box.pack(fill="x", padx=22, pady=(0, 12), ipady=4)
        ctk.CTkLabel(box, text="Logged-in users (optional)", font=mono_small,
                     text_color=ACCENT, anchor="w"
                     ).pack(anchor="w", padx=16, pady=(12, 4))
        ctk.CTkLabel(box, font=small, text_color=MUTED, anchor="w", justify="left",
                     wraplength=660,
                     text="To test whether one user can reach another user's data, pick "
                          "two accounts you own on this site. Leave both on \"(none)\" "
                          "to test without logging in. Logins are only sent to the "
                          "website above."
                     ).pack(anchor="w", padx=16, pady=(0, 8))

        frow = ctk.CTkFrame(box, fg_color="transparent")
        frow.pack(fill="x", padx=16, pady=2)
        ctk.CTkLabel(frow, text="Saved logins:", width=100, anchor="w",
                     font=small, text_color=TEXT).pack(side="left")
        self.sess_file_box = ctk.CTkComboBox(
            frow, variable=self.sess_file_var, height=32, state="readonly",
            values=[""],
            command=lambda _v: self._load_chosen_file(),
            fg_color=INPUT_BG, border_color=BORDER, button_color="#1a222d",
            button_hover_color=ACCENT_DIM, dropdown_fg_color=PANEL,
            dropdown_hover_color="#1c2733", dropdown_text_color=TEXT,
            text_color=TEXT, font=small, corner_radius=8)
        self.sess_file_box.pack(side="left", fill="x", expand=True, padx=(0, 8))
        _attach_ttk_state(self.sess_file_box)
        self.sess_browse = ctk.CTkButton(
            frow, text="Browse...", width=96, height=32, corner_radius=8,
            fg_color="#1a222d", hover_color="#1c2733", border_width=1,
            border_color=BORDER, text_color=TEXT, font=small,
            command=self.on_browse_sessions)
        self.sess_browse.pack(side="left", padx=(0, 6))
        _attach_ttk_state(self.sess_browse)
        self.sess_reload = ctk.CTkButton(
            frow, text="Reload", width=80, height=32, corner_radius=8,
            fg_color="#1a222d", hover_color="#1c2733", border_width=1,
            border_color=BORDER, text_color=TEXT, font=small,
            command=self.reload_sessions)
        self.sess_reload.pack(side="left")
        _attach_ttk_state(self.sess_reload)
        ctk.CTkLabel(box, textvariable=self.sess_status_var, font=small,
                     text_color=MUTED, anchor="w", justify="left", wraplength=660
                     ).pack(anchor="w", padx=16, pady=(4, 2))

        self.pick_boxes = []
        for label, var in (("User A (baseline):", self.pick_a_var),
                           ("User B (compare):", self.pick_b_var)):
            row = ctk.CTkFrame(box, fg_color="transparent")
            row.pack(fill="x", padx=16, pady=3)
            ctk.CTkLabel(row, text=label, width=140, anchor="w",
                         font=small, text_color=TEXT).pack(side="left")
            cb = ctk.CTkComboBox(
                row, variable=var, width=220, height=32, state="readonly",
                values=[session_ui.NO_USER],
                command=lambda _v: self._update_session_summary(),
                fg_color=INPUT_BG, border_color=BORDER, button_color="#1a222d",
                button_hover_color=ACCENT_DIM, dropdown_fg_color=PANEL,
                dropdown_hover_color="#1c2733", dropdown_text_color=TEXT,
                text_color=TEXT, font=small, corner_radius=8)
            cb.pack(side="left")
            _attach_ttk_state(cb)
            self.pick_boxes.append(cb)

        self.manual_btn = ctk.CTkButton(
            box, text="\u25b8 Paste a login instead", height=30, corner_radius=8,
            fg_color="transparent", hover_color="#1c2733", text_color=MUTED,
            font=small, anchor="w", command=self.toggle_manual)
        self.manual_btn.pack(anchor="w", padx=16, pady=(8, 0))
        _attach_ttk_state(self.manual_btn)

        self.manual_frame = ctk.CTkFrame(box, fg_color="transparent")
        ctk.CTkLabel(self.manual_frame, font=small, text_color=MUTED, anchor="w",
                     justify="left", wraplength=640,
                     text="Paste what your browser sends when you are logged in: a cookie "
                          "string (name=value; name2=value2), a single cookie value, a "
                          "Bearer token, or a header such as X-Api-Key: 123. A pasted "
                          "login is used instead of the saved one for that user and is "
                          "never saved to disk."
                     ).grid(row=0, column=0, columnspan=3, sticky="w", pady=(2, 6))
        self.manual_entries = []
        self.secret_entries = []
        for r, (label, name_var, val_var) in enumerate((
                ("User A", self.name_a_var, self.manual_a_var),
                ("User B", self.name_b_var, self.manual_b_var)), start=1):
            ctk.CTkLabel(self.manual_frame, text=label, font=small, text_color=TEXT
                         ).grid(row=r, column=0, sticky="w", padx=(0, 8))
            ne = ctk.CTkEntry(self.manual_frame, textvariable=name_var, width=110,
                              height=30, corner_radius=8, fg_color=INPUT_BG,
                              border_color=BORDER, text_color=TEXT, font=small)
            ne.grid(row=r, column=1, padx=6, pady=3)
            ve = ctk.CTkEntry(self.manual_frame, textvariable=val_var, width=320,
                              height=30, corner_radius=8, fg_color=INPUT_BG,
                              border_color=BORDER, text_color=TEXT, font=small,
                              show="\u2022")
            ve.grid(row=r, column=2, sticky="ew", pady=3)
            _attach_ttk_state(ne)
            _attach_ttk_state(ve)
            self.manual_entries += [ne, ve]
            self.secret_entries.append(ve)
        self.manual_frame.columnconfigure(2, weight=1)
        self.show_cb = ctk.CTkCheckBox(
            self.manual_frame, text="Show what I typed",
            variable=self.show_secrets_var, onvalue=True, offvalue=False,
            font=small, text_color=TEXT, fg_color=ACCENT,
            hover_color=ACCENT_DIM, border_color=BORDER, checkmark_color=BG,
            command=self._apply_show_secrets)
        self.show_cb.grid(row=3, column=2, sticky="w", pady=(4, 0))
        _attach_ttk_state(self.show_cb)
        self.manual_entries.append(self.show_cb)
        ctk.CTkLabel(self.manual_frame, text="Name for a lone cookie value:",
                     font=small, text_color=TEXT
                     ).grid(row=4, column=0, columnspan=2, sticky="w", pady=(4, 8))
        ce = ctk.CTkEntry(self.manual_frame, textvariable=self.cookie_name_var,
                          width=140, height=30, corner_radius=8, fg_color=INPUT_BG,
                          border_color=BORDER, text_color=TEXT, font=small)
        ce.grid(row=4, column=2, sticky="w", pady=(4, 8))
        _attach_ttk_state(ce)
        self.manual_entries.append(ce)

        ctk.CTkLabel(box, textvariable=self.sess_summary_var, font=body_bold,
                     text_color=ACCENT, anchor="w", justify="left", wraplength=660
                     ).pack(anchor="w", padx=16, pady=(8, 14))

    def _retry_acrylic(self) -> None:
        """Second chance at Windows acrylic once the frame is mapped."""
        if not self.acrylic_enabled:
            self.acrylic_enabled = enable_acrylic_blur(self.root)

    # ---- logged-in users
    def toggle_manual(self) -> None:
        self.manual_visible = not self.manual_visible
        if self.manual_visible:
            self.manual_frame.pack(fill="x", padx=10, pady=(2, 0), after=self.manual_btn)
            self.manual_btn.configure(text="\u25be Hide pasted logins")
            self.root.update_idletasks()        # make room so Start/Progress stay visible
            need = self.root.winfo_reqheight()
            if need > self.root.winfo_height():
                self.root.geometry(f"{self.root.winfo_width()}x{need}")
        else:
            self.manual_frame.pack_forget()
            self.manual_btn.configure(text="\u25b8 Paste a login instead")

    def _apply_show_secrets(self) -> None:
        ch = "" if self.show_secrets_var.get() else "\u2022"
        for e in self.secret_entries:
            e.configure(show=ch)

    def reload_sessions(self) -> None:
        """Look for saved sessions files again (keeps the current choice if possible)."""
        self.session_files = session_ui.discover_session_files(
            session_search_dirs(self.paths["base"]))
        self.sess_file_box.configure(values=self.session_files)
        cur = self.sess_file_var.get()
        if cur and (cur in self.session_files or os.path.isfile(cur)):
            pass
        elif self.session_files:
            self.sess_file_var.set(self.session_files[0])
        else:
            self.sess_file_var.set("")
        self._load_chosen_file()

    def on_browse_sessions(self) -> None:
        from tkinter import filedialog
        path = filedialog.askopenfilename(
            title="Choose a saved logins file",
            filetypes=[("Logins file", "*.json *.txt"), ("All files", "*.*")])
        if path:
            if path not in self.session_files:
                self.session_files.append(path)
                self.sess_file_box.configure(values=self.session_files)
            self.sess_file_var.set(path)
            self._load_chosen_file()

    def _load_chosen_file(self) -> None:
        path = self.sess_file_var.get()
        names: List[str] = []
        if not path:
            self.loaded_sessions = {}
            self.sess_status_var.set(
                "No saved logins file found. Use Browse..., or paste a login below.")
        else:
            try:
                self.loaded_sessions = session_ui.load_named_sessions(
                    path, self.cookie_name_var.get() or session_ui.DEFAULT_COOKIE_NAME)
                names = list(self.loaded_sessions)
                self.sess_status_var.set(
                    f"Found {len(names)} saved user{'s' if len(names) != 1 else ''}: "
                    + ", ".join(names) + ".")
            except SessionError as exc:
                self.loaded_sessions = {}
                self.sess_status_var.set(f"Could not use that file: {exc}")
        values = [session_ui.NO_USER] + names
        for cb, var in zip(self.pick_boxes, (self.pick_a_var, self.pick_b_var)):
            cb.configure(values=values)
            if var.get() not in values:
                var.set(session_ui.NO_USER)
        self._update_session_summary()

    def current_plan(self) -> "session_ui.SessionPlan":
        """Validate the A / B choices. Raises SessionError (English)."""
        return session_ui.build_plan(
            session_ui.SlotInput(self.pick_a_var.get(), self.manual_a_var.get(),
                                 self.name_a_var.get()),
            session_ui.SlotInput(self.pick_b_var.get(), self.manual_b_var.get(),
                                 self.name_b_var.get()),
            self.loaded_sessions,  # type: ignore[arg-type]
            self.cookie_name_var.get() or session_ui.DEFAULT_COOKIE_NAME)

    def _update_session_summary(self) -> None:
        try:
            self.sess_summary_var.set(self.current_plan().summary())
        except SessionError as exc:
            self.sess_summary_var.set(str(exc))

    # ---- state
    def _sync_buttons(self) -> None:
        running = self.runner.running
        self.start_btn.state(["!disabled"] if (self.auth_var.get() and not running)
                             else ["disabled"])
        self.stop_btn.state(["!disabled"] if running else ["disabled"])
        has_report = find_latest_report(self.paths["out_dir"]) is not None
        self.open_btn.state(["!disabled"] if has_report else ["disabled"])
        self.entry.state(["disabled"] if running else ["!disabled"])
        self.auth_cb.state(["disabled"] if running else ["!disabled"])
        for w in (self.sess_browse, self.sess_reload, self.manual_btn, *self.manual_entries):
            w.state(["disabled"] if running else ["!disabled"])
        self.sess_file_box.state(["disabled"] if running else ["!disabled", "readonly"])
        self.speed_box.state(["disabled"] if running else ["!disabled", "readonly"])
        for cb in self.pick_boxes:
            cb.state(["disabled"] if running else ["!disabled", "readonly"])

    def _render_steps(self) -> None:
        for key, _label, st in self.model.steps():
            g, t = self.step_widgets[key]
            g.configure(text=GLYPH[st], text_color=COLOR[st])
        try:
            self.bar.set(max(0.0, min(1.0, self.model.percent() / 100.0)))
        except Exception:
            pass
        self.msg_var.set(self.model.current_message())

    # ---- AI helper
    def refresh_ai(self) -> None:
        def work():
            self.q.put(("ai", check_ai_helper()))
        threading.Thread(target=work, daemon=True).start()

    def _periodic_ai(self) -> None:
        if not self.runner.running:
            self.refresh_ai()
        self.root.after(20000, self._periodic_ai)

    def _apply_ai(self, st: AIStatus) -> None:
        self.ai = st
        if st.online:
            self.ai_text.set("Online")
            self.ai_label.configure(text_color=ACCENT)
            if st.models:
                self.model_box.configure(values=st.models, state="readonly")
                if self.model_var.get() not in st.models:
                    self.model_var.set(pick_model(st, self.model_var.get() or DEFAULT_MODEL))
            else:
                self.model_box.configure(values=[DEFAULT_MODEL], state="disabled")
                self.ai_text.set("Online (no models installed)")
        else:
            self.ai_text.set("Offline - checks still run with built-in rules")
            self.ai_label.configure(text_color=DANGER)
            self.model_box.configure(values=[DEFAULT_MODEL], state="disabled")

    # ---- actions
    def on_start(self) -> None:
        if self.runner.running or not self.auth_var.get():
            return
        try:
            url, host = normalize_target(self.url_var.get())
        except ValueError as exc:
            self.err_var.set(str(exc))
            return
        p = self.paths
        try:
            write_scope_config(host, p["config"])
            os.makedirs(p["out_dir"], exist_ok=True)
        except (OSError, ValueError) as exc:
            self.err_var.set(f"Could not prepare the run: {exc}")
            return
        try:
            plan = self.current_plan()
        except SessionError as exc:
            self.err_var.set(str(exc))
            return
        sess_kw: Dict[str, Optional[str]] = {}
        if plan.count:
            try:
                files = session_ui.write_run_sessions(
                    plan, os.path.join(os.path.dirname(p["config"]), "run"))
            except (SessionError, OSError) as exc:
                self.err_var.set(f"Could not prepare the logged-in users: {exc}")
                return
            sess_kw = {"session_a": files.get("a"), "session_b": files.get("b"),
                       "name_a": plan.a.name if plan.a else None,
                       "name_b": plan.b.name if plan.b else None}
        cmd = build_command(url, p["config"], p["out_dir"], p["memory_dir"],
                            scan_speed=self.speed_var.get(), **sess_kw)
        env = ai_env(self.ai, self.model_var.get())
        self.model.reset()
        self._clear_log()
        self._log(f"$ {' '.join(cmd)}")
        if plan.count:
            self._log("Logged-in users for this run: "
                      + ", ".join(u.name for u in (plan.a, plan.b) if u)
                      + " (names only; login values are never shown).")
        self.err_var.set("")
        try:
            self.runner.start(cmd, env=env, cwd=p["base"] if os.path.isdir(p["base"]) else None)
        except Exception as exc:
            self._cleanup_run_sessions()
            self.err_var.set(f"Could not start: {exc}")
            return
        self.msg_var.set("Getting ready...")
        self._render_steps()
        self._sync_buttons()

    def _cleanup_run_sessions(self) -> None:
        session_ui.cleanup_run_sessions(
            os.path.join(os.path.dirname(self.paths["config"]), "run"))

    def on_stop(self) -> None:
        if self.runner.running:
            self.msg_var.set("Stopping...")
            self.runner.stop()

    def on_open_report(self) -> None:
        path = find_latest_report(self.paths["out_dir"])
        if not path:
            self.err_var.set("No report yet. Run a check first.")
            return
        if not open_path(path):
            self.err_var.set(f"Could not open the report automatically. "
                             f"It is saved at: {path}")

    def toggle_log(self) -> None:
        self.log_visible = not self.log_visible
        if self.log_visible:
            self.log_frame.pack(fill="both", expand=True, padx=22, pady=(0, 16))
            self.adv_btn.configure(text="\u25be Hide advanced log")
        else:
            self.log_frame.pack_forget()
            self.adv_btn.configure(text="\u25b8 Show advanced log")

    def _on_close(self) -> None:
        if self.runner.running:
            from tkinter import messagebox
            if not messagebox.askyesno(APP_TITLE, "A check is still running. "
                                       "Stop it and close the app?"):
                return
            self.runner.stop(grace=2.0)
        self._cleanup_run_sessions()
        self.root.destroy()

    # ---- log
    def _clear_log(self) -> None:
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")
        self.log_lines = 0

    def _log(self, line: str) -> None:
        self.log.configure(state="normal")
        self.log.insert("end", line + "\n")
        self.log_lines += 1
        if self.log_lines > MAX_LOG_LINES:
            self.log.delete("1.0", f"{self.log_lines - MAX_LOG_LINES + 1}.0")
            self.log_lines = MAX_LOG_LINES
        self.log.see("end")
        self.log.configure(state="disabled")

    # ---- event pump (UI thread only)
    def _poll(self) -> None:
        changed = False
        try:
            while True:
                item = self.q.get_nowait()
                kind = item[0]
                if kind == "line":
                    self._log(item[1])
                    changed |= self.model.feed(item[1])
                elif kind == "exit":
                    self._cleanup_run_sessions()
                    self.model.finish(item[1], item[2])
                    self._log(f"[process ended with code {item[1]}"
                              f"{', stopped by user' if item[2] else ''}]")
                    changed = True
                    self._sync_buttons()
                elif kind == "ai":
                    self._apply_ai(item[1])
        except queue.Empty:
            pass
        if changed:
            self._render_steps()
        self.root.after(100, self._poll)

    def run(self) -> None:
        self.root.mainloop()


def main(argv: Optional[Sequence[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "--cli":        # packaged app re-invokes itself as the CLI
        from .cli import main as cli_main
        return int(cli_main(argv[1:]) or 0)
    try:
        App().run()
    except Exception as exc:     # e.g. no display / Tk missing
        print(f"LogicHound could not open its window: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
