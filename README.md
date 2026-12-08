# LogicHound

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg?logo=python&logoColor=white)](https://www.python.org/)
[![Tests: 356 passing](https://img.shields.io/badge/tests-356%20passing-brightgreen.svg)](#tests)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)
[![Release](https://img.shields.io/github/v/release/botis12/LogicHound?label=release&color=orange)](https://github.com/botis12/LogicHound/releases)

**Guard-first, detection-first security scanner for IDOR / broken access control and other web bug classes — built for authorized bug-bounty testing.**

LogicHound replays requests you are authorized to make as several identities (a
baseline user, other logged-in users, and an unauthenticated client), diffs the
responses, and runs a set of modular **detection packs**. It flags likely issues
for a human to verify and turns them into bounty-style Markdown report drafts.
Use it from the **CLI** or the **desktop GUI**.

## Why LogicHound

- **Scope is enforced, not suggested.** A hard allowlist (`logichound/guard.py`)
  checks every outbound request, and nothing runs without `--i-am-authorized`.
  Out-of-scope hosts are refused, and there is deliberately no bypass.
- **Detection-first, human-verified.** LogicHound replays requests you are
  authorized to make as several identities and diffs the responses. It flags
  *likely* IDOR / access-control issues with confidence scores and
  false-positive filtering. It never autonomously exploits anything.
- **From lead to report.** Findings become bounty-style Markdown report drafts
  (HackerOne / Bugcrowd layout, secrets redacted), tracked in a findings memory
  so known false positives stay filtered.

![LogicHound demo: the authorization gate refuses a run without --i-am-authorized; a dry-run lists the in-scope endpoints and skips an out-of-scope URL without sending requests; the scope guard accepts an in-scope target and refuses an out-of-scope one](docs/demo.png)

*Offline demo using `config.example.yaml` and `urls.example.txt`: the
authorization gate, a dry-run (no requests sent) and the scope guard.*

> [!WARNING]
> ## Responsible / Authorized use only
>
> - Run LogicHound **only against systems you own or are explicitly authorized to
>   test**: your own labs, or hosts that a bug-bounty program lists **in writing**
>   as in scope. Follow that program's rules (some programs forbid automated
>   scanning entirely).
> - The tool **refuses to start without `--i-am-authorized`**.
> - The built-in **scope guard** is a hard allowlist: every outbound request must
>   target a host in the configured `scope`. Anything else is refused. There is
>   deliberately no bypass.
> - **Detection-first:** LogicHound flags *likely* issues for **manual
>   verification**. It does not autonomously exploit, exfiltrate data, or change
>   state. Every finding is a lead, not proof — verify it by hand before you
>   report it.
> - Unauthorized testing of computer systems is illegal. You are responsible for
>   how you use this software.

---

## Features

### 7 detection packs (`logichound/packs/`)

| Pack | What it looks for | Safety limits |
|------|-------------------|---------------|
| `idor` | Multi-account IDOR / broken access control: the same endpoint replayed as other users and unauthenticated, flagging near-identical HTTP 200 responses | Read-only replays of requests you are authorized to make |
| `open_redirect` | Redirect-like parameters (`redirect`, `next`, `return`, …) that send the browser to a benign external marker | Marker host `example.com`, never contacted |
| `access_control` | Privileged-looking paths (`admin`, `dashboard`, …) reachable without authentication | GET only, no privilege escalation |
| `ssrf` | URL/host parameters where the server appears to fetch a benign external marker, compared with a control value | Never targets internal ranges or cloud metadata |
| `broken_auth` | Weak session handling: session cookies missing `Secure`/`HttpOnly`/`SameSite`, predictable tokens, session-fixation smell | Observes `Set-Cookie` only; no brute force |
| `mass_assignment` | A neutral extra field (`logichound_probe`) reflected/accepted by the server | Innocuous marker field, GET only |
| `business_logic` | Harmless altered price/quantity values accepted and reflected | GET only, never places orders |

### Scope, noise control and reporting

- **Scope guard allowlist** (`logichound/guard.py`) — every request is checked
  against `scope`; subdomains of an allowlisted host are allowed, look-alikes are not.
- **`--i-am-authorized` gate** — required before any live run.
- **False-positive filtering + confidence scoring** (`logichound/packs/fp_filter.py`)
  — scores each finding 0.0–1.0, drops known noise (static assets, login/deny
  pages, latency-only race notes) and de-duplicates; findings below
  `MIN_CONFIDENCE` (default `0.25`) are suppressed. Public pages served
  identically to anonymous visitors are labelled `PUBLIC`, not IDOR.
- **Bounty-ready report drafts** — English Markdown per finding (Title, Summary,
  Steps to reproduce, Impact, Severity suggestion, Evidence, Suggested
  remediation) in a HackerOne / Bugcrowd-style layout, with secrets redacted.
- **Findings memory** — past findings and analyst notes, with statuses
  (`new`, `confirmed`, `false-positive`, `reported`, `fixed`) so known false
  positives are filtered and duplicates ranked last.
- **Optional AI triage / polishing** — works with any OpenAI-compatible endpoint
  (including a local Ollama); fully offline heuristic mode by default.
- **Optional ecosystem run** — chains `katana` (crawl) and `nuclei` (templates)
  when they are installed and on `PATH`; missing tools are skipped.
- **CLI + desktop GUI** — one-window desktop app (tkinter + customtkinter) that
  wraps the same ecosystem run, with an authorization checkbox.

---

## Install

Requires **Python 3.10+** (developed on 3.12/3.13).

```bash
git clone https://github.com/botis12/LogicHound.git
cd LogicHound

python -m venv .venv
# Linux/macOS:  source .venv/bin/activate
# Windows:      .venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

Run it as a module from the repository root (the folder that contains the
`logichound/` package):

```bash
python -m logichound --help
```

`katana`, `nuclei`, `arjun` and `ffuf` are optional external tools used by
`--ecosystem` / `--discover`. They are not bundled; if one is missing, that
stage is skipped with a note.

## Configuration

Copy the example config and edit it:

```bash
cp config.example.yaml config.yaml      # Windows: copy config.example.yaml config.yaml
```

- `scope:` — the hard allowlist of hosts you are authorized to test.
- `rate_limit`, `timeout`, `verify_tls` — polite request settings.
- `users:` / `accounts:` / `auth:` — the identities to replay (baseline first).
  Keep cookies, tokens and passwords in `config.yaml` (git-ignored) — never on
  the command line. Paths under a `secrets/` folder are refused.
- `ecosystem:` — optional `katana`/`nuclei` settings.

`config.yaml` is excluded by `.gitignore`; only `config.example.yaml`
(placeholders only) is tracked.

## Quickstart (authorized lab)

`ginandjuice.shop` is PortSwigger's intentionally vulnerable demo shop and an
authorized practice target. It is one of the known lab hosts that may be run
without a config file (scope = that host). Any other target needs a
`config.yaml` with it listed in `scope`.

```bash
# Pre-flight: one line, PREFLIGHT OK / FAIL
python -m logichound --preflight --ecosystem https://ginandjuice.shop

# Ecosystem run with detection packs + report draft (authorized lab only)
python -m logichound --ecosystem https://ginandjuice.shop --i-am-authorized \
    --nuclei-profile fast --logic-packs --report-draft
```

Output goes to `reports/ecosystem/` (or `--ecosystem-dir`):

- `ecosystem_report_<ts>.md` / `.json` — combined run summary
- `report_draft_<ts>.md` — English report draft to verify and edit

Classic URL-list scan (IDOR / access-control replay):

```bash
python -m logichound --config config.yaml --urls urls.ginandjuice.txt --dry-run --i-am-authorized
python -m logichound --config config.yaml --urls urls.ginandjuice.txt --i-am-authorized
```

`--dry-run` parses the config and URL list and shows the plan without sending
requests. Without `--i-am-authorized` the tool refuses to run.

Other useful modes (offline, no target requests):

```bash
python -m logichound --triage findings/ --i-am-authorized          # triage nuclei/sqlmap/logichound output
python -m logichound --triage findings/ --submissions --i-am-authorized   # HackerOne/Bugcrowd-style submission drafts
python -m logichound --list-memory                                 # list stored findings
python -m logichound --mark-finding FINGERPRINT --mark-status false-positive
```

### Desktop GUI

```bash
python -m logichound.gui      # or: python run_gui.py
```

Enter the target, tick **I am authorized to test this target** (Start stays
disabled until you do), optionally pick saved/pasted logins for User A / User B,
choose a scan speed and press **Start**. **Open report** opens the newest draft.

## Scope guard

The guard (`logichound/guard.py`) sits in front of **every** outbound request:

- A host matches if it equals an allowlist entry or is a subdomain of it
  (`example.com` allows `api.example.com`, but not `notexample.com` or
  `example.com.evil.com`).
- An empty allowlist refuses everything.
- URLs discovered by crawlers or `--discover` are dropped if out of scope.

### `hexstrike_guard.py` — pre-flight brake for external tools

`hexstrike_guard.py` applies the same allowlist **in front of any external
command** (for example a HexStrike invocation). It does not install or bundle
HexStrike. Check-only mode exits `0` for in-scope and `2` for out-of-scope; in
gate mode the wrapped command runs only if the target is in scope, and
`{target}` is replaced with the validated target.

```bash
# Check only
python hexstrike_guard.py --scope ginandjuice.shop --target https://ginandjuice.shop

# Gate a command
python hexstrike_guard.py --config config.yaml --target https://ginandjuice.shop -- <your-command> '{target}'
```

On Windows PowerShell, quote `'{target}'` with single quotes so PowerShell does
not treat the braces as a script block, and use `curl.exe` rather than `curl`.

## Tests

```bash
pip install pytest
python -m pytest -q
```

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for setup,
testing and pull-request guidelines, and [SECURITY.md](SECURITY.md) for reporting
vulnerabilities in LogicHound itself. Please:

1. Open an issue describing the bug or proposal before large changes.
2. Keep the safety properties intact: every request goes through the scope
   guard, probes stay benign and non-destructive, and nothing bypasses
   `--i-am-authorized`.
3. Add or update tests (`python -m pytest -q`).
4. Never commit secrets, real session cookies, `config.yaml`, or scan output.

Only submit detection ideas that are appropriate for **authorized** testing.

## Support / Sponsors

LogicHound is free and open source under the MIT license. If it helps your
authorized testing, you can support it:

- **Star the repo** — it helps other researchers find it.
- **Sponsor development:** [GitHub Sponsors for @botis12](https://github.com/sponsors/botis12)
  (the page may not be live yet).
- **Commercial licensing / paid support:** open a
  [GitHub Issue](https://github.com/botis12/LogicHound/issues) and we can discuss it.

## License

[MIT](LICENSE) © 2026 Michail Dionysopoulos (botis12)
