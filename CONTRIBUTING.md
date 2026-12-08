# Contributing to LogicHound

Thanks for your interest in LogicHound! Contributions of all sizes are welcome:
bug reports, documentation fixes, tests, new detection packs and false-positive
improvements.

> **Guiding principle:** LogicHound is **guard-first and detection-first**. It
> flags *likely* issues for a human to verify during **authorized** testing. It
> does not autonomously exploit anything. Please keep it that way.

## Code of conduct

Be respectful and constructive. Assume good intent, keep discussion focused on
the code, and help newcomers get started.

## Getting started

1. Fork the repository and clone your fork:
   ```bash
   git clone https://github.com/<your-username>/LogicHound.git
   cd LogicHound
   ```
2. Create a virtual environment and install dependencies:
   ```bash
   python -m venv .venv
   # Linux/macOS:  source .venv/bin/activate
   # Windows:      .venv\Scripts\Activate.ps1
   pip install -r requirements.txt pytest
   ```
3. Run the test suite (it is offline; it sends no requests to real targets):
   ```bash
   python -m pytest -q
   ```

## Making a change

1. Open an issue first for anything larger than a small fix, so the approach can
   be discussed before you spend time on it.
2. Create a branch from `main`: `git checkout -b my-change`.
3. Make your change and add or update tests for it.
4. Run `python -m pytest -q` and make sure everything passes.
5. Open a pull request against `main` and fill in the PR template.

## Safety requirements for contributions

Pull requests must keep these properties intact:

- **Scope guard:** every outbound request goes through the hard allowlist in
  `logichound/guard.py`. No code path may bypass it.
- **Authorization gate:** nothing sends live requests without
  `--i-am-authorized` (or the GUI authorization checkbox).
- **Benign probes only:** detection probes stay read-only / non-destructive and
  use innocuous markers. Do not add exploitation, data exfiltration,
  state-changing actions, brute force, or denial-of-service behaviour.
- **Secrets stay private:** never commit `config.yaml`, anything under
  `secrets/`, real session cookies or tokens, or scan output / reports. Use
  placeholders in tests and examples.
- **Authorized use only:** only propose detection ideas that are appropriate for
  testing systems you own or are explicitly authorized to test. Do not add
  targeting logic for specific third-party companies or production hosts.

## Reporting bugs and requesting features

- Bugs: use the [bug report template](.github/ISSUE_TEMPLATE/bug_report.md).
  Please remove cookies, tokens and personal data from any logs you attach.
- Ideas: use the [feature request template](.github/ISSUE_TEMPLATE/feature_request.md).
- Security vulnerabilities **in LogicHound itself**: see [SECURITY.md](SECURITY.md).
  Please do not open a public issue for them.

## License

By contributing, you agree that your contributions are licensed under the
[MIT License](LICENSE).
