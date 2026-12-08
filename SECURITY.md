# Security Policy

LogicHound is a guard-first, detection-first tool for **authorized** security
testing. We take the security of LogicHound itself seriously.

## Supported versions

| Version | Supported          |
|---------|--------------------|
| 1.0.x   | :white_check_mark: |

## Reporting a vulnerability in LogicHound

If you find a security vulnerability **in LogicHound itself**, for example:

- a way to bypass the scope guard allowlist or the `--i-am-authorized` gate,
- secrets (cookies, tokens, passwords) being written to reports, logs or memory,
- unsafe handling of configuration or input files (e.g. path traversal),
- a vulnerable dependency,

please report it **privately**:

1. **Preferred:** open a private report via
   [GitHub Security Advisories](https://github.com/botis12/LogicHound/security/advisories/new)
   ("Report a vulnerability" on the repository's **Security** tab).
2. If private advisories are not available, open a
   [GitHub Issue](https://github.com/botis12/LogicHound/issues) that only says a
   private security report is waiting, without any technical details, and we
   will arrange a private channel.

Please include:

- the LogicHound version / commit,
- your operating system and Python version,
- a clear description of the issue and its impact,
- minimal steps to reproduce it **in a local environment you control**.

Please **do not** open a public issue with vulnerability details, and do not
test against systems you do not own or are not authorized to test.

## What to expect

- We aim to acknowledge reports within a few days.
- We will keep you informed about the fix and credit you in the release notes
  if you wish.

## Not a vulnerability in LogicHound

Findings that LogicHound reports about a **target** you scanned are not
LogicHound vulnerabilities. Report those to the owner of that target or through
the relevant bug-bounty program, and only if you were authorized to test it.

## Safe use

Only run LogicHound against systems you own or are explicitly authorized to
test. Keep cookies, tokens and passwords in `config.yaml` (git-ignored) or
environment variables, never on the command line.
