# Generic web playbook (authorized labs + authorized programs)
Fallback when no program-specific playbook matches the scope hosts.

## Focus order for an authorized web target
1. Access control: IDOR on numeric/uuid ids, A-vs-B role differences, unauth
   access to authed pages, workflow-skip / forced browsing to later stages.
2. Auth/session: weak logout, session fixation, password-reset flaws, OAuth
   redirect_uri / token leakage, MFA logic.
3. Injection on reflected params: XSS, SQLi, SSRF via url= params, open redirects.
4. Business logic: price/quantity tampering, coupon reuse, race conditions,
   negative amounts, workflow skipping. Chain findings (IDOR + role param, etc.).
5. Exposure: .git, backups, debug endpoints, verbose errors, exposed API docs.

## Triage / false-positive rules (for the AI summary)
- A page served identically to anonymous visitors is NOT IDOR — it's public.
  Confirm cross-account access with two accounts you control.
- Informational tech/version detection (fingerprints, banners, headers) is not a
  vulnerability by itself.
- Self-XSS, clickjacking on non-sensitive pages, missing security headers with no
  demonstrated impact, SPF/DMARC nitpicks, and "best practice" notes are FPs.
- The same nuclei signature on many URLs is usually a catch-all/wildcard — treat
  as one duplicate, not N findings.
- A finding memory marks `false-positive` (or the same issue on a sibling id):
  do NOT re-raise. `reported`/`fixed`: likely duplicate — only resurface if the
  impact grew or it regressed. `confirmed`: real, consider chaining it.
- Always verify manually before reporting; prefer "complete" repro + impact.

## What NOT to automate
- Never scan out of scope. Respect each program's rules; some programs forbid
  automated scanning entirely — use their program playbook, not a scan.
- No destructive actions, no DoS, no order submission / state changes. Logic
  packs stay read-biased (GET re-probes only); write tampering is a human step.
