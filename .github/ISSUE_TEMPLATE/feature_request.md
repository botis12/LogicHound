---
name: Feature request
about: Suggest an improvement or a new detection idea for authorized testing
title: "[Feature]: "
labels: enhancement
assignees: ''
---

## Problem

What problem would this solve? Is it related to a limitation you ran into?

## Proposed solution

Describe what you would like LogicHound to do.

## Alternatives considered

Any other approaches you thought about.

## Safety check

LogicHound is guard-first and detection-first. Please confirm your idea:

- [ ] Keeps every outbound request behind the scope guard allowlist.
- [ ] Keeps the `--i-am-authorized` gate.
- [ ] Stays detection-only: benign, non-destructive probes; no autonomous exploitation.
- [ ] Is intended for testing systems you own or are explicitly authorized to test.

## Additional context

Anything else, such as links, examples or mock-ups.
