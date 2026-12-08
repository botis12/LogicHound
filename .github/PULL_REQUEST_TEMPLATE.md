## Summary

What does this pull request change, and why?

Closes # (issue number, if any)

## Type of change

- [ ] Bug fix
- [ ] New feature / detection pack
- [ ] False-positive reduction / scoring improvement
- [ ] Documentation
- [ ] Refactor / tests / maintenance

## Checklist

- [ ] `python -m pytest -q` passes locally.
- [ ] I added or updated tests for my change (or explained why none are needed).
- [ ] **Scope guard:** every outbound request still goes through the allowlist in `logichound/guard.py`.
- [ ] **Authorization gate:** nothing sends live requests without `--i-am-authorized`.
- [ ] Probes remain benign and non-destructive (detection-first, no autonomous exploitation).
- [ ] No secrets, real session cookies/tokens, `config.yaml`, or scan output are included.
- [ ] Documentation (README / CONTRIBUTING) is updated if behaviour changed.
