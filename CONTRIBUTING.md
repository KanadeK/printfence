# Contributing

Thank you for improving PrintFence. Security scanners earn trust through narrow,
reviewable changes and fixtures that demonstrate both true-positive and
false-positive behaviour.

## Development setup

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python -m pip install -e .
python scripts/verify.py
```

## Rule changes

Every new or changed rule must include:

1. a stable `PFxxx` identifier and actionable remediation;
2. a malicious or policy-violating test fixture;
3. a nearby benign case that must not trigger;
4. primary documentation for command semantics or the vulnerability;
5. an update to `docs/rules.md` and, when user-visible, `CHANGELOG.md`.

Do not infer firmware behaviour from one vendor fork and label it universal.
Scope rules by firmware family/version when semantics differ.

## Pull requests

- Keep unrelated changes separate.
- Run `python scripts/verify.py`.
- Explain the threat model, false-positive tradeoff, and evidence source.
- Do not include generated `dist/`, reports, printer secrets, or proprietary
  G-code.

By participating, you agree to follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
