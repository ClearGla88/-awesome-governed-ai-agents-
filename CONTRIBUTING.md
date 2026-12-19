# Contributing to awesome-governed-ai-agents

Thanks for wanting to improve this. The bar is: **working code, tested,
and honest about its limits.**

## What we're looking for

- **Policy examples** for threat models we don't cover (e.g. multi-agent
  delegation, browser-use agents, code-interpreter sandboxes). Include a
  short note on what attack each rule stops.
- **Detector improvements** — but only with test cases showing the true
  positive *and* a benign input that must not match. Heuristics without
  false-positive discipline don't get merged.
- **Ports** to other languages (Go, Rust, Java) that preserve the
  deny-fast semantics and audit event shape.
- **Docs** that explain the *why*: threat-model notes, tuning guides,
  incident write-ups (sanitized).

## What we're not looking for

- New dependencies for the core harness. Stdlib-only (Python) and
  zero-dependency (TypeScript) is a feature — it keeps the trusted
  computing base small and the code vendorizable.
- Features that weaken default-deny or silent-fail on errors.
- Marketing copy, benchmark claims without methodology, or unverified
  security assertions ("provably secure", "unhackable", etc.).

## How to contribute

1. Fork the repo and create a branch: `git checkout -b feat/my-detector`.
2. Python changes: add tests in `src/python/tests/` and run
   `python3 -m unittest discover -s tests` from `src/python/`.
3. TypeScript changes: keep `npx tsc` strict-clean and extend `smoke.js`.
4. Update the README if behavior or the policy schema changes.
5. Open a pull request with:
   - what threat or use case this addresses,
   - test evidence (commands run + results),
   - any new limitations you introduced.

## Ground rules

- Be kind and direct. Review the code, not the person.
- Don't commit secrets, credentials, or real PII — even in test fixtures.
  The detectors' test data uses obviously fake values for a reason.
- **Security issues are never filed as public issues.** Report privately
  via the contact form at https://www.clearglassinc.com or to
  desmond@clearglassinc.com. We'll acknowledge within 2 business days.

## License

By contributing, you agree your contributions are licensed under the MIT
License (see LICENSE).
