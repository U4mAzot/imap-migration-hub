# Changelog

## 0.1.0

First release.

- Web app (FastAPI) to import mailboxes from CSV (comma, semicolon or tab; UTF-8 or Windows-1250) and run
  login tests, dry runs and migrations with live progress, logs, retries, cancellation and CSV reports.
- imapsync engine (2.314, pinned and checksum-verified) and a built-in Python engine as failover; both
  incremental, so retries never duplicate mail.
- Attachment archiving to a file share (successor of MailAttachmentCleaner).
- SQLite job queue with leases, heartbeats, retries with backoff and jitter, per-host limits.
- Encrypted credentials with automatic erasure; egress policy against SSRF; hardened web layer
  (scrypt, login throttling, CSRF, strict CSP, audit log).
- Docker image for amd64 and arm64 on ghcr.io, with SBOM and provenance.
- CI on Python 3.11-3.13 with real IMAP servers; security workflow (CodeQL, Bandit, pip-audit, gitleaks,
  Trivy); E2E against GreenMail with real imapsync and a real Chrome session; authenticated OWASP ZAP scan.

Found and fixed by the test pipeline before release: login blocked in Chrome by `Origin: null`
(referrer policy), CGNAT addresses passing the egress check, an untrusted certificate reported as a
transient error, unredacted engine errors in the UI, `$` in the password hash breaking Compose
`.env` files, input echoed in validation errors, and a template field shadowed by `dict.items`.
