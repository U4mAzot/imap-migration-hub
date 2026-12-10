# Changelog

## 0.1.0

- Web app (FastAPI) to import mailboxes from CSV and run login tests, dry runs and migrations.
- imapsync engine (2.314, pinned and checksum-verified) and a built-in Python engine as failover.
- Attachment archiving to a file share (successor of MailAttachmentCleaner).
- SQLite job queue with leases, heartbeats, retries with backoff, per-host limits and cancellation.
- Encrypted credentials with automatic erasure; egress policy against SSRF; hardened web layer.
- CI (lint, mypy strict, tests on 3.11-3.13 with real IMAP servers), security workflow
  (CodeQL, Bandit, pip-audit, gitleaks, Trivy) and E2E + OWASP ZAP DAST against the Docker stack.
