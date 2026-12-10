# Security policy

## Reporting a vulnerability

Please report security issues privately through
[GitHub Security Advisories](https://github.com/U4mAzot/imap-migration-hub/security/advisories/new)
rather than in a public issue.

## Threat model in short

The app holds mailbox passwords for a short time and connects to mail servers named in an uploaded
file, so the main risks are credential leakage, abuse as a network scanner (SSRF) and account
takeover of the operator panel.

- **Credentials**: the CSV is parsed in memory and never stored. Passwords are encrypted with Fernet
  (`IMH_SECRET_KEY`, rotation supported), passed to imapsync through 0600 files in a private
  directory (never on the command line), erased after a successful migration and always after
  `IMH_CREDENTIAL_TTL_HOURS`. Logs, the UI and error messages are redacted.
- **Egress**: only allowed IMAP ports; private, loopback, link-local, CGNAT, multicast and reserved
  addresses (including cloud metadata) are refused unless explicitly allowed; optional allowlist;
  checked at import and again right before connecting.
- **Web**: scrypt password hash, login throttling per IP and per user, server-side sessions stored
  hashed, `HttpOnly`/`Secure`/`SameSite=Strict` cookies, CSRF tokens plus an origin check, strict CSP
  without inline script, no API documentation endpoints, generic error pages, audit log.
- **TLS**: IMAP certificates are verified by default (`IMH_TLS_VERIFY`); plain-text IMAP is not
  offered at all.
- **Container**: non-root user, read-only root filesystem, all capabilities dropped,
  `no-new-privileges`, no pip at runtime, imapsync pinned to a commit and checksum-verified.

## Automated checks

CodeQL, Bandit, pip-audit, gitleaks, a security test suite, Trivy and an authenticated OWASP ZAP
scan of the running stack run on every push and weekly.
