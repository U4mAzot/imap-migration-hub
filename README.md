# imap-migration-hub

[![CI](https://github.com/U4mAzot/imap-migration-hub/actions/workflows/ci.yml/badge.svg)](https://github.com/U4mAzot/imap-migration-hub/actions/workflows/ci.yml)
[![Security](https://github.com/U4mAzot/imap-migration-hub/actions/workflows/security.yml/badge.svg)](https://github.com/U4mAzot/imap-migration-hub/actions/workflows/security.yml)
[![E2E + DAST](https://github.com/U4mAzot/imap-migration-hub/actions/workflows/e2e.yml/badge.svg)](https://github.com/U4mAzot/imap-migration-hub/actions/workflows/e2e.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white)
![Coverage](https://img.shields.io/badge/coverage-%E2%89%A595%25-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**[Polski](#polski) | [English](#english)**

```text
 browser ──HTTPS──► Caddy ──► web (FastAPI) ──► SQLite queue ◄── worker ──► imapsync / built-in engine ──► IMAP servers
                              upload CSV          encrypted                    │
                              start · watch       passwords                   └──► attachment archive (file share)
```

| Batch with live progress | One mailbox with its log |
|---|---|
| ![Batch](docs/screenshots/batch.png) | ![Job](docs/screenshots/job.png) |
| **Attachment clean-up** | **Dashboard (dark mode)** |
| ![Clean-up](docs/screenshots/cleanup.png) | ![Dashboard](docs/screenshots/dashboard-dark.png) |

---

## Polski

Samodzielnie hostowana aplikacja webowa do **masowych migracji skrzynek pocztowych przez IMAP**
i do **przenoszenia starych załączników na serwer plików**. Technik wgrywa plik CSV z listą
skrzynek, klika *Test logowania → Symulacja → Migracja* i obserwuje postęp każdej skrzynki
na żywo. Nie trzeba już uruchamiać imapsync ręcznie dla każdego użytkownika.

### Co potrafi

- **Migracja** z dowolnego serwera IMAP na dowolny inny (np. hosting → Microsoft 365 / Google Workspace)
  przez [imapsync](https://imapsync.lamiral.info/), z automatycznym mapowaniem folderów (`Sent` ↔ `Wysłane`),
  zachowaniem dat i flag oraz presetami dla Gmaila i Office 365.
- **Wbudowany silnik w Pythonie** jako zapas (failover), gdy imapsync nie jest dostępny. Jest przyrostowy
  (deduplikacja po Message-ID), więc ponowienie nigdy nie tworzy duplikatów.
- **Czyszczenie załączników** (następca mojego MailAttachmentCleaner): załączniki ze starych maili
  trafiają na udział sieciowy, w wiadomości zostaje notka ze ścieżką do pliku, a oryginał jest usuwany
  dopiero po zapisaniu nowej wersji. Opcjonalnie zapisuje też pełną kopię `.eml`.
- **CSV prosto z Excela**: przecinek, średnik lub tabulator; UTF-8 albo Windows-1250. Domyślny serwer,
  port i szyfrowanie można ustawić w formularzu. Błędne wiersze są odrzucane z opisem błędu, reszta się importuje.
- Postęp na żywo, logi każdej skrzynki, ponawianie błędnych, anulowanie, raport CSV i dziennik audytu.

### Failover

| Sytuacja | Co robi aplikacja |
|---|---|
| Zerwane połączenie, timeout, serwer przeciążony | ponawia z wykładniczym backoffem i jitterem (do `IMH_MAX_ATTEMPTS`) |
| Złe hasło, przekroczona quota, niezaufany certyfikat | **nie ponawia** (żeby nie zablokować konta), oznacza „Wymaga uwagi” |
| Worker padł w trakcie (restart, OOM) | dzierżawa wygasa i zadanie wraca do kolejki (heartbeat co 5 s) |
| Jeden wolny dostawca | limit równoległych połączeń na serwer (`IMH_PER_HOST_LIMIT`) |
| Brak imapsync w obrazie | tryb `auto` przełącza się na wbudowany silnik |
| Migracja ponowiona po błędzie | imapsync i silnik wbudowany są przyrostowe: brak duplikatów |
| Zapis do archiwum się nie udał | wiadomość zostaje nietknięta |

### Bezpieczeństwo

| Zagrożenie | Zabezpieczenie |
|---|---|
| Wyciek haseł z CSV | plik nie jest zapisywany na dysk; hasła są szyfrowane (Fernet, rotacja kluczy) i **kasowane** po udanej migracji albo najpóźniej po `IMH_CREDENTIAL_TTL_HOURS` |
| Hasło widoczne w `ps` / logach | imapsync dostaje hasła przez pliki 0600 w prywatnym katalogu (nie przez argumenty); logi i komunikaty błędów są redagowane |
| SSRF (CSV jako skaner sieci wewnętrznej) | polityka egress: tylko porty IMAP, blokada adresów prywatnych, loopback, link-local, CGNAT i metadanych chmury; opcjonalna allowlista; ponowna kontrola tuż przed połączeniem (DNS rebinding) |
| Brute force logowania | limit prób na IP i na użytkownika, scrypt, stały czas odpowiedzi (brak enumeracji użytkowników) |
| CSRF / clickjacking / XSS | token CSRF w każdym formularzu, kontrola `Origin`, ciasteczka `SameSite=Strict`, CSP bez `unsafe-inline`, `frame-ancestors 'none'`, autoescape szablonów |
| Przejęcie sesji | losowy token sesji przechowywany w bazie jako hash, `HttpOnly` + `Secure`, wylogowanie unieważnia sesję |
| Path traversal w nazwach załączników | nazwy plików są oczyszczane, a zapis odbywa się wyłącznie wewnątrz archiwum |
| CSV injection w raporcie | komórki zaczynające się od `= + - @` są neutralizowane |
| Podatności w obrazie | brak pip w runtime, aktualizacje systemu, użytkownik bez roota, rootfs tylko do odczytu, `cap_drop: ALL`; imapsync przypięty do commita i zweryfikowany sumą SHA-256 |

### Szybki start

```bash
git clone https://github.com/U4mAzot/imap-migration-hub && cd imap-migration-hub
IMG=ghcr.io/u4mazot/imap-migration-hub:latest                  # gotowy obraz (amd64 + arm64)
cp .env.example .env
docker run --rm $IMG gen-key                                   # -> IMH_SECRET_KEY
docker run --rm -it $IMG hash-password                         # -> IMH_ADMIN_PASSWORD_HASH
mkdir -p archive && sudo chown 10001 archive                   # albo zamontuj udział SMB/NFS
docker compose --profile tls up -d                             # HTTPS przez Caddy (ustaw HUB_DOMAIN)
```

Bez profilu `tls` panel nasłuchuje na `127.0.0.1:8080`, za Twoim własnym reverse proxy.

### Format CSV

```csv
src_user,src_password,dst_user,dst_password,src_host,dst_host
anna@firma.pl,stare-haslo,anna@firma.pl,nowe-haslo,mail.stary-hosting.pl,outlook.office365.com
```

Opcjonalne kolumny: `src_port`, `dst_port`, `src_security`, `dst_security` (`ssl` | `starttls`).
CSV do czyszczenia załączników: `user,password[,host,port,security]`.

---

## English

A self-hosted web app for **bulk IMAP mailbox migrations** and for **moving old attachments to a
file server**. An IT technician uploads a CSV with the mailboxes, clicks *Login test → Dry run →
Migration* and watches every mailbox progress live, instead of running imapsync by hand per user.

### Highlights

- **imapsync engine** (pinned 2.314, checksum-verified) with folder auto-mapping, original dates and flags,
  Gmail / Office 365 presets, and a **built-in Python engine** as failover. Both are incremental, so retries never
  duplicate mail.
- **Attachment archiving**: attachments of old messages go to a mounted file share. Each message keeps a note with
  the file path, and the original is deleted only after the cleaned copy is stored.
- **Job queue with failover**: leases and heartbeats (a crashed worker's jobs are re-queued), exponential
  backoff with jitter for transient errors, *needs attention* for permanent ones (wrong password, quota,
  untrusted certificate), and a per-host concurrency limit.
- **Credentials lifecycle**: CSV never written to disk, passwords encrypted at rest (Fernet with key rotation),
  erased after a successful run and always after a TTL; passwords reach imapsync via 0600 files, never argv.
- **Egress policy against SSRF**: IMAP ports only, private, loopback, link-local, CGNAT and metadata addresses blocked,
  an optional host allowlist, and a re-check right before connecting (DNS rebinding).
- **Hardened web app**: scrypt, login throttling, server-side sessions stored hashed, CSRF tokens and an origin check,
  strict CSP with no inline script, security headers, upload limits, no API docs exposed, and an audit log.

### Quality and security pipeline

| Workflow | What runs |
|---|---|
| **CI** | ruff (incl. Bandit rules), ruff format, mypy `--strict`, pytest on Python 3.11 / 3.12 / 3.13 with **real IMAP servers** (pymap over STARTTLS), coverage gate 85% (currently ~97%), Docker build + smoke test |
| **Security** | CodeQL (Python + JavaScript, security-extended), Bandit, pip-audit, gitleaks, security test suite, Trivy image scan (fails on fixable HIGH/CRITICAL), weekly schedule |
| **E2E + DAST** | full Docker stack (Caddy HTTPS + web + worker + real imapsync) against a GreenMail server: login test, dry run, migration, wrong-password handling, attachment archiving, plus a **real Chrome** session (login, live refresh, no CSP/JS errors); then an **authenticated OWASP ZAP full scan** of the running app |

### Configuration

All settings are environment variables (see [`.env.example`](.env.example)). The most important:

| Variable | Default | Meaning |
|---|---|---|
| `IMH_SECRET_KEY` | required | Fernet key(s), comma separated for rotation |
| `IMH_ADMIN_USER` / `IMH_ADMIN_PASSWORD_HASH` | required | operator login (`hash-password` creates the hash) |
| `IMH_ENGINE` | `auto` | `auto` (imapsync, failover to python) · `imapsync` · `python` |
| `IMH_ALLOW_PRIVATE_HOSTS` | `false` | allow mail servers in private networks |
| `IMH_HOST_ALLOWLIST` | empty | e.g. `*.example.com,outlook.office365.com` |
| `IMH_TLS_VERIFY` | `true` | verify IMAP server certificates |
| `IMH_CREDENTIAL_TTL_HOURS` | `24` | stored passwords are erased after this |
| `IMH_WORKER_CONCURRENCY` / `IMH_PER_HOST_LIMIT` | `2` / `2` | parallel jobs overall / per source server |

### Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest --cov          # unit + integration tests (starts local pymap IMAP servers)
ruff check src tests && mypy
```

## License

[MIT](LICENSE)
