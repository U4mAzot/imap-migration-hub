"""FastAPI web app: server-rendered pages, no inline JavaScript, everything behind a login."""

from __future__ import annotations

import csv
import hmac
import io
import re
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import quote, unquote, urlsplit

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException

from imap_migration_hub import __version__
from imap_migration_hub.config import Settings
from imap_migration_hub.csvimport import EgressPolicy, EndpointDefaults, ImportResult, parse_csv
from imap_migration_hub.db import Batch, Job, Store
from imap_migration_hub.errors import CsvImportError
from imap_migration_hub.models import CleanOptions, JobKind, Mode, Security, Status
from imap_migration_hub.security import (
    Resolver,
    Vault,
    csv_safe,
    new_token,
    system_resolver,
    token_digest,
    verify_password,
)

HERE = Path(__file__).parent
SESSION_COOKIE = "imh_session"
FLASH_COOKIE = "imh_flash"
LOCAL_PATH = re.compile(r"/(?:(?:batches|jobs)/\d+)?")
PRELOGIN_COOKIE = "imh_prelogin"
# A real scrypt hash of a random string: verified when the user name is wrong, so timing does not
# reveal whether the user exists.
DUMMY_HASH = "scrypt:32768:8:1:AAAAAAAAAAAAAAAAAAAAAA==:" + "A" * 43 + "="
MULTIPART_OVERHEAD = 64 * 1024

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
)

STATUS_LABELS = {
    Status.DRAFT: "Ready",
    Status.QUEUED: "Queued",
    Status.RUNNING: "Running",
    Status.RETRY: "Waiting to retry",
    Status.CANCELLING: "Cancelling",
    Status.DONE: "Done",
    Status.FAILED: "Failed",
    Status.NEEDS_ATTENTION: "Needs attention",
    Status.CANCELLED: "Cancelled",
}
MODE_LABELS = {Mode.CHECK: "Login test", Mode.DRY: "Dry run", Mode.RUN: "Migration"}
CLEAN_MODE_LABELS = {Mode.CHECK: "Login test", Mode.DRY: "Preview", Mode.RUN: "Archive attachments"}


class AuthRequiredError(Exception):
    def __init__(self, api: bool) -> None:
        self.api = api


def current_user(request: Request) -> tuple[str, str]:
    """(user name, CSRF token) of the signed-in operator, or AuthRequiredError."""
    store: Store = request.app.state.store
    token = request.cookies.get(SESSION_COOKIE)
    session = store.get_session(token_digest(token)) if token else None
    if session is None:
        raise AuthRequiredError(api=request.url.path.startswith("/api/"))
    return session


User = Annotated[tuple[str, str], Depends(current_user)]


def _ts(value: float | None) -> str:
    if not value:
        return ""
    return datetime.fromtimestamp(value, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _size(value: int | None) -> str:
    size = float(value or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def job_view(job: Job) -> dict[str, Any]:
    labels = CLEAN_MODE_LABELS if job.kind is JobKind.CLEAN else MODE_LABELS
    return {
        "id": job.id,
        "line": job.line,
        "source": f"{job.src_user} @ {job.src_host}:{job.src_port}",
        "target": f"{job.dst_user} @ {job.dst_host}:{job.dst_port}" if job.dst_user else None,
        "src_user": job.src_user,
        "src_server": f"{job.src_host}:{job.src_port}",
        "dst_user": job.dst_user,
        "dst_server": f"{job.dst_host}:{job.dst_port}" if job.dst_user else None,
        "status": job.status.value,
        "status_label": STATUS_LABELS[job.status],
        "mode": labels[job.mode] if job.mode else "",
        "attempts": job.attempts,
        "percent": job.progress.percent,
        "done": job.progress.done,
        "skipped": job.progress.skipped,
        "total": job.progress.total,
        "changed": job.progress.changed,
        # not "items": Jinja would resolve j.items to dict.items()
        "attachments": job.progress.items,
        "bytes": _size(job.progress.bytes),
        "folder": job.progress.folder,
        "note": job.progress.note,
        "error": job.error,
        "engine": job.engine,
        "has_credentials": job.has_credentials,
        "updated": _ts(job.updated_at),
        "next_run": _ts(job.next_run_at) if job.status is Status.RETRY else "",
    }


def batch_view(batch: Batch) -> dict[str, Any]:
    finished = batch.counts.get(Status.DONE.value, 0)
    problems = sum(batch.counts.get(s.value, 0) for s in (Status.FAILED, Status.NEEDS_ATTENTION))
    running = sum(batch.counts.get(s.value, 0) for s in (Status.RUNNING, Status.CANCELLING))
    waiting = sum(batch.counts.get(s.value, 0) for s in (Status.QUEUED, Status.RETRY))
    return {
        "id": batch.id,
        "name": batch.name,
        "kind": batch.kind.value,
        "total": batch.total,
        "active": batch.active,
        "done": finished,
        "problems": problems,
        "running": running,
        "waiting": waiting,
        "counts": {STATUS_LABELS[Status(k)]: v for k, v in sorted(batch.counts.items())},
        "created": _ts(batch.created_at),
        "created_by": batch.created_by,
        "wiped": _ts(batch.credentials_wiped_at),
        "rejected": batch.options.get("rejected", []),
        "options": batch.options,
    }


def create_app(
    settings: Settings,
    *,
    store: Store | None = None,
    vault: Vault | None = None,
    resolver: Resolver = system_resolver,
) -> FastAPI:
    store = store or Store(settings.db_path)
    store.init()
    vault = vault or Vault(settings.secret_key)
    templates = Jinja2Templates(directory=str(HERE / "templates"))
    templates.env.globals["version"] = __version__
    policy = EgressPolicy(
        allowed_ports=settings.allowed_ports,
        allow_private=settings.allow_private_hosts,
        allowlist=settings.host_allowlist,
        resolver=resolver,
    )
    max_upload = settings.max_upload_kb * 1024

    app = FastAPI(title="IMAP Migration Hub", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.store = store
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")

    # ------------------------------------------------------------------ middleware

    @app.middleware("http")
    async def guard(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            length = request.headers.get("content-length")
            if length is None or not length.isdigit():
                return PlainTextResponse("Length required", status_code=411)
            if int(length) > max_upload + MULTIPART_OVERHEAD:
                return PlainTextResponse("Upload too large", status_code=413)
            # Browsers send "Origin: null" in some privacy modes; then fall back to the Referer.
            # The CSRF token stays the real protection, this check is defence in depth.
            origin = request.headers.get("origin")
            if not origin or origin == "null":
                origin = request.headers.get("referer")
            if origin and urlsplit(origin).netloc != request.headers.get("host", ""):
                return PlainTextResponse("Cross-origin request blocked", status_code=403)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        # same-origin, not no-referrer: with no-referrer Chrome sends "Origin: null" on form posts
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
        if not request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        if settings.cookie_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    # ------------------------------------------------------------------ helpers

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def check_csrf(session: tuple[str, str], token: str) -> None:
        if not token or not hmac.compare_digest(session[1], token):
            raise HTTPException(status_code=403, detail="Invalid or missing CSRF token; reload the page")

    def render(request: Request, name: str, context: dict[str, Any], status_code: int = 200) -> HTMLResponse:
        return templates.TemplateResponse(request, name, context, status_code=status_code)

    def page(request: Request, user: tuple[str, str], name: str, **context: Any) -> HTMLResponse:
        flash = request.cookies.get(FLASH_COOKIE)
        msg = unquote(flash)[:200] if flash else None
        response = render(request, name, {"user": user[0], "csrf": user[1], "msg": msg, **context})
        if flash:
            response.delete_cookie(FLASH_COOKIE)
        return response

    def back(path: str, message: str | None = None) -> RedirectResponse:
        """Redirect to one of our own pages; the status message travels in a short-lived cookie, not the URL."""
        if not LOCAL_PATH.fullmatch(path):
            path = "/"
        response = RedirectResponse(path, status_code=303)
        if message:
            response.set_cookie(
                FLASH_COOKIE,
                quote(message[:200]),
                max_age=60,
                httponly=True,
                secure=settings.cookie_secure,
                samesite="strict",
            )
        return response

    def get_batch_or_404(batch_id: int) -> Batch:
        batch = store.get_batch(batch_id)
        if batch is None:
            raise HTTPException(status_code=404, detail="Batch not found")
        return batch

    def get_job_or_404(job_id: int) -> Job:
        job = store.get_job(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Job not found")
        return job

    def read_upload(upload: UploadFile) -> bytes:
        data = upload.file.read(max_upload + 1)
        if len(data) > max_upload:
            raise CsvImportError(f"the file is larger than {settings.max_upload_kb} KB")
        return data

    def parse_mode(value: str) -> Mode:
        try:
            return Mode(value)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Unknown mode") from exc

    # ------------------------------------------------------------------ errors

    @app.exception_handler(AuthRequiredError)
    async def auth_required(request: Request, exc: AuthRequiredError) -> Response:
        if exc.api:
            return JSONResponse({"detail": "authentication required"}, status_code=401)
        return RedirectResponse("/login", status_code=303)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException) -> Response:
        if request.url.path.startswith("/api/"):
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
        return render(request, "error.html", {"status": exc.status_code, "detail": exc.detail}, exc.status_code)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError) -> Response:
        # FastAPI's default 422 body echoes the submitted values back; answer generically instead
        if request.url.path.startswith("/api/"):
            return JSONResponse({"detail": "invalid request"}, status_code=400)
        return render(request, "error.html", {"status": 400, "detail": "Invalid request"}, 400)

    @app.exception_handler(Exception)
    async def crash(request: Request, exc: Exception) -> Response:  # never leak a stack trace
        return render(request, "error.html", {"status": 500, "detail": "Internal error"}, 500)

    # ------------------------------------------------------------------ public

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> JSONResponse:
        store.list_batches(limit=1)
        return JSONResponse({"status": "ok", "version": __version__})

    @app.get("/login", response_class=HTMLResponse)
    def login_form(request: Request) -> HTMLResponse:
        token = new_token()
        response = render(request, "login.html", {"csrf": token, "error": None})
        response.set_cookie(
            PRELOGIN_COOKIE, token, max_age=1800, httponly=True, secure=settings.cookie_secure, samesite="strict"
        )
        return response

    @app.post("/login")
    def login(
        request: Request,
        username: Annotated[str, Form(max_length=200)] = "",
        password: Annotated[str, Form(max_length=1024)] = "",  # nosec B107
        csrf: Annotated[str, Form(max_length=200)] = "",
    ) -> Response:
        pre = request.cookies.get(PRELOGIN_COOKIE, "")
        if not pre or not csrf or not hmac.compare_digest(pre, csrf):
            raise HTTPException(status_code=403, detail="Login form expired; reload the page")
        ip = client_ip(request)
        keys = (f"ip:{ip}", f"user:{username.strip().lower()}")
        if any(store.login_failures(k, settings.login_window_minutes) >= settings.login_max_failures for k in keys):
            store.audit(username or "?", "login.blocked", "too many failed attempts", ip)
            return render(
                request,
                "login.html",
                {
                    "csrf": csrf,
                    "error": f"Too many failed attempts. Try again in {settings.login_window_minutes} minutes.",
                },
                429,
            )
        user_ok = hmac.compare_digest(username.strip().encode(), settings.admin_user.encode())
        password_ok = verify_password(password, settings.admin_password_hash if user_ok else DUMMY_HASH)
        if not (user_ok and password_ok):
            for key in keys:
                store.record_login_failure(key)
            store.audit(username or "?", "login.failed", "", ip)
            time.sleep(0.5)
            return render(request, "login.html", {"csrf": csrf, "error": "Wrong user name or password."}, 401)
        for key in keys:
            store.clear_login_failures(key)
        token = new_token()
        store.create_session(token_digest(token), settings.admin_user, new_token(), settings.session_hours)
        store.audit(settings.admin_user, "login.ok", "", ip)
        response = RedirectResponse("/", status_code=303)
        response.set_cookie(
            SESSION_COOKIE,
            token,
            max_age=settings.session_hours * 3600,
            httponly=True,
            secure=settings.cookie_secure,
            samesite="strict",
        )
        response.delete_cookie(PRELOGIN_COOKIE)
        return response

    @app.post("/logout")
    def logout(request: Request, user: User, csrf: Annotated[str, Form(max_length=200)] = "") -> Response:
        check_csrf(user, csrf)
        token = request.cookies.get(SESSION_COOKIE)
        if token:
            store.delete_session(token_digest(token))
        store.audit(user[0], "logout", "", client_ip(request))
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie(SESSION_COOKIE)
        return response

    # ------------------------------------------------------------------ pages

    @app.get("/", response_class=HTMLResponse)
    def dashboard(request: Request, user: User) -> HTMLResponse:
        batches = [batch_view(b) for b in store.list_batches()]
        return page(request, user, "dashboard.html", batches=batches)

    @app.get("/migrations/new", response_class=HTMLResponse)
    def new_migration(request: Request, user: User) -> HTMLResponse:
        return page(request, user, "new_migration.html", error=None, form={})

    @app.get("/cleanups/new", response_class=HTMLResponse)
    def new_cleanup(request: Request, user: User) -> HTMLResponse:
        default_before = (date.today() - timedelta(days=365)).isoformat()
        return page(request, user, "new_cleanup.html", error=None, form={"before": default_before})

    def _defaults(host: str, port: str, security: str) -> EndpointDefaults:
        try:
            sec = Security(security or "ssl")
        except ValueError as exc:
            raise CsvImportError("security must be ssl or starttls") from exc
        if port and not (port.isdigit() and 0 < int(port) < 65536):
            raise CsvImportError(f"invalid default port {port!r}")
        return EndpointDefaults(host=host.strip(), port=int(port) if port else None, security=sec)

    def _dates(before: str, since: str) -> tuple[date, date | None]:
        try:
            before_date = date.fromisoformat(before)
            since_date = date.fromisoformat(since) if since else None
        except ValueError as exc:
            raise CsvImportError("dates must be in YYYY-MM-DD format") from exc
        if since_date and since_date >= before_date:
            raise CsvImportError("'since' must be earlier than 'before'")
        return before_date, since_date

    def _create(
        request: Request, user: tuple[str, str], kind: JobKind, name: str, result: ImportResult, options: dict[str, Any]
    ) -> Response:
        rejected: list[dict[str, Any]] = [{"line": r.line, "errors": r.errors} for r in result.invalid]
        rows = [(r.line, r.source, r.target) for r in result.valid if r.source]
        if not rows:
            summary = "; ".join(f"line {r.line}: {', '.join(r.errors)}" for r in result.invalid[:5])
            raise CsvImportError("no valid rows: " + summary)
        batch_id = store.create_batch(
            name.strip() or f"{kind.value} {datetime.now():%Y-%m-%d %H:%M}",
            kind,
            user[0],
            rows,
            vault.encrypt,
            {**options, "rejected": rejected},
        )
        store.audit(
            user[0],
            f"batch.create.{kind.value}",
            f"batch {batch_id}: {len(rows)} rows, {len(rejected)} rejected",
            client_ip(request),
        )
        return back(
            f"/batches/{int(batch_id)}",
            f"Imported {len(rows)} mailboxes" + (f", {len(rejected)} rows rejected" if rejected else ""),
        )

    @app.post("/migrations")
    def create_migration(
        request: Request,
        user: User,
        file: Annotated[UploadFile, File()],
        csrf: Annotated[str, Form(max_length=200)] = "",
        name: Annotated[str, Form(max_length=120)] = "",
        src_host: Annotated[str, Form(max_length=253)] = "",
        src_port: Annotated[str, Form(max_length=5)] = "",
        src_security: Annotated[str, Form(max_length=10)] = "ssl",
        dst_host: Annotated[str, Form(max_length=253)] = "",
        dst_port: Annotated[str, Form(max_length=5)] = "",
        dst_security: Annotated[str, Form(max_length=10)] = "ssl",
    ) -> Response:
        check_csrf(user, csrf)
        form = {
            "name": name,
            "src_host": src_host,
            "src_port": src_port,
            "src_security": src_security,
            "dst_host": dst_host,
            "dst_port": dst_port,
            "dst_security": dst_security,
        }
        try:
            result = parse_csv(
                read_upload(file),
                JobKind.MIGRATE,
                policy,
                max_rows=settings.max_rows,
                source_defaults=_defaults(src_host, src_port, src_security),
                target_defaults=_defaults(dst_host, dst_port, dst_security),
            )
            return _create(request, user, JobKind.MIGRATE, name, result, {})
        except CsvImportError as exc:
            return page(request, user, "new_migration.html", error=str(exc), form=form)

    @app.post("/cleanups")
    def create_cleanup(
        request: Request,
        user: User,
        file: Annotated[UploadFile, File()],
        csrf: Annotated[str, Form(max_length=200)] = "",
        name: Annotated[str, Form(max_length=120)] = "",
        host: Annotated[str, Form(max_length=253)] = "",
        port: Annotated[str, Form(max_length=5)] = "",
        security: Annotated[str, Form(max_length=10)] = "ssl",
        before: Annotated[str, Form(max_length=10)] = "",
        since: Annotated[str, Form(max_length=10)] = "",
        min_size_kb: Annotated[int, Form(ge=0, le=1048576)] = 100,
        folders: Annotated[str, Form(max_length=2000)] = "INBOX",
        all_folders: Annotated[bool, Form()] = False,
        include_inline: Annotated[bool, Form()] = False,
        keep_eml_backup: Annotated[bool, Form()] = False,
    ) -> Response:
        check_csrf(user, csrf)
        form = {
            "name": name,
            "host": host,
            "port": port,
            "security": security,
            "before": before,
            "since": since,
            "min_size_kb": min_size_kb,
            "folders": folders,
            "all_folders": all_folders,
            "include_inline": include_inline,
            "keep_eml_backup": keep_eml_backup,
        }
        try:
            before_date, since_date = _dates(before, since)
            folder_list = tuple(f.strip() for f in folders.replace("\n", ",").split(",") if f.strip()) or ("INBOX",)
            options = CleanOptions(
                before=before_date.isoformat(),
                since=since_date.isoformat() if since_date else None,
                min_size_kb=min_size_kb,
                folders=folder_list,
                all_folders=all_folders,
                include_inline=include_inline,
                keep_eml_backup=keep_eml_backup,
            )
            result = parse_csv(
                read_upload(file),
                JobKind.CLEAN,
                policy,
                max_rows=settings.max_rows,
                source_defaults=_defaults(host, port, security),
            )
            return _create(request, user, JobKind.CLEAN, name, result, options.to_dict())
        except CsvImportError as exc:
            return page(request, user, "new_cleanup.html", error=str(exc), form=form)

    @app.get("/batches/{batch_id}", response_class=HTMLResponse)
    def batch_page(request: Request, user: User, batch_id: int) -> HTMLResponse:
        batch = get_batch_or_404(batch_id)
        jobs = [job_view(j) for j in store.list_jobs(batch_id)]
        labels = CLEAN_MODE_LABELS if batch.kind is JobKind.CLEAN else MODE_LABELS
        return page(
            request,
            user,
            "batch.html",
            batch=batch_view(batch),
            jobs=jobs,
            modes=[(m.value, labels[m]) for m in Mode],
        )

    @app.post("/batches/{batch_id}/start")
    def start_batch(
        request: Request,
        user: User,
        batch_id: int,
        csrf: Annotated[str, Form(max_length=200)] = "",
        mode: Annotated[str, Form(max_length=10)] = "",
        only_problems: Annotated[bool, Form()] = False,
    ) -> Response:
        check_csrf(user, csrf)
        batch = get_batch_or_404(batch_id)
        selected = parse_mode(mode)
        job_ids = None
        if only_problems:
            job_ids = [
                j.id
                for j in store.list_jobs(batch_id)
                if j.status in {Status.FAILED, Status.NEEDS_ATTENTION, Status.CANCELLED}
            ]
        n = store.enqueue(batch_id, selected, job_ids)
        store.audit(user[0], f"batch.start.{selected.value}", f"batch {batch_id}: {n} jobs", client_ip(request))
        return back(f"/batches/{batch.id}", f"Queued {n} jobs" if n else "Nothing to queue")

    @app.post("/batches/{batch_id}/cancel")
    def cancel_batch(
        request: Request, user: User, batch_id: int, csrf: Annotated[str, Form(max_length=200)] = ""
    ) -> Response:
        check_csrf(user, csrf)
        batch = get_batch_or_404(batch_id)
        n = store.request_cancel(batch_id)
        store.audit(user[0], "batch.cancel", f"batch {batch_id}: {n} jobs", client_ip(request))
        return back(f"/batches/{batch.id}", f"Cancelling {n} jobs")

    @app.post("/batches/{batch_id}/wipe")
    def wipe_batch(
        request: Request, user: User, batch_id: int, csrf: Annotated[str, Form(max_length=200)] = ""
    ) -> Response:
        check_csrf(user, csrf)
        batch = get_batch_or_404(batch_id)
        n = store.wipe_batch_credentials(batch_id)
        store.audit(user[0], "batch.wipe", f"batch {batch_id}: {n} jobs", client_ip(request))
        return back(f"/batches/{batch.id}", "Stored passwords erased")

    @app.post("/batches/{batch_id}/delete")
    def delete_batch(
        request: Request, user: User, batch_id: int, csrf: Annotated[str, Form(max_length=200)] = ""
    ) -> Response:
        check_csrf(user, csrf)
        batch = get_batch_or_404(batch_id)
        if not store.delete_batch(batch_id):
            return back(f"/batches/{batch.id}", "Stop the running jobs first")
        store.audit(user[0], "batch.delete", f"batch {batch_id}", client_ip(request))
        return back("/", f"Batch {batch.id} deleted")

    @app.get("/batches/{batch_id}/report.csv")
    def batch_report(request: Request, user: User, batch_id: int) -> Response:
        batch = get_batch_or_404(batch_id)
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(
            [
                "line",
                "source",
                "destination",
                "status",
                "mode",
                "attempts",
                "messages",
                "skipped",
                "attachments",
                "bytes",
                "error",
                "updated_utc",
            ]
        )
        for job in store.list_jobs(batch_id):
            view = job_view(job)
            writer.writerow(
                [
                    csv_safe(v)
                    for v in (
                        job.line,
                        view["source"],
                        view["target"] or "",
                        view["status_label"],
                        view["mode"],
                        job.attempts,
                        job.progress.done,
                        job.progress.skipped,
                        job.progress.items,
                        job.progress.bytes,
                        job.error or "",
                        view["updated"],
                    )
                ]
            )
        store.audit(user[0], "batch.report", f"batch {batch_id}", client_ip(request))
        filename = f"batch-{batch.id}-report.csv"
        return Response(
            out.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.get("/jobs/{job_id}", response_class=HTMLResponse)
    def job_page(request: Request, user: User, job_id: int) -> HTMLResponse:
        job = get_job_or_404(job_id)
        batch = get_batch_or_404(job.batch_id)
        labels = CLEAN_MODE_LABELS if job.kind is JobKind.CLEAN else MODE_LABELS
        return page(
            request,
            user,
            "job.html",
            job=job_view(job),
            log_tail=job.log_tail,
            batch=batch_view(batch),
            modes=[(m.value, labels[m]) for m in Mode],
        )

    @app.post("/jobs/{job_id}/start")
    def start_job(
        request: Request,
        user: User,
        job_id: int,
        csrf: Annotated[str, Form(max_length=200)] = "",
        mode: Annotated[str, Form(max_length=10)] = "",
    ) -> Response:
        check_csrf(user, csrf)
        job = get_job_or_404(job_id)
        n = store.enqueue(job.batch_id, parse_mode(mode), [job.id])
        store.audit(user[0], f"job.start.{mode}", f"job {job_id}", client_ip(request))
        return back(f"/jobs/{job.id}", "Queued" if n else "This job cannot be queued now")

    @app.post("/jobs/{job_id}/cancel")
    def cancel_job(
        request: Request, user: User, job_id: int, csrf: Annotated[str, Form(max_length=200)] = ""
    ) -> Response:
        check_csrf(user, csrf)
        job = get_job_or_404(job_id)
        n = store.request_cancel(job.batch_id, [job.id])
        store.audit(user[0], "job.cancel", f"job {job_id}", client_ip(request))
        return back(f"/jobs/{job.id}", "Cancelling" if n else "Nothing to cancel")

    @app.get("/jobs/{job_id}/log")
    def job_log(request: Request, user: User, job_id: int) -> Response:
        get_job_or_404(job_id)
        path = settings.logs_dir / f"job-{job_id}.log"
        if not path.is_file():
            raise HTTPException(status_code=404, detail="No log yet")
        store.audit(user[0], "job.log", f"job {job_id}", client_ip(request))
        return FileResponse(path, media_type="text/plain; charset=utf-8", filename=f"job-{job_id}.log")

    @app.get("/audit", response_class=HTMLResponse)
    def audit_page(request: Request, user: User) -> HTMLResponse:
        entries = [{**e, "at": _ts(e["at"])} for e in store.recent_audit(200)]
        return page(request, user, "audit.html", entries=entries)

    @app.get("/templates/{kind}.csv")
    def csv_template(user: User, kind: str) -> Response:
        if kind == "migration":
            body = (
                "src_user,src_password,dst_user,dst_password,src_host,dst_host\n"
                "anna@example.com,old-password,anna@example.com,new-password,imap.old-host.example,"
                "outlook.office365.com\n"
            )
        elif kind == "cleanup":
            body = "user,password,host\nanna@example.com,password,imap.example.com\n"
        else:
            raise HTTPException(status_code=404, detail="Unknown template")
        return Response(
            body, media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="{kind}-template.csv"'}
        )

    # ------------------------------------------------------------------ JSON for live refresh

    @app.get("/api/batches/{batch_id}")
    def api_batch(user: User, batch_id: int) -> JSONResponse:
        batch = get_batch_or_404(batch_id)
        return JSONResponse({"batch": batch_view(batch), "jobs": [job_view(j) for j in store.list_jobs(batch_id)]})

    @app.get("/api/jobs/{job_id}")
    def api_job(user: User, job_id: int) -> JSONResponse:
        job = get_job_or_404(job_id)
        return JSONResponse({"job": job_view(job), "log_tail": job.log_tail})

    return app
