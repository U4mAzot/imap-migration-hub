"""Attachment archiving (successor of MailAttachmentCleaner).

For every message that matches (date range, minimum size) the engine:
  1. saves each attachment, and optionally the original .eml, to the archive directory
     (a file-server share mounted into the container),
  2. builds a copy of the message where each attachment is replaced by a short note with the
     archive path,
  3. appends that copy to the same folder with the original date and flags,
  4. deletes the original only after the append succeeded.

A failure at any step leaves the original message untouched.
"""

from __future__ import annotations

import email
import email.header
import email.policy
import hashlib
import os
import re
from datetime import date, datetime
from email.message import Message
from email.mime.text import MIMEText
from pathlib import Path

from imap_migration_hub.engines.base import RunContext
from imap_migration_hub.engines.imap import ImapClient
from imap_migration_hub.errors import EngineError
from imap_migration_hub.models import CleanOptions, Endpoint, Mode, Progress

IMAP_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
OUTPUT_POLICY = email.policy.compat32.clone(linesep="\r\n")  # IMAP needs CRLF
SKIPPED_ROLES = ("\\trash", "\\junk", "\\drafts")
GMAIL_HOSTS = ("imap.gmail.com", "imap.googlemail.com")
UNSAFE_PATH_CHARS = re.compile(r'[\\/:*?"<>|\x00-\x1f]')


def imap_date(value: date) -> str:
    """IMAP date (01-Jan-2024) independent of the locale."""
    return f"{value.day:02d}-{IMAP_MONTHS[value.month - 1]}-{value.year}"


def human_size(size: float) -> str:
    for unit in ("B", "KB", "MB"):
        if size < 1024:
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.2f} GB"


def decode_header_value(value: object) -> str:
    if not value:
        return ""
    try:
        return str(email.header.make_header(email.header.decode_header(str(value))))
    except (ValueError, LookupError, UnicodeDecodeError):
        return str(value)


def safe_name(text: str, max_length: int = 80, fallback: str = "untitled") -> str:
    """A file or folder name that cannot escape the archive directory."""
    text = UNSAFE_PATH_CHARS.sub("_", text).strip(" .")
    text = text.replace("..", "_")
    return text[:max_length] or fallback


def build_search(options: CleanOptions) -> list[str]:
    criteria = ["UNDELETED", "BEFORE", imap_date(date.fromisoformat(options.before))]
    if options.since:
        criteria += ["SINCE", imap_date(date.fromisoformat(options.since))]
    if options.min_size_kb > 0:
        criteria += ["LARGER", str(options.min_size_kb * 1024)]
    return criteria


def is_attachment(part: Message, include_inline: bool = False) -> bool:
    disposition = part.get_content_disposition()
    if disposition == "attachment":
        return True
    if disposition == "inline" or part.get("Content-ID"):
        return include_inline and part.get_content_maintype() not in ("text", "multipart")
    # older mail clients: a named file without Content-Disposition
    return (
        disposition is None
        and bool(part.get_filename())
        and part.get_content_maintype() not in ("text", "multipart", "message")
    )


def attachment_bytes(part: Message) -> bytes:
    payload = part.get_payload(decode=True)
    if isinstance(payload, bytes):
        return payload
    return part.as_bytes()  # e.g. an attached message/rfc822


def placeholder(filename: str, size: int, archived_as: str | None) -> MIMEText:
    lines = [
        "[Attachment moved to the file server to reduce the mailbox size]",
        f"File: {filename}",
        f"Size: {human_size(size)}",
    ]
    if archived_as:
        lines.append(f"Archive: {archived_as}")
    lines.append(f"Removed on: {date.today():%Y-%m-%d}")
    part = MIMEText("\n".join(lines) + "\n", "plain", "utf-8")
    part.add_header("Content-Disposition", "inline")
    return part


def strip_attachments(
    message: Message, include_inline: bool, archive: Path | None, archive_root: Path | None
) -> list[tuple[str, int]]:
    """Replace attachments with notes (in place). When `archive` is given, attachments are saved there first."""
    removed: list[tuple[str, int]] = []
    used_names: set[str] = set()

    def store(filename: str, data: bytes) -> str | None:
        if archive is None or archive_root is None:
            return None
        base = safe_name(filename, fallback="attachment")
        name, n = base, 1
        while name in used_names:
            n += 1
            stem, dot, ext = base.rpartition(".")
            name = f"{stem}_{n}.{ext}" if dot else f"{base}_{n}"
        used_names.add(name)
        target = archive / name
        _write_file(target, data)
        return str(target.relative_to(archive_root))

    def walk(container: Message) -> None:
        payload = container.get_payload()
        if not isinstance(payload, list):
            return
        new_payload: list[Message | str] = []
        for part in payload:
            if not isinstance(part, Message):
                new_payload.append(part)
                continue
            if is_attachment(part, include_inline):
                filename = decode_header_value(part.get_filename()) or f"unnamed.{part.get_content_subtype()}"
                data = attachment_bytes(part)
                archived_as = store(filename, data)
                removed.append((filename, len(data)))
                new_payload.append(placeholder(filename, len(data), archived_as))
            else:
                if part.is_multipart():
                    walk(part)  # attachments inside a forwarded message
                new_payload.append(part)
        container.set_payload(new_payload)

    if message.is_multipart():  # a message that is a single file is left alone
        walk(message)
    if removed:
        message["X-Attachments-Archived"] = f"{len(removed)}; {date.today():%Y-%m-%d}"
    return removed


def _write_file(path: Path, data: bytes) -> None:
    # owner only: archived attachments are confidential mail; share access comes from the mount options
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


class CleanerEngine:
    name = "cleaner"

    def clean(self, mailbox: Endpoint, options: CleanOptions, archive_dir: Path, ctx: RunContext) -> Progress:
        if mailbox.host.lower() in GMAIL_HOSTS:
            raise EngineError(
                "Gmail is not supported: labels are not folders, so deleting a message from a folder "
                "does not remove it from All Mail",
                transient=False,
            )
        progress = Progress(note="connecting")
        ctx.report(progress)
        apply = ctx.mode is Mode.RUN
        if apply and not archive_dir.is_dir():
            raise EngineError(f"archive directory {archive_dir} is not mounted", transient=False)
        client = ImapClient.connect(mailbox, verify_tls=ctx.verify_tls, timeout=ctx.io_timeout, label="mailbox")
        try:
            ctx.log(f"Logged in to {mailbox.label()}")
            if ctx.mode is Mode.CHECK:
                progress.note = "login OK"
                return progress
            if options.all_folders:
                folders = [f.name for f in client.list_folders() if not any(r in f.flags for r in SKIPPED_ROLES)]
            else:
                folders = list(options.folders)
            progress.total = 0
            progress.note = None
            mailbox_root = archive_dir / safe_name(mailbox.user, fallback="mailbox")
            for folder in folders:
                ctx.checkpoint()
                self._folder(client, folder, options, mailbox_root, archive_dir, ctx, progress, apply)
        finally:
            client.close()
        verb = "Archived" if apply else "Would archive"
        ctx.log(
            f"{verb} {progress.items} attachments from {progress.changed} messages, "
            f"{human_size(progress.bytes)} freed" + ("" if apply else " [preview - nothing was changed]")
        )
        return progress

    def _folder(
        self,
        client: ImapClient,
        folder: str,
        options: CleanOptions,
        mailbox_root: Path,
        archive_root: Path,
        ctx: RunContext,
        progress: Progress,
        apply: bool,
    ) -> None:
        client.select(folder, readonly=not apply)
        uids = client.search(*build_search(options))
        progress.folder = folder
        progress.total = (progress.total or 0) + len(uids)
        ctx.log(f"{folder}: {len(uids)} messages match")
        ctx.report(progress)
        needs_expunge = False
        for meta in client.fetch_meta(uids):
            ctx.checkpoint()
            progress.done += 1
            ctx.report(progress)
            raw = client.fetch_body(meta.uid)
            message = email.message_from_bytes(raw, policy=email.policy.compat32)
            subject = decode_header_value(message.get("Subject")) or "(no subject)"
            digest = hashlib.sha256(raw).hexdigest()[:10]
            stamp = datetime.now().strftime("%Y%m%d")
            archive = mailbox_root / safe_name(folder) / f"{stamp}_{meta.uid}_{digest}_{safe_name(subject, 50)}"
            try:
                removed = strip_attachments(
                    message, options.include_inline, archive if apply else None, archive_root if apply else None
                )
                if removed and apply and options.keep_eml_backup:
                    _write_file(archive / "original.eml", raw)
            except OSError as exc:
                progress.errors += 1
                ctx.log(f"  UID {meta.uid}: cannot write to the archive ({exc}); message left untouched")
                continue
            if not removed:
                continue
            new_raw = message.as_bytes(policy=OUTPUT_POLICY)
            files = ", ".join(f"{name} ({human_size(size)})" for name, size in removed)
            ctx.log(f"  {subject[:60]} | {files}")
            if apply:
                client.append(folder, meta.flags, meta.internal_date, new_raw)
                if not client.delete(meta.uid):
                    needs_expunge = True
            progress.changed += 1
            progress.items += len(removed)
            progress.bytes += max(0, len(raw) - len(new_raw))
            ctx.report(progress)
        if needs_expunge:
            client.expunge()
