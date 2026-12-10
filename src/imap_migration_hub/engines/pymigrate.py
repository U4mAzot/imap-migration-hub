"""Built-in migration engine (pure Python).

Used when imapsync is not installed, or as the failover engine. It is incremental like imapsync:
a message is copied only if its Message-ID (or size + date when there is none) is not in the
destination folder yet, so a retried or repeated run never creates duplicates.
"""

from __future__ import annotations

from imap_migration_hub.engines.base import RunContext
from imap_migration_hub.engines.imap import Folder, ImapClient
from imap_migration_hub.models import Endpoint, Mode, Progress

TRANSFER_FLAGS_SKIP = {"\\recent"}


def map_folder_name(folder: Folder, target_delimiter: str | None, target_special: dict[str, str]) -> str:
    """Pick the destination folder: same special-use role first ("Sent" -> "Wysłane"), then the same path."""
    if folder.name.upper() == "INBOX":
        return "INBOX"
    role = folder.special_use
    if role and role in target_special:
        return target_special[role]
    name = folder.name
    if folder.delimiter and target_delimiter and folder.delimiter != target_delimiter:
        name = name.replace(target_delimiter, "_").replace(folder.delimiter, target_delimiter)
    return name


class PythonMigrationEngine:
    name = "python"

    def migrate(self, source: Endpoint, target: Endpoint, ctx: RunContext) -> Progress:
        progress = Progress(note="connecting")
        ctx.report(progress)
        src = ImapClient.connect(source, verify_tls=ctx.verify_tls, timeout=ctx.io_timeout, label="source")
        try:
            dst = ImapClient.connect(target, verify_tls=ctx.verify_tls, timeout=ctx.io_timeout, label="destination")
            try:
                ctx.log(f"Logged in to {source.label()} and {target.label()}")
                if ctx.mode is Mode.CHECK:
                    progress.note = "login OK on both mailboxes"
                    return progress
                return self._copy(src, dst, ctx, progress)
            finally:
                dst.close()
        finally:
            src.close()

    def _copy(self, src: ImapClient, dst: ImapClient, ctx: RunContext, progress: Progress) -> Progress:
        dry = ctx.mode is Mode.DRY
        source_folders = src.list_folders()
        target_folders = dst.list_folders()
        target_names = {f.name for f in target_folders}
        target_delimiter = next((f.delimiter for f in target_folders if f.delimiter), "/")
        target_special = {f.special_use: f.name for f in target_folders if f.special_use}

        plan: list[tuple[Folder, str, int]] = []
        for folder in source_folders:
            count = src.select(folder.name, readonly=True)
            plan.append((folder, map_folder_name(folder, target_delimiter, target_special), count))
        progress.total = sum(count for _, _, count in plan)
        progress.note = None
        ctx.log(f"{len(plan)} folders, {progress.total} messages on the source")
        ctx.report(progress)

        seen_on_target: dict[str, set[str]] = {}
        for folder, target_name, _ in plan:
            ctx.checkpoint()
            progress.folder = folder.display
            if target_name in seen_on_target:
                existing = seen_on_target[target_name]  # several source folders map to one target
            elif target_name in target_names:
                dst.select(target_name, readonly=True)
                existing = {m.dedup_key for m in dst.fetch_meta(dst.search("ALL"))}
            else:
                ctx.log(f"Create folder {target_name}" + (" (dry run)" if dry else ""))
                if not dry:
                    dst.create(target_name)
                existing = set()
            seen_on_target[target_name] = existing

            src.select(folder.name, readonly=True)
            messages = src.fetch_meta(src.search("ALL"))
            copied_here = 0
            for meta in messages:
                ctx.checkpoint()
                if meta.dedup_key in existing:
                    progress.skipped += 1
                else:
                    if not dry:
                        raw = src.fetch_body(meta.uid)
                        flags = [f for f in meta.flags if f.lower() not in TRANSFER_FLAGS_SKIP]
                        dst.append(target_name, flags, meta.internal_date, raw)
                    existing.add(meta.dedup_key)
                    progress.done += 1
                    progress.bytes += meta.size
                    copied_here += 1
                ctx.report(progress)
            verb = "would copy" if dry else "copied"
            ctx.log(
                f"{folder.display} -> {target_name}: {verb} {copied_here}, already there {len(messages) - copied_here}"
            )
        progress.folder = None
        ctx.log(
            f"Messages transferred: {progress.done}, skipped (already on destination): {progress.skipped}"
            + (" [dry run - nothing was changed]" if dry else "")
        )
        return progress
