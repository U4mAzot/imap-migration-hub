"""Command line: `serve`, `worker`, `hash-password`, `gen-key`, `check-config`."""

from __future__ import annotations

import argparse
import getpass
import logging
import signal
import sys
from collections.abc import Sequence
from types import FrameType

from imap_migration_hub import __version__
from imap_migration_hub.config import load_settings
from imap_migration_hub.errors import ConfigError
from imap_migration_hub.security import Vault, hash_password

EXIT_OK, EXIT_CONFIG = 0, 3


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        stream=sys.stdout,
    )


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from imap_migration_hub.web.app import create_app

    settings = load_settings()
    app = create_app(settings)
    uvicorn.run(
        app,
        host=args.host,
        port=args.port,
        proxy_headers=True,
        forwarded_allow_ips=args.forwarded_allow_ips,
        server_header=False,
        date_header=False,
        access_log=True,
    )
    return EXIT_OK


def cmd_worker(args: argparse.Namespace) -> int:
    from imap_migration_hub.db import Store
    from imap_migration_hub.worker import Worker

    settings = load_settings()
    worker = Worker(settings, Store(settings.db_path), Vault(settings.secret_key))

    def stop(signum: int, frame: FrameType | None) -> None:
        logging.getLogger(__name__).info("signal %s received, finishing current jobs", signum)
        worker.stop.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    worker.run_forever()
    return EXIT_OK


def cmd_hash_password(args: argparse.Namespace) -> int:
    if args.stdin:
        password = sys.stdin.readline().rstrip("\n")
    else:
        password = getpass.getpass("Admin password: ")
        if getpass.getpass("Repeat: ") != password:
            print("Passwords do not match", file=sys.stderr)
            return 1
    if len(password) < 12:
        print("Use at least 12 characters", file=sys.stderr)
        return 1
    print(hash_password(password))
    return EXIT_OK


def cmd_gen_key(args: argparse.Namespace) -> int:
    print(Vault.generate_key())
    return EXIT_OK


def cmd_check_config(args: argparse.Namespace) -> int:
    settings = load_settings()
    Vault(settings.secret_key)
    print(
        f"OK: data {settings.data_dir}, archive {settings.archive_dir}, engine {settings.engine}, "
        f"{settings.worker_concurrency} worker slots, ports {', '.join(map(str, settings.allowed_ports))}, "
        f"TLS verification {'on' if settings.verify_tls else 'OFF'}"
    )
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="imap-migration-hub", description=__doc__)
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="run the web app")
    # 0.0.0.0 inside the container; compose decides what is published
    serve.add_argument("--host", default="0.0.0.0")  # noqa: S104  # nosec B104
    serve.add_argument("--port", type=int, default=8080)
    serve.add_argument("--forwarded-allow-ips", default="127.0.0.1", help="reverse proxy addresses to trust")
    serve.set_defaults(func=cmd_serve)

    sub.add_parser("worker", help="run the job worker").set_defaults(func=cmd_worker)

    hp = sub.add_parser("hash-password", help="print a scrypt hash for IMH_ADMIN_PASSWORD_HASH")
    hp.add_argument("--stdin", action="store_true", help="read the password from standard input")
    hp.set_defaults(func=cmd_hash_password)

    sub.add_parser("gen-key", help="print a new IMH_SECRET_KEY").set_defaults(func=cmd_gen_key)
    sub.add_parser("check-config", help="validate the environment").set_defaults(func=cmd_check_config)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    _setup_logging(args.verbose)
    try:
        return int(args.func(args))
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG
