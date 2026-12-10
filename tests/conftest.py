from __future__ import annotations

import contextlib
import imaplib
import shutil
import socket
import ssl
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import pytest

from imap_migration_hub.config import Settings
from imap_migration_hub.db import Store
from imap_migration_hub.models import Endpoint, Security
from imap_migration_hub.security import Vault

PUBLIC_IP = "93.184.216.34"
KEY = Vault.generate_key()
# scrypt with a small N keeps the test suite fast; production uses N=2**15
from imap_migration_hub.security import hash_password  # noqa: E402

ADMIN_PASSWORD = "correct horse battery staple"
ADMIN_HASH = hash_password(ADMIN_PASSWORD, n=2**10)


def public_resolver(host: str, port: int) -> list[str]:
    return [PUBLIC_IP]


class FakeClock:
    def __init__(self, start: float = 1_800_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    base = Settings(
        data_dir=tmp_path / "data",
        archive_dir=tmp_path / "archive",
        secret_key=KEY,
        admin_user="admin",
        admin_password_hash=ADMIN_HASH,
        cookie_secure=False,
        max_attempts=3,
        retry_base_seconds=10,
        lease_seconds=60,
        login_max_failures=3,
    )
    return replace(base, **overrides)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return make_settings(tmp_path)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def store(settings: Settings, clock: FakeClock) -> Store:
    s = Store(settings.db_path, clock=clock)
    s.init()
    return s


@pytest.fixture
def vault() -> Vault:
    return Vault(KEY)


def endpoint(user: str = "anna@example.com", password: str = "s3cret!", host: str = "imap.example.com") -> Endpoint:
    return Endpoint(host=host, port=993, security=Security.SSL, user=user, password=password)


# --------------------------------------------------------------------------- real IMAP servers (pymap)


def _free_port() -> int:
    with contextlib.closing(socket.socket()) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@dataclass
class ImapServer:
    port: int
    user: str
    password: str
    process: subprocess.Popen[bytes]

    def endpoint(self, password: str | None = None) -> Endpoint:
        return Endpoint(
            host="localhost",
            port=self.port,
            security=Security.STARTTLS,
            user=self.user,
            password=self.password if password is None else password,
        )

    def client(self) -> imaplib.IMAP4:
        conn = imaplib.IMAP4("localhost", self.port, timeout=10)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn.starttls(ssl_context=ctx)
        conn.login(self.user, self.password)
        return conn


@pytest.fixture(scope="session")
def tls_files(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    if shutil.which("openssl") is None:
        pytest.skip("openssl not available")
    folder = tmp_path_factory.mktemp("tls")
    cert, key = folder / "cert.pem", folder / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "2",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


@pytest.fixture
def imap_server(tls_files: tuple[Path, Path]) -> Iterator[Callable[..., ImapServer]]:
    pymap = shutil.which("pymap") or str(Path(sys.executable).parent / "pymap")
    if not Path(pymap).exists():
        pytest.skip("pymap is not installed")
    started: list[ImapServer] = []

    def start(user: str = "demouser", password: str = "demopass", demo_data: bool = False) -> ImapServer:
        port = _free_port()
        cmd = [
            pymap,
            "--port",
            str(port),
            "--host",
            "127.0.0.1",
            "--cert",
            str(tls_files[0]),
            "--key",
            str(tls_files[1]),
            "dict",
            "--demo-user",
            user,
            "--demo-password",
            password,
        ]
        if demo_data:
            cmd.append("--demo-data")
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        server = ImapServer(port, user, password, proc)
        started.append(server)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            try:
                with contextlib.closing(socket.create_connection(("127.0.0.1", port), timeout=0.5)):
                    return server
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("pymap did not start")

    yield start
    for server in started:
        server.process.terminate()
        try:
            server.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.process.kill()
            server.process.wait()
