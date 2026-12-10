from __future__ import annotations

import io
import subprocess
import sys

import pytest

from imap_migration_hub import cli
from imap_migration_hub.security import Vault, verify_password

from .conftest import ADMIN_HASH, KEY

ENV = {"IMH_SECRET_KEY": KEY, "IMH_ADMIN_USER": "admin", "IMH_ADMIN_PASSWORD_HASH": ADMIN_HASH}


def test_gen_key(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["gen-key"]) == 0
    key = capsys.readouterr().out.strip()
    Vault(key)  # valid Fernet key


def test_hash_password_stdin(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO("a long enough password\n"))
    assert cli.main(["hash-password", "--stdin"]) == 0
    encoded = capsys.readouterr().out.strip()
    assert verify_password("a long enough password", encoded)


def test_hash_password_rules(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO("short\n"))
    assert cli.main(["hash-password", "--stdin"]) == 1
    answers = iter(["first password!!", "second password!"])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": next(answers))
    assert cli.main(["hash-password"]) == 1
    assert "do not match" in capsys.readouterr().err
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "same password 123")
    assert cli.main(["hash-password"]) == 0


def test_check_config(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    assert cli.main(["check-config"]) == 0
    assert "TLS verification on" in capsys.readouterr().out
    monkeypatch.setenv("IMH_ENGINE", "bogus")
    assert cli.main(["check-config"]) == cli.EXIT_CONFIG
    assert "Configuration error" in capsys.readouterr().err


def test_worker_and_serve_wire_up(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:  # type: ignore[no-untyped-def]
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("IMH_DATA_DIR", str(tmp_path))
    started: list[str] = []

    import imap_migration_hub.worker as worker_mod

    monkeypatch.setattr(worker_mod.Worker, "run_forever", lambda self: started.append("worker"))
    assert cli.main(["worker"]) == 0

    import uvicorn

    def fake_run(app, **kw):  # type: ignore[no-untyped-def]
        assert kw["server_header"] is False
        assert kw["proxy_headers"] is True
        started.append("serve")

    monkeypatch.setattr(uvicorn, "run", fake_run)
    assert cli.main(["serve", "--port", "9999"]) == 0
    assert started == ["worker", "serve"]


def test_module_entrypoint() -> None:
    out = subprocess.run(
        [sys.executable, "-m", "imap_migration_hub", "--version"], capture_output=True, text=True, check=True
    )
    assert out.stdout.startswith("imap-migration-hub 0.1.0")
