from __future__ import annotations

import shutil
import socket
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

import fixtures


@pytest.fixture(scope="session")
def built(tmp_path_factory) -> dict[str, Path]:
    return fixtures.build_all(tmp_path_factory.mktemp("planted"))


@pytest.fixture
def files(built, tmp_path) -> dict[str, Path]:
    """A private copy of every fixture, so a test can change them freely."""
    copies = {}
    for name, path in built.items():
        copies[name] = tmp_path / path.name
        shutil.copyfile(path, copies[name])
    return copies


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """leaky must never open a connection. Any attempt, in any test, fails that test."""
    def refuse(*args, **kwargs):
        raise AssertionError("leaky tried to use the network")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setenv("COLUMNS", "100")
