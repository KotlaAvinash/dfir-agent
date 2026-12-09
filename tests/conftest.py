"""Suite-wide: no test ever reaches the real OS credential store (Windows Credential Manager).

Every test gets a fresh in-memory keyring and an empty per-run key cache.
"""
from __future__ import annotations

import pytest
from keyring.backend import KeyringBackend
from keyring.errors import PasswordDeleteError

from dfir.llm import keystore


class MemoryKeyring(KeyringBackend):
    priority = 1

    def __init__(self) -> None:
        super().__init__()
        self.store: dict[tuple[str, str], str] = {}

    def get_password(self, service, username):
        return self.store.get((service, username))

    def set_password(self, service, username, password):
        self.store[(service, username)] = password

    def delete_password(self, service, username):
        if self.store.pop((service, username), None) is None:
            raise PasswordDeleteError("not found")


@pytest.fixture(autouse=True)
def memory_keyring(monkeypatch):
    kr = MemoryKeyring()
    monkeypatch.setattr(keystore, "_BACKEND", kr)
    monkeypatch.setattr(keystore, "_session", {})
    return kr
