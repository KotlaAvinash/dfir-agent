from __future__ import annotations

from typing import Protocol

from ..llm.router import Router
from ..llm.types import ChatModel, ModelError


class TeamModels(Protocol):
    def model(self, role: str) -> ChatModel: ...

    def voters(self, role: str) -> list[ChatModel]: ...

    def prices(self) -> dict[str, tuple[float, float]]: ...


def role_chain(role: str) -> list[str]:
    """Lookup order for a role: itself, its base role (specialist-eventlogs -> specialist), lead."""
    chain = [role]
    base = role.split("-")[0]
    if base not in chain:
        chain.append(base)
    if "lead" not in chain:
        chain.append("lead")
    return chain


class RouterModels:
    def __init__(self, router: Router):
        self._router = router

    def _configured(self, role: str) -> str:
        for r in role_chain(role):
            if r in self._router.roles:
                return r
        raise ModelError(f"no models configured for role {role!r}")

    def model(self, role: str) -> ChatModel:
        return self._router.for_role(self._configured(role))

    def voters(self, role: str) -> list[ChatModel]:
        return self._router.voter_models(self._configured(role))

    def prices(self) -> dict[str, tuple[float, float]]:
        return self._router.prices()


class StaticModels:
    """Fixed models for tests and embedding: by role (same lookup chain), then a default."""

    def __init__(self, by_role: dict[str, ChatModel] | None = None,
                 default: ChatModel | None = None, voters: list[ChatModel] | None = None,
                 prices: dict | None = None):
        self._by_role = dict(by_role or {})
        self._default = default
        self._voters = voters
        self._prices = dict(prices or {})

    def model(self, role: str) -> ChatModel:
        for r in role_chain(role):
            if r in self._by_role:
                return self._by_role[r]
        if self._default is not None:
            return self._default
        raise ModelError(f"no model configured for role {role!r}")

    def voters(self, role: str) -> list[ChatModel]:
        return list(self._voters) if self._voters else [self.model(role)]

    def prices(self) -> dict[str, tuple[float, float]]:
        return dict(self._prices)
