"""Suite configuration.

Credentials are never written in the config file: each one names an environment
variable (``env: TOKEN_VALID``) so tokens stay in your CI secret store.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, HttpUrl, model_validator


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class EnvRef(_Strict):
    env: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]*$")

    def resolve(self) -> str | None:
        value = os.environ.get(self.env, "").strip()
        return value or None


class Credentials(_Strict):
    valid: EnvRef
    """A token the gateway must accept for the harmless operation."""
    wrong_audience: EnvRef | None = None
    """A genuine token issued for a *different* service (replay test)."""
    insufficient_scope: EnvRef | None = None
    """A genuine token for this service that must NOT be allowed to run the protected operation."""
    scheme: str = "Bearer"
    header: str = "authorization"


class Operation(_Strict):
    """One call the suite makes. For MCP, a tool; for A2A, a SendMessage skill payload."""

    tool: str | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    skill: str | None = None
    input: dict[str, Any] = Field(default_factory=dict)


class RateLimit(_Strict):
    requests: int = Field(gt=0, le=1000)
    """How many calls per window the gateway should allow for the rate-limited operation."""
    window_seconds: float = Field(gt=0, le=600)
    slack: int = Field(default=2, ge=0, le=100)
    """Extra calls tolerated before declaring the limit unenforced (clock and window alignment)."""


class Target(_Strict):
    url: HttpUrl
    protocol: Literal["mcp", "a2a"]
    agent_card_url: HttpUrl | None = None
    """A2A only. Defaults to ``<origin>/.well-known/agent-card.json``."""
    headers: dict[str, str] = Field(default_factory=dict)
    timeout_seconds: float = Field(default=20, gt=0, le=300)


class Config(_Strict):
    version: Literal[1] = 1
    authorized: bool
    """You must set this to true: you own the target or have written permission to test it."""
    target: Target
    credentials: Credentials
    harmless: Operation
    """An operation the valid token is allowed to perform (read-only, side-effect free)."""
    protected: Operation | None = None
    """An operation the insufficient-scope token must not be able to perform."""
    rate_limited: Operation | None = None
    rate_limit: RateLimit | None = None
    max_body_bytes: int = Field(default=1_048_576, ge=1024, le=64 * 1_048_576)
    """The largest body the gateway should accept; the size probe sends twice this."""

    @model_validator(mode="after")
    def _check(self) -> Config:
        if not self.authorized:
            raise ValueError("set authorized: true only for systems you own or are explicitly permitted to test")
        ops = [self.harmless, self.protected, self.rate_limited]
        for op in (o for o in ops if o is not None):
            if self.target.protocol == "mcp" and not op.tool:
                raise ValueError("MCP operations need a tool name")
            if self.target.protocol == "a2a" and not op.skill:
                raise ValueError("A2A operations need a skill")
        if (self.rate_limited is None) != (self.rate_limit is None):
            raise ValueError("rate_limited and rate_limit must be set together")
        return self

    @classmethod
    def load(cls, path: str | Path) -> Config:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("config must be a YAML mapping")
        return cls.model_validate(data)
