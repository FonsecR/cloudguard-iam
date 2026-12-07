"""Typed Pydantic v2 models for AWS IAM principals, policies, and snapshots."""

from __future__ import annotations

import json
from typing import Any, Literal
from urllib.parse import unquote

from pydantic import BaseModel, Field, field_validator


def _ensure_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]


class Statement(BaseModel):
    """Normalized AWS IAM policy statement."""

    sid: str | None = Field(default=None, alias="Sid")
    effect: Literal["Allow", "Deny"] = Field(alias="Effect")
    actions: list[str] = Field(default_factory=list, alias="Action")
    not_actions: list[str] = Field(default_factory=list, alias="NotAction")
    resources: list[str] = Field(default_factory=list, alias="Resource")
    not_resources: list[str] = Field(default_factory=list, alias="NotResource")
    condition: dict[str, dict[str, Any]] = Field(default_factory=dict, alias="Condition")
    principal: dict[str, list[str]] = Field(default_factory=dict, alias="Principal")

    model_config = {"populate_by_name": True, "extra": "ignore"}

    @field_validator("actions", "not_actions", "resources", "not_resources", mode="before")
    @classmethod
    def normalize_str_or_list(cls, v: Any) -> list[str]:
        return _ensure_list(v)

    @field_validator("principal", mode="before")
    @classmethod
    def normalize_principal(cls, v: Any) -> dict[str, list[str]]:
        if v is None:
            return {}
        if v == "*":
            return {"AWS": ["*"]}
        if isinstance(v, dict):
            return {str(k): _ensure_list(val) for k, val in v.items()}
        return {}


class PolicyDocument(BaseModel):
    """Normalized AWS IAM policy document."""

    version: str = Field(default="2012-10-17", alias="Version")
    statements: list[Statement] = Field(default_factory=list, alias="Statement")

    model_config = {"populate_by_name": True, "extra": "ignore"}

    @field_validator("statements", mode="before")
    @classmethod
    def normalize_statements(cls, v: Any) -> list[Any]:
        if v is None:
            return []
        if isinstance(v, dict):
            return [v]
        return v

    @classmethod
    def from_raw(cls, raw: str | dict[str, Any] | None) -> "PolicyDocument":
        if not raw:
            return cls()
        if isinstance(raw, str):
            decoded = unquote(raw)
            data = json.loads(decoded)
        else:
            data = raw
        return cls.model_validate(data)


class AttachedPolicy(BaseModel):
    name: str
    arn: str | None = None
    source: Literal["inline", "managed", "group", "boundary"] = "managed"
    document: PolicyDocument = Field(default_factory=PolicyDocument)


class IAMPrincipal(BaseModel):
    """Unified representation of an AWS IAM User, Role, or Group."""

    name: str
    arn: str
    principal_type: Literal["user", "role", "group"]
    policies: list[AttachedPolicy] = Field(default_factory=list)
    boundary: AttachedPolicy | None = None
    trust_policy: PolicyDocument | None = None
    groups: list[str] = Field(default_factory=list)


class IAMSnapshot(BaseModel):
    """Complete collected IAM state ready for offline analysis."""

    account_id: str = "000000000000"
    source: str = "offline"
    partial_visibility: bool = False
    warnings: list[str] = Field(default_factory=list)
    principals: list[IAMPrincipal] = Field(default_factory=list)
