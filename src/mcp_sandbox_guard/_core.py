"""Shared wire models and stable UTF-8 fingerprints."""

import hashlib
import json
from dataclasses import asdict, is_dataclass
from enum import StrEnum

from pydantic import BaseModel, ConfigDict


class GuardModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, allow_inf_nan=False)


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Decision(StrEnum):
    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


def canonical_json(value: object) -> str:
    if isinstance(value, BaseModel):
        value = value.model_dump(mode="json")
    elif is_dataclass(value) and not isinstance(value, type):
        value = asdict(value)
    return json.dumps(
        value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False
    )


def sha256_canonical(value: object) -> str:
    return hashlib.sha256(canonical_json(value).encode("ascii")).hexdigest()
