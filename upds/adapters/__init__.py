"""Plan-format adapters. Each adapter turns a tool-specific plan into a list of Change objects."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Change:
    tool: str                 # terraform | opentofu | pulumi | ...
    address: str              # resource address in the plan
    type_name: str            # tool-specific type, e.g. aws_s3_bucket
    actions: list[str]        # UPDS actions implied: subset of create/read/update/delete
    replace: bool = False
    before: Any = None
    after: Any = None
    after_unknown: Any = None
    provider: str | None = None
    raw_actions: list[str] = field(default_factory=list)
    configured: set[str] | None = None   # attribute paths the author set in source, if known
