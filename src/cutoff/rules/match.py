from __future__ import annotations

from dataclasses import dataclass


@dataclass
class RuleMatch:
    rule: str
    reason: str
    severity: str = "high"
    # "ask" lets a human approve the call; "deny" is for calls that switch the gate off.
    decision: str = "ask"
