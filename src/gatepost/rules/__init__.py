"""Aggregates Gatepost's original rule packs."""

from ..models import Rule
from . import agent, code, config, secrets

ALL_RULES: list[Rule] = [
    *secrets.RULES,
    *code.RULES,
    *agent.RULES,
    *config.RULES,
]

RULES_BY_ID: dict[str, Rule] = {rule.id: rule for rule in ALL_RULES}

__all__ = ["ALL_RULES", "RULES_BY_ID"]
