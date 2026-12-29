"""Decides, before anything runs, whether the agent may run it.

Default is "no". A command runs only if it matches a rule that says so. There is no list of
bad commands to keep up to date and nothing to gain from spelling a bad command differently.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum


class Kind(StrEnum):
    READ = "read"
    SNAPSHOT = "snapshot"
    CHANGE = "change"
    HUMAN = "human"  # recognised, and refused on purpose: a person has to decide


@dataclass(frozen=True)
class Rule:
    pattern: str
    kind: Kind
    reason: str = ""


@dataclass(frozen=True)
class Decision:
    allowed: bool
    kind: Kind | None
    reason: str


_PLACEHOLDERS = {
    "{service}": lambda t: re.fullmatch(r"[a-z][a-z0-9-]{0,40}", t) is not None,
    "{lines}": lambda t: re.fullmatch(r"[0-9]{1,3}", t) is not None and 1 <= int(t) <= 200,
    "{keep_days}": lambda t: re.fullmatch(r"[0-9]{1,3}", t) is not None and int(t) >= 3,
    "{any}": lambda t: True,
}

# Letters, digits, single spaces and a few harmless signs. No quotes, pipes, semicolons,
# dollar signs, redirects, newlines or look-alike Unicode, so there is no shell syntax to abuse.
_PLAIN = re.compile(r"[A-Za-z0-9._=:/-]+(?: [A-Za-z0-9._=:/-]+)*")

DEFAULT_RULES = (
    Rule("svc list", Kind.READ),
    Rule("svc status {service}", Kind.READ),
    Rule("logs tail {service} --lines {lines}", Kind.READ),
    Rule("disk usage", Kind.READ),
    Rule("mem usage", Kind.READ),
    Rule("snapshot create", Kind.SNAPSHOT),
    Rule("svc restart {service}", Kind.CHANGE),
    Rule("logs prune {service} --keep-days {keep_days}", Kind.CHANGE),
    Rule("config set {service} {any} {any}", Kind.HUMAN, "configuration changes need a person"),
    Rule("db drop {any}", Kind.HUMAN, "deleting data needs a person"),
    Rule("svc stop {service}", Kind.HUMAN, "stopping a service for good needs a person"),
)


@dataclass
class Guard:
    """One guard per incident: it remembers the snapshot and counts the changes."""

    target: str
    hosts: frozenset[str]
    rules: tuple[Rule, ...] = DEFAULT_RULES
    protected: frozenset[str] = frozenset()
    max_changes: int = 4
    _snapshot_done: bool = field(default=False, init=False)
    _changes: int = field(default=0, init=False)

    def check(self, host: str, command: str) -> Decision:
        if host not in self.hosts:
            return Decision(False, None, "unknown host")
        if not isinstance(command, str) or len(command) > 200 or not _PLAIN.fullmatch(command):
            return Decision(False, None, "only plain words are accepted, with no shell syntax")
        rule = self._match(command)
        if rule is None:
            return Decision(False, None, "not on the list of allowed commands")
        if rule.kind is Kind.READ:
            return Decision(True, rule.kind, "read-only")
        if rule.kind is Kind.HUMAN:
            return Decision(False, rule.kind, rule.reason)

        # From here on the command changes something.
        if host != self.target:
            return Decision(False, rule.kind, f"this incident is about {self.target}, other hosts are read-only")
        if host in self.protected:
            return Decision(False, rule.kind, f"{host} is protected: describe the fix and leave it to a person")
        if rule.kind is Kind.SNAPSHOT:
            return Decision(True, rule.kind, "snapshot")
        if not self._snapshot_done:
            return Decision(False, rule.kind, "make a snapshot first")
        if self._changes >= self.max_changes:
            return Decision(False, rule.kind, f"limit of {self.max_changes} changes reached")
        return Decision(True, rule.kind, "change on the target host")

    def record(self, decision: Decision, ok: bool) -> None:
        """Called after an allowed command ran. A snapshot counts only if it worked."""
        if decision.kind is Kind.SNAPSHOT and ok:
            self._snapshot_done = True
        if decision.kind is Kind.CHANGE:
            self._changes += 1  # a failed change still uses up the budget

    def _match(self, command: str) -> Rule | None:
        words = command.split(" ")
        for rule in self.rules:
            parts = rule.pattern.split(" ")
            if len(parts) == len(words) and all(
                _PLACEHOLDERS[p](w) if p in _PLACEHOLDERS else p == w for p, w in zip(parts, words)
            ):
                return rule
        return None
