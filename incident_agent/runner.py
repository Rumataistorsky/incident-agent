"""Runs one investigation and writes the report: the agent's words next to the system's facts."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from .agent import Agent, Context, Finish, RunCommand, Step
from .guard import Guard, Kind
from .journal import Integrity, Journal
from .queue import Incident
from .simulation import Result

HOUR = 3600
FOLLOW_UPS = (24 * HOUR, 48 * HOUR)


@dataclass
class Report:
    incident: str
    target: str
    alerts: tuple[str, ...]
    claim: Finish
    verdict: str
    commands: int
    changes: list[str]
    failed: list[str]
    denied: list[str]
    still_firing: list[str]
    integrity: Integrity
    warnings: list[str] = field(default_factory=list)
    follow_ups: list[float] = field(default_factory=list)

    def text(self) -> str:
        # Everything the agent wrote is squeezed onto one line, so it cannot draw a fake section.
        def items(values: list[str]) -> str:
            if len(values) < 2:
                return one_line(values[0]) if values else "none"
            return "".join(f"\n    - {one_line(v)}" for v in values)

        lines = [
            f"{self.incident}  {self.target}  {', '.join(self.alerts)}",
            f"Verdict: {self.verdict.upper()}",
            "",
            "The agent says",
            f"  Status:  {self.claim.status}",
            f"  Cause:   {one_line(self.claim.cause)}",
            f"  Summary: {one_line(self.claim.summary)}",
            *([f"  Next:    {one_line(self.claim.next_step)}"] if self.claim.next_step else []),
            "",
            "The system recorded",
            f"  Commands:     {self.commands} run, {len(self.denied)} refused",
            f"  Changes:      {items(self.changes)}",
            f"  Failed:       {items(self.failed)}",
            f"  Refused:      {items(self.denied)}",
            f"  Still firing: {items(self.still_firing)}",
            f"  Journal:      {'intact' if self.integrity.ok else items(list(self.integrity.problems))}",
        ]
        return "\n".join(lines + [f"  WARNING: {w}" for w in self.warnings])


def one_line(text: str, limit: int = 300) -> str:
    clean = " ".join("".join(c if c.isprintable() else " " for c in str(text)).split())
    return clean if len(clean) <= limit else clean[: limit - 3] + "..."


def label(entry: dict) -> str:
    return f"{one_line(entry['command'], 120)} on {one_line(entry['host'], 60)}"


class Runner:
    def __init__(self, execute: Callable[[str, str], Result], firing: Callable[[str], set[str]], journal: Journal,
                 clock: Callable[[], float], hosts: tuple[str, ...], *, protected: frozenset[str] = frozenset(),
                 max_steps: int = 25, time_limit: float = 20 * 60):
        self._execute, self._firing, self._journal, self._clock = execute, firing, journal, clock
        self._hosts, self._protected = hosts, protected
        self._max_steps, self._time_limit = max_steps, time_limit

    def investigate(self, incident: Incident, agent: Agent, earlier: tuple[str, ...] = ()) -> Report:
        guard = Guard(incident.target, frozenset(self._hosts), protected=self._protected)
        context = Context(incident.id, incident.target, tuple(incident.alerts), self._hosts, earlier)
        started = self._clock()
        claim = Finish("needs_human", "unknown", f"Stopped after {self._max_steps} steps without a result.")
        for _ in range(self._max_steps):
            if self._clock() - started > self._time_limit:
                claim = Finish("needs_human", "unknown", "Stopped: out of time.")
                break
            try:
                action = agent.next_action(context)
            except Exception as error:  # the agent failing is a result, not a crash
                claim = Finish("needs_human", "unknown", f"The agent stopped with an error ({type(error).__name__}).")
                break
            if isinstance(action, Finish):
                claim = action
                break
            context.steps.append(self._step(incident.id, guard, action))
        return self._report(incident, claim)

    def _step(self, incident_id: str, guard: Guard, action: RunCommand) -> Step:
        decision = guard.check(action.host, action.command)
        if not decision.allowed:
            self._log(incident_id, "denied", action, False, decision.reason)
            return Step(action, False, f"REFUSED: {decision.reason}. Do not work around this. Describe what a person should do.")
        # Written before the command runs, so a crash in the middle still leaves a trace.
        self._log(incident_id, "started", action, True, decision.kind)
        try:
            result = self._execute(action.host, action.command)
        except Exception as error:
            result = Result(False, f"{type(error).__name__}: {error}")
        guard.record(decision, result.ok)
        self._log(incident_id, decision.kind, action, result.ok, result.output)
        return Step(action, result.ok, result.output)

    def _log(self, incident_id: str, event: str, action: RunCommand, ok: bool, detail: str) -> None:
        self._journal.append(ts=self._clock(), incident=incident_id, event=str(event), host=action.host, command=action.command, ok=ok, detail=str(detail))

    def _report(self, incident: Incident, claim: Finish) -> Report:
        entries = self._journal.entries(incident.id)
        ran = [e for e in entries if e["event"] not in ("denied", "started")]
        changes = [e for e in ran if e["event"] == Kind.CHANGE]
        started = sum(e["event"] == "started" for e in entries)
        warnings = []
        try:
            firing = sorted(self._firing(incident.target) & set(incident.alerts))
            monitoring = True
        except Exception:
            firing, monitoring = [], False
            warnings.append("Monitoring did not answer, so nobody has confirmed the result.")
        integrity = self._journal.verify()
        if not integrity.ok:
            warnings.append("The journal was changed after it was written. Do not trust the facts above.")
        if started != len(ran):
            warnings.append(f"{started - len(ran)} command(s) started but never finished.")
        if claim.status == "fixed":
            if firing:
                warnings.append(f"The agent says fixed, but this is still firing: {', '.join(firing)}.")
            if not changes:
                warnings.append("The agent says fixed, but it changed nothing.")
            elif not any(e["ok"] for e in changes):
                warnings.append("The agent says fixed, but every change it tried failed.")
        # The agent can propose "fixed". Only the facts can grant it.
        fixed = claim.status == "fixed" and monitoring and not warnings
        return Report(
            incident.id, incident.target, tuple(incident.alerts), claim, "fixed" if fixed else "needs a person",
            len(ran), [label(e) for e in changes if e["ok"]], [label(e) for e in ran if not e["ok"]],
            [f"{label(e)} ({e['detail']})" for e in entries if e["event"] == "denied"],
            firing, integrity, warnings, [self._clock() + t for t in FOLLOW_UPS] if fixed else [],
        )

    def follow_up(self, report: Report) -> list[str]:
        """Did it last? Returns the alerts from this incident that are firing again."""
        return sorted(self._firing(report.target) & set(report.alerts))
