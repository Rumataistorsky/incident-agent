"""Turns a noisy stream of alerts into one incident at a time."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path

DAY = 24 * 3600
_NAME = re.compile(r"[A-Za-z0-9._-]{1,64}")


@dataclass
class Incident:
    id: str
    target: str
    opened_at: float
    alerts: list[str] = field(default_factory=list)
    state: str = "waiting"  # waiting, running, done, cleared, escalated
    result: str = ""


class IncidentQueue:
    """
    Alerts for one host that arrive together become one incident. A short wait lets the related
    ones arrive. Only one investigation runs at a time, and a host that keeps failing goes to a
    person instead of being "fixed" for ever.
    """

    def __init__(self, clock: Callable[[], float], still_firing: Callable[[str], set[str]], *,
                 state_file: Path | None = None, group_wait: float = 90, max_runs_per_day: int = 3):
        self._clock, self._still_firing = clock, still_firing
        self._state_file = state_file
        self._group_wait, self._max_runs = group_wait, max_runs_per_day
        self.incidents: list[Incident] = []
        self._runs: dict[str, list[float]] = {}
        self._load()

    def receive(self, target: str, alert: str) -> Incident:
        if not _NAME.fullmatch(target) or not _NAME.fullmatch(alert):
            raise ValueError("target and alert names may hold letters, digits, dots, dashes and underscores")
        incident = next((i for i in self.incidents if i.target == target and i.state in ("waiting", "running")), None)
        if incident is None:
            incident = Incident(f"INC-{len(self.incidents) + 1:04d}", target, self._clock())
            self.incidents.append(incident)
        if alert not in incident.alerts:
            incident.alerts.append(alert)
        self._save()
        return incident

    def next_due(self) -> Incident | None:
        """The next incident to look into, or None. Marks it as running."""
        if any(i.state == "running" for i in self.incidents):
            return None
        now = self._clock()
        for incident in self.incidents:
            if incident.state != "waiting" or now - incident.opened_at < self._group_wait:
                continue
            try:
                firing = self._still_firing(incident.target)
            except Exception:  # monitoring is down: assume the worst, do not drop the incident
                firing = set(incident.alerts)
            if not firing & set(incident.alerts):
                incident.state, incident.result = "cleared", "the alert went away by itself"
                continue
            recent = [t for t in self._runs.get(incident.target, []) if now - t < DAY]
            if len(recent) >= self._max_runs:
                incident.state = "escalated"
                incident.result = f"{len(recent)} investigations of {incident.target} in 24 hours: this needs a person"
                continue
            self._runs[incident.target] = [*recent, now]
            incident.state = "running"
            self._save()
            return incident
        self._save()
        return None

    def finish(self, incident: Incident, result: str) -> None:
        incident.state, incident.result = "done", result
        self._save()

    def earlier(self, incident: Incident, limit: int = 3) -> list[Incident]:
        """Past incidents of the same host that share an alert, newest first."""
        same = [i for i in self.incidents if i is not incident and i.target == incident.target
                and i.state == "done" and set(i.alerts) & set(incident.alerts)]
        return same[::-1][:limit]

    def _load(self) -> None:
        if self._state_file and self._state_file.exists():
            data = json.loads(self._state_file.read_text(encoding="utf-8"))
            self.incidents = [Incident(**i) for i in data["incidents"]]
            self._runs = data["runs"]
            for incident in self.incidents:
                if incident.state == "running":  # the program stopped half-way: look again
                    incident.state = "waiting"

    def _save(self) -> None:
        if not self._state_file:
            return
        self._state_file.parent.mkdir(parents=True, exist_ok=True)
        temporary = self._state_file.with_suffix(".tmp")
        temporary.write_text(json.dumps({"incidents": [asdict(i) for i in self.incidents], "runs": self._runs}, indent=1), encoding="utf-8")
        os.replace(temporary, self._state_file)
