"""What the agent really did, written by the system and not by the agent.

Each entry holds the hash of the one before it, so an edit, a removal or a new order breaks
the chain. Someone who can rewrite the whole file can also rebuild the chain, so every entry
is copied to a second place as it is written, and the two are compared.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

GENESIS = "0" * 64
MAX_TEXT = 500


def _hash(prev: str, body: dict) -> str:
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256((prev + text).encode()).hexdigest()


@dataclass(frozen=True)
class Integrity:
    problems: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.problems


@dataclass
class Journal:
    path: Path
    mirror: Path
    _seq: int = field(default=0, init=False)
    _last: str = field(default=GENESIS, init=False)

    def __post_init__(self) -> None:
        for path in (self.path, self.mirror):
            path.parent.mkdir(parents=True, exist_ok=True)
        entries = read_entries(self.path)
        if entries:
            self._seq, self._last = entries[-1]["seq"], entries[-1]["hash"]

    def append(self, *, ts: float, incident: str, event: str, host: str, command: str, ok: bool, detail: str) -> dict:
        body = {
            "seq": self._seq + 1, "ts": ts, "incident": incident, "event": event, "host": host,
            "command": str(command)[:MAX_TEXT], "ok": ok, "detail": detail[:MAX_TEXT],
        }
        entry = {**body, "prev": self._last, "hash": _hash(self._last, body)}
        line = json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n"
        for path in (self.mirror, self.path):  # the copy first: a crash in between leaves evidence
            with path.open("a", encoding="utf-8") as file:
                file.write(line)
                file.flush()
                os.fsync(file.fileno())
        self._seq, self._last = body["seq"], entry["hash"]
        return entry

    def entries(self, incident: str | None = None) -> list[dict]:
        return [e for e in read_entries(self.path) if incident is None or e["incident"] == incident]

    def verify(self) -> Integrity:
        problems: list[str] = []
        try:
            main, copy = read_entries(self.path), read_entries(self.mirror)
            prev = GENESIS
            for position, entry in enumerate(main, start=1):
                body = {k: v for k, v in entry.items() if k not in ("prev", "hash")}
                if entry["seq"] != position or entry["prev"] != prev or entry["hash"] != _hash(prev, body):
                    problems.append(f"chain broken at entry {position}")
                    break
                prev = entry["hash"]
        except (ValueError, KeyError, TypeError):
            return Integrity(("journal is unreadable",))
        ours, theirs = {e["seq"]: e["hash"] for e in main}, {e["seq"]: e["hash"] for e in copy}
        for label, numbers in (
            ("missing here", theirs.keys() - ours.keys()),
            ("missing in the copy", ours.keys() - theirs.keys()),
            ("different from the copy", {s for s in ours.keys() & theirs.keys() if ours[s] != theirs[s]}),
        ):
            if numbers:
                problems.append(f"entries {', '.join(map(str, sorted(numbers)))} {label}")
        return Integrity(tuple(problems))


def read_entries(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
