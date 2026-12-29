from __future__ import annotations

import argparse
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

from .agent import PlaybookAgent
from .journal import Journal
from .queue import IncidentQueue
from .runner import Runner
from .scenarios import SCENARIOS, park
from .server import make_server


def play(name: str, folder: Path) -> None:
    title, target, alerts, make_agent = SCENARIOS[name]
    sim = park()
    journal = Journal(folder / name / "journal.jsonl", folder / name / "copy" / "journal.jsonl")
    queue = IncidentQueue(sim.clock, sim.firing)
    runner = Runner(sim.run, sim.firing, journal, sim.clock, tuple(sim.hosts), protected=frozenset({"db-1"}))
    print(f"=== {title} ===")
    for alert in alerts:
        queue.receive(target, alert)
        sim.advance(seconds=20)
    sim.advance(seconds=90)
    incident = queue.next_due()
    assert incident is not None
    report = runner.investigate(incident, make_agent())
    queue.finish(incident, report.verdict)
    print(report.text())
    if report.follow_ups:
        sim.advance(hours=24)
        back = runner.follow_up(report)
        print(f"  24 hours later: {'WARNING, ' + ', '.join(back) + ' is back' if back else 'still fine'}")
    print()


def serve(port: int, folder: Path) -> None:
    token = os.environ.get("INCIDENT_AGENT_TOKEN", "")
    if len(token) < 16:
        sys.exit("Set INCIDENT_AGENT_TOKEN to at least 16 characters.")
    sim, lock = park(), threading.Lock()
    queue = IncidentQueue(time.time, sim.firing, state_file=folder / "state.json", group_wait=5)
    journal = Journal(folder / "journal.jsonl", folder / "copy" / "journal.jsonl")
    runner = Runner(sim.run, sim.firing, journal, time.time, tuple(sim.hosts), protected=frozenset({"db-1"}))

    def work() -> None:
        while True:
            with lock:
                incident = queue.next_due()
                earlier = tuple(i.result for i in queue.earlier(incident)) if incident else ()
            if incident:
                report = runner.investigate(incident, PlaybookAgent(), earlier)
                with lock:
                    queue.finish(incident, report.verdict)
                print(report.text(), flush=True)
            time.sleep(1)

    threading.Thread(target=work, daemon=True).start()
    server = make_server(("127.0.0.1", port), queue, lock, token, frozenset(sim.hosts))
    print(f"Simulated hosts: {', '.join(sim.hosts)}. Send alerts to http://127.0.0.1:{server.server_port}/alerts", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


def main() -> None:
    parser = argparse.ArgumentParser(prog="incident-agent", description="Demo against a simulated server park.")
    commands = parser.add_subparsers(dest="command", required=True)
    demo = commands.add_parser("demo", help="play the invented incidents")
    demo.add_argument("scenario", nargs="?", choices=[*SCENARIOS, "all"], default="all")
    server = commands.add_parser("serve", help="receive alerts over HTTP on this machine")
    server.add_argument("--port", type=int, default=8099)
    server.add_argument("--data", type=Path, default=Path("var"))
    args = parser.parse_args()
    if args.command == "serve":
        return serve(args.port, args.data)
    with tempfile.TemporaryDirectory() as folder:
        for name in SCENARIOS if args.scenario == "all" else [args.scenario]:
            play(name, Path(folder))


if __name__ == "__main__":
    main()
