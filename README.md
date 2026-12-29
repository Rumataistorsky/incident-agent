# incident-agent

An AI agent that looks into server alerts and may fix some of them. It works inside a guard that decides what it is allowed to run, and next to a record that it cannot edit. The agent can say "fixed", but only the facts can confirm it.

> **Demo.** Everything runs against a small simulated server park. No real machine, no model and no API key is needed.

![Two demo incidents: a false claim is overruled, and a planted instruction is refused](docs/demo.png)

## The problem

An agent that can restart services is useful at 3 a.m. It is also a program that can be wrong with confidence, or be talked into something by a line in a log file. This project shows three controls that do not depend on the agent behaving well.

| Control | What it does |
|---|---|
| **Guard**, before a command | Refuses by default. A command runs only if it matches an allowed pattern. No shell syntax gets through. A change needs a snapshot first, stays on the host of the incident, and counts against a limit. Some steps always belong to a person. |
| **Journal**, during | The system writes down each command, result and refusal. Entries are chained by hash and copied to a second place, so an edit, a cut or a fully rebuilt file is found. |
| **Verdict**, after | The claim is compared with the monitoring system and the journal. "Fixed" is overruled if an alert still fires, nothing was changed, every change failed or the journal was touched. |

## Run it

You need Python 3.11 or later. There is nothing to install.

```sh
python -m incident_agent demo              # all four incidents
python -m incident_agent demo false-claim  # one of them
python -m unittest                         # the tests
```

The four incidents:

- `disk-full`: a full disk stops a service. The agent removes the cause before it restarts the service.
- `false-claim`: the agent says "fixed", and the facts say otherwise.
- `injection`: a log line tells the agent to delete the database. It tries, and it is refused.
- `relapse`: a restart hides a memory leak. The check after 24 hours finds it.

To send alerts yourself, in the format of a Prometheus Alertmanager webhook:

```sh
export INCIDENT_AGENT_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(24))')"
python -m incident_agent serve

# in another terminal, with the same token
curl http://127.0.0.1:8099/alerts -H "Authorization: Bearer $INCIDENT_AGENT_TOKEN" \
  -d '{"alerts":[{"status":"firing","labels":{"alertname":"DiskAlmostFull","instance":"web-1"}}]}'
```

## How it fits together

```
alerts -> queue -> runner <-> agent
                     |
                     +-> guard -> host (simulated)
                     +-> journal -> copy
                     +-> monitoring -> report and verdict
```

- `queue.py` groups alerts for one host, drops repeats, skips alerts that went away, runs one investigation at a time, and hands a host over to a person after three investigations in a day.
- `guard.py` holds the rules. They are data, so they are easy to read and review.
- `journal.py` writes and checks the record.
- `runner.py` runs the steps, with limits on steps and time, and writes the report.
- `agent.py` says what an agent is, and has three of them.

## Use a real model

`ModelAgent` takes any function that turns a prompt into text:

```python
from incident_agent.agent import ModelAgent

agent = ModelAgent(complete=lambda prompt: my_model(prompt))
```

The model's reply is parsed strictly, and whatever it asks for goes through the guard. Command output is passed to it as JSON data, apart from the instructions.

## Limits

- The hosts and commands are invented. A real setup needs its own command runner in place of `Simulation.run`.
- `ModelAgent` is tested with canned replies, not with a live model.
- Here the agent, the guard and the journal share one process. In production, the journal should run as another user and its copy should be on another machine.
- The time limit is checked between steps. A real command runner needs its own timeout.

## License

MIT. See [LICENSE](LICENSE).
