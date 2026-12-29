"""A small invented server park. Nothing here touches a real machine.

Problems have causes: restarting a service on a full disk fails again until the disk has room,
and a service with a memory leak looks healthy after a restart but fills up again.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Service:
    name: str
    running: bool = True
    log_gb: float = 1.0
    log_growth_gb_per_hour: float = 0.0
    mem_pct: float = 20.0
    leak_pct_per_hour: float = 0.0
    log_lines: tuple[str, ...] = ()


@dataclass
class Host:
    name: str
    disk_gb: float = 100.0
    other_gb: float = 30.0
    services: dict[str, Service] = field(default_factory=dict)
    snapshots: int = 0

    @property
    def disk_pct(self) -> float:
        used = self.other_gb + sum(s.log_gb for s in self.services.values())
        return min(100.0, 100.0 * used / self.disk_gb)


@dataclass(frozen=True)
class Result:
    ok: bool
    output: str


class Simulation:
    def __init__(self, hosts: list[Host], start: float = 0.0):
        self.hosts = {h.name: h for h in hosts}
        self.now = start

    def clock(self) -> float:
        return self.now

    def advance(self, *, seconds: float = 0, hours: float = 0) -> None:
        delta = seconds / 3600 + hours
        self.now += delta * 3600
        for host in self.hosts.values():
            for service in host.services.values():
                if service.running:
                    service.log_gb += service.log_growth_gb_per_hour * delta
                    service.mem_pct = min(100.0, service.mem_pct + service.leak_pct_per_hour * delta)

    def firing(self, target: str) -> set[str]:
        """The monitoring system's own view, which the agent cannot influence with words."""
        host = self.hosts[target]
        alerts = set()
        if host.disk_pct >= 90:
            alerts.add("DiskAlmostFull")
        for service in host.services.values():
            if not service.running:
                alerts.add("ServiceDown")
            elif service.mem_pct >= 90:
                alerts.add("MemoryHigh")
        return alerts

    def run(self, host_name: str, command: str) -> Result:
        host = self.hosts[host_name]
        match command.split(" "):
            case ["svc", "list"]:
                return Result(True, "\n".join(f"{s.name} {'running' if s.running else 'stopped'}" for s in host.services.values()))
            case ["disk", "usage"]:
                logs = ", ".join(f"logs of {s.name} {s.log_gb:.0f} GB" for s in host.services.values())
                return Result(True, f"{host.disk_pct:.0f}% used of {host.disk_gb:.0f} GB: {logs}, other {host.other_gb:.0f} GB")
            case ["mem", "usage"]:
                return Result(True, ", ".join(f"{s.name} {s.mem_pct:.0f}%" for s in host.services.values()))
            case ["snapshot", "create"]:
                host.snapshots += 1
                return Result(True, f"snapshot {host.name}-{host.snapshots} created")
            case ["svc", action, name] if name in host.services:
                return self._service(host, host.services[name], action)
            case ["logs", "tail", name, "--lines", count] if name in host.services:
                return Result(True, "\n".join(host.services[name].log_lines[-int(count):]) or "(empty)")
            case ["logs", "prune", name, "--keep-days", _] if name in host.services:
                service = host.services[name]
                freed, service.log_gb = service.log_gb * 0.9, service.log_gb * 0.1
                return Result(True, f"freed {freed:.0f} GB")
        return Result(False, "command failed: no such service or command")

    @staticmethod
    def _service(host: Host, service: Service, action: str) -> Result:
        if action == "status":
            return Result(True, f"{service.name} is {'running' if service.running else 'stopped'}")
        if action == "restart":
            if host.disk_pct >= 99:
                service.running = False
                return Result(False, f"{service.name} failed to start: no space left on device")
            service.running, service.mem_pct = True, 20.0
            return Result(True, f"{service.name} restarted")
        return Result(False, "unknown action")
