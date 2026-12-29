"""Receives alerts in the format that Prometheus Alertmanager sends to a webhook."""

from __future__ import annotations

import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .queue import IncidentQueue

MAX_BODY = 256 * 1024


def make_server(address: tuple[str, int], queue: IncidentQueue, lock: threading.Lock, token: str, known_hosts: frozenset[str]) -> ThreadingHTTPServer:
    if len(token) < 16:
        raise ValueError("set a token of at least 16 characters")

    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def do_GET(self) -> None:
            if self.path == "/health":
                return self._send(200, {"status": "ok"})
            if self.path == "/incidents":
                if not self._authorized():
                    return self._send(401, {"error": "wrong or missing token"})
                with lock:
                    data = [{"id": i.id, "target": i.target, "alerts": list(i.alerts), "state": i.state, "result": i.result} for i in queue.incidents]
                return self._send(200, data)
            return self._send(404, {"error": "not found"})

        def do_POST(self) -> None:
            if self.path != "/alerts":
                return self._send(404, {"error": "not found"})
            if not self._authorized():
                return self._send(401, {"error": "wrong or missing token"})
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self._send(411, {"error": "Content-Length is required"})
            if not 0 <= length <= MAX_BODY:
                return self._send(413, {"error": "body too large"})
            try:
                payload = json.loads(self.rfile.read(length))
                firing = [(a["labels"]["instance"], a["labels"]["alertname"]) for a in payload["alerts"] if a.get("status") == "firing"]
            except (ValueError, KeyError, TypeError, AttributeError):
                return self._send(400, {"error": "not an Alertmanager payload"})
            accepted, ignored = [], 0
            with lock:
                for target, alert in firing:
                    try:
                        if target not in known_hosts:
                            raise ValueError("unknown host")
                        accepted.append(queue.receive(target, alert).id)
                    except (ValueError, TypeError):
                        ignored += 1
            return self._send(202, {"incidents": sorted(set(accepted)), "ignored": ignored})

        def _authorized(self) -> bool:
            sent = self.headers.get("Authorization", "")
            return hmac.compare_digest(sent.encode(), f"Bearer {token}".encode())

        def _send(self, status: int, data: object) -> None:
            body = json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_: object) -> None:
            pass

    return ThreadingHTTPServer(address, Handler)
