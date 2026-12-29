import json
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from incident_agent.queue import IncidentQueue
from incident_agent.server import MAX_BODY, make_server

TOKEN = "test-token-not-a-secret"
OPEN = build_opener(ProxyHandler({})).open


class ServerTest(unittest.TestCase):
    def setUp(self):
        self.queue = IncidentQueue(lambda: 0.0, lambda host: set())
        self.server = make_server(("127.0.0.1", 0), self.queue, threading.Lock(), TOKEN, frozenset({"web-1"}))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def call(self, path, body=None, token=TOKEN):
        data = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
        request = Request(f"http://127.0.0.1:{self.server.server_port}{path}", data=data, headers={"Authorization": f"Bearer {token}"})
        try:
            with OPEN(request, timeout=5) as response:
                return response.status, json.load(response)
        except HTTPError as error:
            with error:
                return error.code, json.load(error)

    @staticmethod
    def alert(host="web-1", name="ServiceDown", status="firing"):
        return {"status": status, "labels": {"alertname": name, "instance": host}}

    def test_alerts_become_one_incident(self):
        status, body = self.call("/alerts", {"alerts": [self.alert(), self.alert(name="DiskAlmostFull")]})
        self.assertEqual((status, body), (202, {"incidents": ["INC-0001"], "ignored": 0}))
        self.assertEqual(self.call("/incidents")[1][0]["alerts"], ["ServiceDown", "DiskAlmostFull"])

    def test_resolved_alerts_and_unknown_hosts_open_nothing(self):
        body = self.call("/alerts", {"alerts": [self.alert(status="resolved"), self.alert(host="evil"), self.alert(host=["x"])]})[1]
        self.assertEqual(body, {"incidents": [], "ignored": 2})

    def test_a_token_is_required(self):
        self.assertEqual(self.call("/alerts", {"alerts": [self.alert()]}, token="wrong")[0], 401)
        self.assertEqual(self.call("/incidents", token="")[0], 401)
        self.assertEqual(self.queue.incidents, [])
        self.assertEqual(self.call("/health", token="")[0], 200)

    def test_a_short_token_is_not_accepted_at_start(self):
        with self.assertRaises(ValueError):
            make_server(("127.0.0.1", 0), self.queue, threading.Lock(), "", frozenset())

    def test_bad_bodies_are_refused(self):
        for body in (b"{", b"[]", b'{"alerts": 5}', b'{"alerts": [{"status": "firing"}]}', b'{"alerts": ["x"]}'):
            self.assertEqual(self.call("/alerts", body)[0], 400, body)
        self.assertEqual(self.call("/other", {})[0], 404)

    def test_a_huge_body_is_refused_without_reading_it(self):
        import http.client
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        connection.putrequest("POST", "/alerts")
        connection.putheader("Authorization", f"Bearer {TOKEN}")
        connection.putheader("Content-Length", str(MAX_BODY + 1))
        connection.endheaders()
        self.assertEqual(connection.getresponse().status, 413)
        connection.close()


if __name__ == "__main__":
    unittest.main()
