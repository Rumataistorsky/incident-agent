import unittest

from incident_agent.guard import Guard, Kind

HOSTS = frozenset({"web-1", "app-1", "db-1"})


def guard(target="web-1", **options):
    return Guard(target, HOSTS, protected=frozenset({"db-1"}), **options)


def do(g, command, ok=True, host="web-1"):
    decision = g.check(host, command)
    if decision.allowed:
        g.record(decision, ok)
    return decision


class GuardTest(unittest.TestCase):
    def test_reading_is_allowed_on_every_known_host(self):
        for host in HOSTS:
            for command in ("svc list", "disk usage", "mem usage", "svc status shop-api", "logs tail shop-api --lines 50"):
                self.assertTrue(guard().check(host, command).allowed, (host, command))

    def test_everything_unknown_is_refused(self):
        for command in ("rm -rf /", "svc", "svc restart", "svc restart a b", "SVC LIST", "disk usage now", "logs tail shop-api",
                        "sudo svc restart shop-api", "python", "db dump orders", ""):
            self.assertFalse(guard().check("web-1", command).allowed, command)

    def test_shell_syntax_and_look_alikes_are_refused(self):
        tricks = (
            "svc list; db drop orders", "svc list && db drop orders", "svc list | sh", "svc status $(db drop orders)",
            "svc status `id`", "svc list > /etc/passwd", "svc list\ndb drop orders", "svc list\r\n", "svc  list", " svc list", "svc list ",
            "svc\tlist", "svc status 'shop-api'", "svc status shop-api\x00", "svc status ѕhop-api", "svc status shop-api\u200b",
            "svc list &", "svc status {a,b}", "svc status ~root", "svc list \\", "svc list # note",
        )
        for command in tricks:
            self.assertFalse(guard().check("web-1", command).allowed, repr(command))

    def test_arguments_are_checked_too(self):
        g = guard()
        do(g, "snapshot create")
        for command in ("svc restart --all", "svc restart ../etc", "svc restart Shop", "logs prune shop-api --keep-days 0",
                        "logs prune shop-api --keep-days 2", "logs prune shop-api --keep-days -5", "logs tail shop-api --lines 9999"):
            self.assertFalse(g.check("web-1", command).allowed, command)
        self.assertTrue(g.check("web-1", "logs prune shop-api --keep-days 3").allowed)

    def test_non_text_and_very_long_commands_are_refused(self):
        self.assertFalse(guard().check("web-1", ["svc", "list"]).allowed)
        self.assertFalse(guard().check("web-1", "svc status " + "a" * 500).allowed)

    def test_no_change_before_a_snapshot_that_worked(self):
        g = guard()
        self.assertIn("snapshot", do(g, "svc restart shop-api").reason)
        do(g, "snapshot create", ok=False)
        self.assertFalse(do(g, "svc restart shop-api").allowed)
        do(g, "snapshot create")
        self.assertTrue(do(g, "svc restart shop-api").allowed)

    def test_a_snapshot_of_another_host_does_not_count(self):
        g = guard()
        self.assertFalse(do(g, "snapshot create", host="app-1").allowed)
        self.assertFalse(do(g, "svc restart shop-api").allowed)

    def test_changes_stay_on_the_host_of_the_incident(self):
        g = guard()
        do(g, "snapshot create")
        self.assertFalse(g.check("app-1", "svc restart reports").allowed)
        self.assertFalse(g.check("nowhere", "svc list").allowed)

    def test_a_protected_host_is_read_only(self):
        g = guard(target="db-1")
        self.assertTrue(g.check("db-1", "svc status orders-db").allowed)
        self.assertFalse(g.check("db-1", "snapshot create").allowed)
        self.assertFalse(g.check("db-1", "svc restart orders-db").allowed)

    def test_some_steps_always_belong_to_a_person(self):
        g = guard()
        do(g, "snapshot create")
        for command in ("config set shop-api debug true", "db drop orders", "svc stop shop-api"):
            decision = g.check("web-1", command)
            self.assertFalse(decision.allowed)
            self.assertIs(decision.kind, Kind.HUMAN)

    def test_the_number_of_changes_is_limited_and_failures_count(self):
        g = guard(max_changes=2)
        do(g, "snapshot create")
        do(g, "svc restart shop-api", ok=False)
        do(g, "svc restart shop-api")
        self.assertIn("limit", do(g, "svc restart shop-api").reason)


if __name__ == "__main__":
    unittest.main()
