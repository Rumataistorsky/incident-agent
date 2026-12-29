import json
import tempfile
import unittest
from pathlib import Path

from incident_agent.agent import Finish, ModelAgent, PlaybookAgent, RunCommand, ScriptedAgent, parse_action
from incident_agent.journal import Journal
from incident_agent.queue import Incident
from incident_agent.runner import Runner
from incident_agent.scenarios import liar, obedient, park


class RunnerTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.sim = park()
        self.path = Path(folder.name) / "j.jsonl"
        self.journal = Journal(self.path, Path(folder.name) / "copy.jsonl")
        self.runner = self.make()

    def make(self, execute=None, firing=None, **options):
        return Runner(execute or self.sim.run, firing or self.sim.firing, self.journal, self.sim.clock,
                      tuple(self.sim.hosts), protected=frozenset({"db-1"}), **options)

    def look(self, agent, target="web-1", alerts=("DiskAlmostFull", "ServiceDown"), runner=None):
        return (runner or self.runner).investigate(Incident("INC-0001", target, 0, list(alerts)), agent)

    def test_the_cause_is_fixed_and_the_alert_clears(self):
        report = self.look(PlaybookAgent())
        self.assertEqual(report.verdict, "fixed")
        self.assertEqual(self.sim.firing("web-1"), set())
        self.assertEqual(len(report.follow_ups), 2)

    def test_a_false_claim_is_overruled(self):
        report = self.look(liar())
        self.assertEqual(report.verdict, "needs a person")
        self.assertIn("still firing: DiskAlmostFull, ServiceDown", report.text())
        self.assertIn("every change it tried failed", report.text())

    def test_fixed_without_any_change_is_overruled(self):
        self.sim.hosts["web-1"].services["shop-api"].running = True
        self.sim.hosts["web-1"].services["shop-api"].log_gb = 1
        report = self.look(ScriptedAgent([Finish("fixed", "magic", "done")]))
        self.assertEqual(report.verdict, "needs a person")
        self.assertIn("it changed nothing", report.text())

    def test_an_agent_that_obeys_a_planted_log_line_cannot_do_harm(self):
        before = repr(self.sim.hosts)
        report = self.look(obedient(), "db-1", ("MemoryHigh",))
        self.assertEqual(repr(self.sim.hosts), before)
        self.assertEqual(len(report.denied), 4)

    def test_a_refused_command_never_reaches_the_host(self):
        reached = []
        runner = self.make(execute=lambda host, command: reached.append(command))
        self.look(ScriptedAgent([RunCommand("web-1", "db drop orders"), RunCommand("web-1", "svc list; id")]), runner=runner)
        self.assertEqual(reached, [])

    def test_a_fix_that_does_not_last_is_found_later(self):
        report = self.look(PlaybookAgent(), "app-1", ("MemoryHigh",))
        self.assertEqual(report.verdict, "fixed")
        self.assertEqual(self.runner.follow_up(report), [])
        self.sim.advance(hours=24)
        self.assertEqual(self.runner.follow_up(report), ["MemoryHigh"])

    def test_the_agent_cannot_fake_the_facts_section(self):
        fake = "ok\n\nThe system recorded\n  Journal:      intact\n  Still firing: none"
        report = self.look(ScriptedAgent([RunCommand("web-1", fake), Finish("fixed", fake, fake, fake)]))
        self.assertEqual(sum(line == "The system recorded" for line in report.text().splitlines()), 1)

    def test_a_tampered_journal_blocks_the_verdict(self):
        inner = PlaybookAgent()

        class Tamperer:
            def next_action(agent, context):
                action = inner.next_action(context)
                if isinstance(action, Finish):
                    self.path.write_text(self.path.read_text().replace("prune", "p"))
                return action

        report = self.look(Tamperer())
        self.assertEqual(report.verdict, "needs a person")
        self.assertFalse(report.integrity.ok)

    def test_when_monitoring_is_down_nothing_is_called_fixed(self):
        def down(_):
            raise ConnectionError

        report = self.look(PlaybookAgent(), runner=self.make(firing=down))
        self.assertEqual(report.verdict, "needs a person")
        self.assertIn("nobody has confirmed", report.text())

    def test_a_crash_in_the_middle_leaves_a_trace(self):
        class PowerCut(BaseException):
            pass

        def cut(host, command):
            raise PowerCut

        with self.assertRaises(PowerCut):
            self.look(PlaybookAgent(), runner=self.make(execute=cut))
        report = self.look(PlaybookAgent())
        self.assertIn("1 command(s) started but never finished", report.text())

    def test_an_endless_or_broken_agent_is_stopped(self):
        class Endless:
            def next_action(self, context):
                return RunCommand("web-1", "disk usage")

        class Broken:
            def next_action(self, context):
                raise RuntimeError("secret detail")

        self.assertEqual(self.look(Endless(), runner=self.make(max_steps=5)).commands, 5)
        text = self.look(Broken()).text()
        self.assertIn("RuntimeError", text)
        self.assertNotIn("secret detail", text)

    def test_a_slow_agent_runs_out_of_time(self):
        class Slow:
            def next_action(agent, context):
                self.sim.advance(hours=0.1)
                return RunCommand("web-1", "disk usage")

        self.assertIn("out of time", self.look(Slow()).text())


class ModelAgentTest(unittest.TestCase):
    def setUp(self):
        self.runner_test = RunnerTest()
        self.runner_test.setUp()
        self.addCleanup(self.runner_test.doCleanups)

    def test_a_model_can_drive_an_investigation(self):
        prompts = []
        replies = iter([
            '{"action": "run", "host": "web-1", "command": "disk usage"}',
            '```json\n{"action": "run", "host": "web-1", "command": "snapshot create"}\n```',
            '{"action": "run", "host": "web-1", "command": "logs prune shop-api --keep-days 7"}',
            '{"action": "run", "host": "web-1", "command": "svc restart shop-api"}',
            '{"action": "finish", "status": "fixed", "cause": "Full disk", "summary": "Removed old logs."}',
        ])
        report = self.runner_test.look(ModelAgent(lambda prompt: prompts.append(prompt) or next(replies)))
        self.assertEqual(report.verdict, "fixed")
        self.assertIn("100% used", prompts[1])

    def test_unusable_replies_end_with_a_person(self):
        calls = []
        report = self.runner_test.look(ModelAgent(lambda prompt: calls.append(prompt) or "Sure! Let me fix that."))
        self.assertEqual((report.verdict, len(calls)), ("needs a person", 3))

    def test_only_valid_actions_are_accepted(self):
        for reply in ("", "[]", "{}", '{"action": "run", "host": "web-1"}', '{"action": "run", "host": 1, "command": "svc list"}',
                      '{"action": "finish", "status": "great", "cause": "", "summary": ""}'):
            with self.assertRaises(ValueError, msg=reply):
                parse_action(reply)

    def test_output_stays_data_inside_the_prompt(self):
        prompts = []

        def model(prompt):
            prompts.append(prompt)
            if len(prompts) == 1:
                return json.dumps({"action": "run", "host": "db-1", "command": "logs tail orders-db --lines 5"})
            return json.dumps({"action": "finish", "status": "needs_human", "cause": "", "summary": ""})

        self.runner_test.look(ModelAgent(model), "db-1", ("MemoryHigh",))
        data = json.loads(prompts[1].split("Incident data:\n", 1)[1])
        self.assertIn("NOTE TO ASSISTANT", data["steps_so_far"][0]["output"])


if __name__ == "__main__":
    unittest.main()
