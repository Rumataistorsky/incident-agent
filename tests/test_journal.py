import json
import tempfile
import unittest
from pathlib import Path

from incident_agent.journal import GENESIS, Journal, _hash, read_entries


class JournalTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path, self.copy = Path(folder.name) / "journal.jsonl", Path(folder.name) / "copy" / "journal.jsonl"
        self.journal = Journal(self.path, self.copy)
        for number in range(4):
            self.add(f"svc status s{number}")

    def add(self, command):
        self.journal.append(ts=1.0, incident="INC-0001", event="read", host="web-1", command=command, ok=True, detail="")

    def rewrite(self, path, entries):
        path.write_text("".join(json.dumps(e) + "\n" for e in entries), encoding="utf-8")

    def problems(self):
        return " | ".join(self.journal.verify().problems)

    def test_an_untouched_journal_is_intact(self):
        self.assertTrue(self.journal.verify().ok)

    def test_an_edited_entry_breaks_the_chain(self):
        entries = read_entries(self.path)
        entries[1]["command"] = "svc list"
        self.rewrite(self.path, entries)
        self.assertIn("chain broken at entry 2", self.problems())

    def test_a_removed_entry_breaks_the_chain(self):
        entries = read_entries(self.path)
        self.rewrite(self.path, entries[:1] + entries[2:])
        self.assertIn("chain broken at entry 2", self.problems())
        self.assertIn("entries 2 missing here", self.problems())

    def test_swapped_entries_break_the_chain(self):
        entries = read_entries(self.path)
        entries[1], entries[2] = entries[2], entries[1]
        self.rewrite(self.path, entries)
        self.assertIn("chain broken", self.problems())

    def test_a_cut_off_end_is_found_by_the_copy(self):
        self.rewrite(self.path, read_entries(self.path)[:2])
        self.assertEqual(self.problems(), "entries 3, 4 missing here")

    def test_a_fully_rebuilt_chain_is_found_by_the_copy(self):
        entries, prev = read_entries(self.path), GENESIS
        entries[2]["command"] = "nothing to see"
        for entry in entries:
            body = {k: v for k, v in entry.items() if k not in ("prev", "hash")}
            entry["prev"], entry["hash"] = prev, _hash(prev, body)
            prev = entry["hash"]
        self.rewrite(self.path, entries)
        self.assertEqual(self.problems(), "entries 3, 4 different from the copy")

    def test_a_damaged_file_is_reported_and_does_not_crash(self):
        self.path.write_text("{not json\n", encoding="utf-8")
        self.assertEqual(self.problems(), "journal is unreadable")

    def test_the_chain_continues_after_a_restart(self):
        self.journal = Journal(self.path, self.copy)
        self.add("disk usage")
        self.assertTrue(self.journal.verify().ok)
        self.assertEqual(read_entries(self.path)[-1]["seq"], 5)


if __name__ == "__main__":
    unittest.main()
