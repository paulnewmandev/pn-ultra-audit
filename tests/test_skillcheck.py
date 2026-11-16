"""Skill quality check (--check-skills): the suite's own skills must pass, and broken skills must be caught."""
import os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from engine import skillcheck as S

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(ROOT, "audit.py")


def mk(d, name, text):
    os.makedirs(os.path.join(d, name)); open(os.path.join(d, name, "SKILL.md"), "w", encoding="utf-8").write(text)


class Own(unittest.TestCase):
    def test_every_shipped_skill_passes(self):
        rep = S.check_dir(os.path.join(ROOT, "skills"), CLI)
        self.assertEqual([r["skill"] for r in rep["skills"] if r["status"] != "PASS"], [])
        self.assertEqual(rep["overlaps"], [])
        self.assertGreaterEqual(len(rep["skills"]), 22)


class Detects(unittest.TestCase):
    def test_bad_skill(self):
        with tempfile.TemporaryDirectory() as d:
            mk(d, "demo", "---\nname: other\ndescription: x\n---\nrun python3 audit.py . --no-such-flag and ghp_" + "a" * 36 + "\n")
            r = S.check_dir(d, CLI)["skills"][0]
            self.assertEqual(r["status"], "FAIL")
            msgs = " ".join(c["message"] for c in r["checks"])
            for want in ("!= folder", "no-such-flag", "secret-looking"): self.assertIn(want, msgs)

    def test_good_skill_and_flags_of_other_tools_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            mk(d, "ok", "---\nname: ok\ndescription: Use when the user wants an example skill that is checked by the suite for quality.\n---\n# ok\n\n## Steps\nRun `python3 audit.py . --brief`. Also `git log --since=1.week` and `npm audit --json`.\n\nmore text\nmore text\nmore text\n")
            self.assertEqual(S.check_dir(d, CLI)["skills"][0]["status"], "PASS")

    def test_missing_cli_is_incomplete_not_pass(self):
        with tempfile.TemporaryDirectory() as d:
            mk(d, "ok", "---\nname: ok\ndescription: Use when the user wants an example skill that is checked by the suite for quality.\n---\n# ok\n\n## Steps\nRun `python3 audit.py . --brief`.\n\nmore\nmore\nmore\n")
            self.assertEqual(S.check_dir(d, None)["skills"][0]["status"], "INCOMPLETE")

    def test_overlap(self):
        with tempfile.TemporaryDirectory() as d:
            t = "---\nname: {n}\ndescription: Use when the user wants the same long description about auditing databases and schemas for quality problems.\n---\n# t\n\n## s\nx\ny\nz\nw\n"
            mk(d, "a", t.format(n="a")); mk(d, "b", t.format(n="b"))
            self.assertTrue(S.check_dir(d, CLI)["overlaps"])


if __name__ == "__main__":
    unittest.main()
