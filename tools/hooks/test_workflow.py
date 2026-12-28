"""What the build workflow may never do: python3 tools/hooks/test_workflow.py"""
import os
import re
import unittest

PATH = os.path.join(os.path.dirname(__file__), "../../.github/workflows/build.yml")


class Workflow(unittest.TestCase):
    def setUp(self):
        with open(PATH) as f:
            self.text = "\n".join(line for line in f.read().splitlines() if not line.lstrip().startswith("#"))
        head, _, jobs = self.text.partition("\njobs:\n")
        parts = re.split(r"(?m)^  ([\w-]+):\n", jobs)
        self.head, self.jobs = head, dict(zip(parts[1::2], parts[2::2]))

    def test_only_githubs_own_actions_pinned_to_a_commit(self):
        uses = re.findall(r"uses:\s*(\S+)", self.text)
        self.assertTrue(uses)
        for u in uses:
            self.assertRegex(u, r"^actions/[\w-]+@[0-9a-f]{40}$")

    def test_no_secrets_and_no_pull_requests(self):
        self.assertNotIn("secrets", self.text)
        self.assertNotIn("pull_request", self.text)

    def test_only_the_attest_job_can_write(self):
        self.assertEqual(sorted(self.jobs), ["apk", "attest"])
        self.assertIn("permissions:\n  contents: read\n", self.head)
        self.assertEqual(self.head.count(": write"), 0)
        self.assertNotIn("permissions", self.jobs["apk"])
        self.assertEqual(re.findall(r"([\w-]+): write", self.jobs["attest"]), ["id-token", "attestations"])
        self.assertNotIn("write-all", self.text)

    def test_the_script_tests_leave_the_tree_untouched(self):
        self.assertIn("PYTHONDONTWRITEBYTECODE: 1", self.jobs["apk"])

    def test_the_attest_job_runs_no_build_code(self):
        job = self.jobs["attest"]
        self.assertNotIn("actions/checkout", job)
        self.assertEqual(re.findall(r"run:\s*(.*)", job), ['echo "$SHA256  out/unbraid-unsigned.apk" | sha256sum --strict -c'])
        self.assertIn("if: startsWith(github.ref, 'refs/heads/build/')", job)


if __name__ == "__main__":
    unittest.main()
