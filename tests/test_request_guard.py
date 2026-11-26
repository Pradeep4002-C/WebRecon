"""Run the dashboard request-sequencing tests with Node's test runner.

The stale-response guard lives in ``static/js/request-guard.js`` and has no DOM
dependencies, so its rules can be exercised deterministically without a
browser. The test is skipped when Node is not installed.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import unittest
from pathlib import Path


NODE = shutil.which("node")
TEST_FILE = Path(__file__).resolve().parent / "js" / "request_guard.test.js"


@unittest.skipUnless(NODE, "node is required for the frontend sequencing tests")
class RequestGuardTests(unittest.TestCase):
    def test_request_guard_scenarios_pass(self):
        result = subprocess.run(
            [NODE, "--test", str(TEST_FILE)],
            capture_output=True,
            text=True,
            timeout=120,
        )

        output = result.stdout + result.stderr

        self.assertEqual(result.returncode, 0, output)

        totals = re.search(r"\btests (\d+)", output)
        passed = re.search(r"\bpass (\d+)", output)
        failed = re.search(r"\bfail (\d+)", output)

        self.assertIsNotNone(totals, output)
        self.assertIsNotNone(passed, output)
        self.assertIsNotNone(failed, output)
        self.assertEqual(int(failed.group(1)), 0, output)
        self.assertGreater(int(totals.group(1)), 0, output)
        self.assertEqual(
            int(passed.group(1)),
            int(totals.group(1)),
            f"not every JavaScript test passed:\n{output}",
        )
        self.assertFalse(
            TEST_FILE.stat().st_size == 0,
            "the request guard test file is empty",
        )


if __name__ == "__main__":
    unittest.main()
