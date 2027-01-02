#!/usr/bin/env python3
"""Contract tests for scripts/check_dead_code_gate.py — the dead-code
gate must keep its false-positive exclusions and its ratchet, and
must pass on the real repo.

stdlib-only (pathlib / unittest / subprocess / re). ROOT = parent of
this scripts/ directory. No network calls.
"""

import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
GATE_SCRIPT = ROOT / "scripts" / "check_dead_code_gate.py"


class TestDeadCodeGateContract(unittest.TestCase):
    def setUp(self):
        self.source = GATE_SCRIPT.read_text()

    def test_false_positive_classes_encoded(self):
        """The gate source must encode the serde-string and
        trait-dispatch exclusions so they cannot silently vanish."""
        self.assertIn("impl", self.source)
        self.assertIn(" for ", self.source)
        self.assertIn("no_mangle", self.source)
        self.assertIn("dead-code-baseline.json", self.source)
        self.assertIn("ratchet may only shrink", self.source)

    def test_self_test_passes(self):
        result = subprocess.run(
            [sys.executable, str(GATE_SCRIPT), "--self-test"],
            capture_output=True, text=True, cwd=str(ROOT),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("SELF-TEST OK", result.stdout)

    def test_gate_passes_on_real_repo(self):
        result = subprocess.run(
            [sys.executable, str(GATE_SCRIPT)],
            capture_output=True, text=True, cwd=str(ROOT),
        )
        self.assertEqual(
            result.returncode, 0,
            f"STDOUT: {result.stdout}\nSTDERR: {result.stderr}",
        )
        self.assertIn("DEAD-CODE GATE OK", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
