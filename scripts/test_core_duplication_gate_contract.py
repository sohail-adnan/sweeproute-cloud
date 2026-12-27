#!/usr/bin/env python3
"""Contract tests for scripts/check_core_duplication.py — duplication gate must
enforce that ct_eq and RateLimiter definitions are banned outside facade.

stdlib-only (pathlib / unittest / subprocess / re). ROOT = parent of this
scripts/ directory. No network calls.
"""

import pathlib
import re
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
GATE_SCRIPT = ROOT / "scripts" / "check_core_duplication.py"


class TestDuplicationGateContract(unittest.TestCase):
    """Read the gate script's own source to assert contract invariants."""

    def setUp(self):
        self.source = GATE_SCRIPT.read_text()
        # Extract the CORE_SYMBOLS list text from the source.
        m = re.search(
            r"CORE_SYMBOLS\s*=\s*\[(.*?)\]", self.source, re.DOTALL
        )
        self.core_symbols_text = m.group(1) if m else ""

    # ------------------------------------------------------------------
    # (a) ct_eq must be in CORE_SYMBOLS so fn ct_eq(...) outside facade
    #     is rejected.
    # ------------------------------------------------------------------
    def test_ct_eq_in_core_symbols(self):
        """'ct_eq' appears as an entry in CORE_SYMBOLS list."""
        # Check each quoted/stripped item; strip whitespace and quotes.
        symbols = [
            s.strip(" '\"") for s in self.core_symbols_text.split(",")
            if s.strip()
        ]
        self.assertIn(
            "ct_eq", symbols,
            "CORE_SYMBOLS must contain 'ct_eq' (HMAC/ct_eq migrated #62)",
        )

    # ------------------------------------------------------------------
    # (b) Gate must ban a RateLimiter type definition outside facade.
    #     Source must contain a regex/check for struct RateLimiter and/or
    #     impl RateLimiter.
    # ------------------------------------------------------------------
    def test_rate_limiter_definition_ban(self):
        """Source checks for `struct RateLimiter` or `impl RateLimiter`."""
        # Look for a regex containing both "struct" and "RateLimiter", or
        # "impl" and "RateLimiter", or a combined "(struct|impl)" pattern.
        patterns = [
            r'\bstruct\s+RateLimiter\b',
            r'\bimpl\s+RateLimiter\b',
            r'struct\|impl.*RateLimiter',     # "(struct|impl) RateLimiter" pattern
            r'"\(struct\|impl\)',              # raw-string depattern
            r"\"RateLimiter\"",                # literal string ref
            r"'RateLimiter'",                  # alt quoting
        ]
        found = any(re.search(p, self.source) for p in patterns)
        self.assertTrue(
            found,
            "Gate source must contain a check that bans "
            "`struct RateLimiter` or `impl RateLimiter` definitions "
            "outside the facade (C13.RateLimiter).",
        )

    # ------------------------------------------------------------------
    # (c) Gate still exits 0 on the real repo (golden-pass).
    # ------------------------------------------------------------------
    def test_gate_passes_on_real_repo(self):
        """Running `python3 scripts/check_core_duplication.py` returns 0
        and prints 'GATE OK'."""
        result = subprocess.run(
            [sys.executable, str(GATE_SCRIPT)],
            capture_output=True,
            text=True,
            cwd=str(ROOT),
        )
        self.assertEqual(
            result.returncode, 0,
            f"Expected exit 0 but got {result.returncode}.\n"
            f"STDOUT: {result.stdout}\nSTDERR: {result.stderr}",
        )
        self.assertIn(
            "GATE OK", result.stdout,
            "STDOUT must contain 'GATE OK'.",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
