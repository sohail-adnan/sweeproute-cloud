#!/usr/bin/env python3
"""Test that signed-config money/security symbols are present in the
CORE_SYMBOLS list of scripts/check_core_duplication.py and that the gate
script still exits 0.

These symbols (verify_config, licence_state, may_create_invoice,
may_settle_existing, validate_policy, validate_flags_compiled,
canonical_bytes) are signed-config money/security logic that lives in
sweeproute-core. Without them in the gate list, cloud could reimplement
them undetected (ratchet-zero duplication gate, C13.E1).

Stdlib only, no network. Run: python3 scripts/test_duplication_gate_signedconfig.py
"""
import ast
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
GATE = ROOT / "scripts" / "check_core_duplication.py"

# Signed-config money/security logic sourced from sweeproute-core.
SIGNED_CONFIG_SYMBOLS = [
    "verify_config",
    "licence_state",
    "may_create_invoice",
    "may_settle_existing",
    "validate_policy",
    "validate_flags_compiled",
    "canonical_bytes",
]


def core_symbols():
    """Return the gate's CORE_SYMBOLS list, parsed from source without
    executing the gate (which calls sys.exit)."""
    tree = ast.parse(GATE.read_text())
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "CORE_SYMBOLS":
                    return [
                        elt.value
                        for elt in node.value.elts
                        if isinstance(elt, ast.Constant)
                    ]
    return []


class SignedConfigDuplicationGateTest(unittest.TestCase):
    def test_each_signed_config_symbol_in_core_symbols(self):
        present = set(core_symbols())
        missing = [s for s in SIGNED_CONFIG_SYMBOLS if s not in present]
        self.assertEqual(
            missing,
            [],
            "signed-config symbols missing from CORE_SYMBOLS: "
            f"{missing} (ratchet-zero gap, C13.E1)",
        )

    def test_gate_script_exits_zero(self):
        proc = subprocess.run(
            [sys.executable, str(GATE)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"gate exited {proc.returncode}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}",
        )


if __name__ == "__main__":
    unittest.main()
