#!/usr/bin/env python3
"""Core pin drift gate (SR-STD-04 / SR-BETTER-03 / SR-ORDER-05).

Fails when this consumer's pinned sweeproute-core revision is not the
current sweeproute-core `main` head, so a core move can never leave
cloud/node silently behind: the next CI run (every PR/push, plus the
daily core-pin-drift workflow) goes red until the paired node+cloud
bump lands at the same rev. Also fails when Cargo.lock disagrees with
the Cargo.toml pin, and when any shadow pin (shadow/Cargo.toml,
shadow/Cargo.lock, shadow/worker/Cargo.lock, SHARED_CORE_REV in
shadow/src/lib.rs) disagrees with the root pin: shadow must never
drift behind or ahead of the paired pin. Network failure fails closed after retries: an
unproven pin is not a green pin. No override flag exists for CI to
abuse; --self-test only checks the parsers offline.
"""
import pathlib
import re
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
CORE_URL = "https://github.com/sohail-adnan/sweeproute-core"


def pinned_rev(cargo_toml: str):
    m = re.search(
        r'sweeproute-(?:shared-)?core = \{[^}]*git = "' + re.escape(CORE_URL)
        + r'", rev = "([0-9a-f]{40})"',
        cargo_toml,
    )
    return m.group(1) if m else None


def lock_rev(cargo_lock: str):
    m = re.search(
        r'source = "git\+' + re.escape(CORE_URL)
        + r'\?rev=([0-9a-f]{40})#([0-9a-f]{40})"',
        cargo_lock,
    )
    return m.group(1) if m and m.group(1) == m.group(2) else None


def shared_rev(lib_rs: str):
    m = re.search(r'SHARED_CORE_REV: &str = "([0-9a-f]{40})"', lib_rs)
    return m.group(1) if m else None


def core_main_rev():
    last = ""
    for attempt in range(3):
        try:
            out = subprocess.run(
                ["git", "ls-remote", CORE_URL, "refs/heads/main"],
                capture_output=True, text=True, timeout=30,
            )
            m = re.match(r"([0-9a-f]{40})\s+refs/heads/main", out.stdout)
            if out.returncode == 0 and m:
                return m.group(1)
            last = (out.stderr or out.stdout).strip()[:200]
        except (OSError, subprocess.TimeoutExpired) as e:
            last = str(e)
        if attempt < 2:
            time.sleep(5)
    print(f"CORE PIN DRIFT GATE FAILED: cannot read core main ({last}); failing closed")
    sys.exit(1)


def verdict(pin, lock, main, extra=None):
    if pin is None:
        return "no exact sweeproute-core rev pin in Cargo.toml"
    if lock != pin:
        return f"Cargo.lock core rev {lock} != Cargo.toml pin {pin}"
    for label, rev in (extra or {}).items():
        if rev != pin:
            return f"{label} core rev {rev} != Cargo.toml pin {pin}"
    if pin != main:
        return (f"pinned core {pin} is behind core main {main}; "
                "land the paired node+cloud bump at the same rev")
    return None


def self_test():
    a, b = "a" * 40, "b" * 40
    assert pinned_rev(f'sweeproute-core = {{ git = "{CORE_URL}", rev = "{a}" }}') == a
    assert pinned_rev(f'sweeproute-shared-core = {{ package = "sweeproute-core", git = "{CORE_URL}", rev = "{a}" }}') == a
    assert pinned_rev('sweeproute-core = { git = "https://example.invalid/x", rev = "' + a + '" }') is None
    assert lock_rev(f'source = "git+{CORE_URL}?rev={a}#{a}"') == a
    assert lock_rev(f'source = "git+{CORE_URL}?rev={a}#{b}"') is None
    assert verdict(a, a, a) is None
    assert verdict(a, a, b) is not None  # behind core main: red
    assert verdict(a, b, a) is not None  # lock skew: red
    assert verdict(None, a, a) is not None
    assert verdict(a, a, a, {"shadow/Cargo.toml": b}) is not None  # shadow skew: red
    assert verdict(a, a, a, {"shadow/Cargo.lock": None}) is not None  # shadow lock missing: red
    assert verdict(a, a, a, {"shadow/Cargo.toml": a, "SHARED_CORE_REV": a}) is None
    assert shared_rev(f'pub const SHARED_CORE_REV: &str = "{a}";') == a
    print("CORE PIN DRIFT SELF-TEST OK (stale pin and lock skew both fail)")


def main():
    if "--self-test" in sys.argv[1:]:
        self_test()
        return
    pin = pinned_rev((ROOT / "Cargo.toml").read_text())
    lock = lock_rev((ROOT / "Cargo.lock").read_text())
    extra = {
        "shadow/Cargo.toml": pinned_rev((ROOT / "shadow/Cargo.toml").read_text()),
        "shadow/Cargo.lock": lock_rev((ROOT / "shadow/Cargo.lock").read_text()),
        "shadow/worker/Cargo.lock": lock_rev(
            (ROOT / "shadow/worker/Cargo.lock").read_text()),
        "SHARED_CORE_REV": shared_rev((ROOT / "shadow/src/lib.rs").read_text()),
    }
    problem = verdict(pin, lock, core_main_rev(), extra)
    if problem:
        print(f"CORE PIN DRIFT GATE FAILED: {problem}")
        sys.exit(1)
    print(f"CORE PIN DRIFT GATE OK (pinned core {pin} == core main, root+shadow pins and locks agree)")


if __name__ == "__main__":
    main()
