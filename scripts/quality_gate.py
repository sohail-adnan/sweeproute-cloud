#!/usr/bin/env python3
"""Machine-enforced Rust baseline ratchet. Stdlib only; fails closed.
Existing debt is frozen in quality-baseline.json: counts may only go down.
New files: <=800 lines, zero unsafe/unwrap/expect/panic/todo in production.
"""
import hashlib, json, pathlib, re, sys
ROOT=pathlib.Path(__file__).resolve().parent.parent
BASE=json.loads((ROOT/"quality-baseline.json").read_text())
errors=[]
for req in ["rustfmt.toml","clippy.toml","rust-toolchain.toml","quality-baseline.json"]:
    if not (ROOT/req).is_file(): errors.append(f"missing {req}")
if (ROOT/"Cargo.toml").is_file():
    for req in ["Cargo.lock","deny.toml"]:
        if not (ROOT/req).is_file(): errors.append(f"missing {req} (lockfile/deny required)")
    cargo=(ROOT/"Cargo.toml").read_text()
    if "rust-version" not in cargo: errors.append("MSRV rust-version missing in Cargo.toml")
    if 'unsafe_code = "forbid"' not in cargo: errors.append("unsafe_code=forbid lint missing")
files=sorted(p for p in ROOT.rglob("*.rs") if "target" not in p.parts and "lib" not in p.relative_to(ROOT).parts[:1])
patterns={"unwrap":r"\.unwrap\(\)","expect":r"\.expect\(","panic":r"\bpanic!\(","todo":r"\b(?:todo|unimplemented)!\(","unsafe":r"\bunsafe\s*(?:\{|fn\b|impl\b|trait\b)"}
tot={k:0 for k in patterns}; dup_windows={}
for p in files:
    rel=str(p.relative_to(ROOT)); text=p.read_text(errors="replace"); lines=text.splitlines()
    cap=BASE.get("file_line_caps",{}).get(rel,800)
    if len(lines)>cap: errors.append(f"{rel}: {len(lines)} lines > cap {cap} (split module; cap only ratchets down)")
    prod=text.split("#[cfg(test)]",1)[0]
    # strip line comments and string literals for token counts
    prod=re.sub(r'//.*','',prod); prod=re.sub(r'"(?:\\.|[^"\\])*"','""',prod)
    for k,pat in patterns.items(): tot[k]+=len(re.findall(pat,prod))
    norm=[re.sub(r'\s+','',l) for l in lines]
    norm=[l for l in norm if len(l)>12 and not l.startswith('//')]
    for i in range(max(0,len(norm)-9)):
        h=hashlib.sha256("\n".join(norm[i:i+10]).encode()).hexdigest()
        dup_windows[h]=dup_windows.get(h,0)+1
dup=sum(v-1 for v in dup_windows.values() if v>1)
for k,v in tot.items():
    cap=BASE.get("production_counts",{}).get(k,0)
    if v>cap: errors.append(f"production {k}: {v} > baseline {cap} (use Result/?, no new panic paths)")
    print(f"{k}: {v} (baseline cap {cap})")
cap=BASE.get("duplicate_10line_windows",0)
print(f"duplicate_10line_windows: {dup} (baseline cap {cap})")
if dup>cap: errors.append(f"duplicated 10-line windows {dup} > baseline {cap} (extract shared crate/module)")
if errors:
    print("RUST QUALITY GATE FAILED:"); [print(" -",e) for e in errors]; sys.exit(1)
print("RUST QUALITY GATE OK")
