#!/usr/bin/env python3
"""
test_canary.py - tests for hashing, entropy, diffing, and detection.

    python3 test_canary.py

No pytest needed.

The negative tests matter most. Anything can raise an alarm; the hard part is
staying quiet when a person is just doing their work. A file integrity monitor
that cries wolf gets uninstalled on day two.
"""

import os
import secrets
import shutil
import sys
import tempfile

from scanner import hash_file, shannon_entropy, scan_directory
from detect import compare, analyze_ransomware, risk_label, summarize

PASS = FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ok    {name}")
    else:
        FAIL += 1
        print(f"  FAIL  {name}  {detail}")


def entry(h, entropy=4.0, size=1000, mtime=1.0):
    return {"hash": h, "entropy": entropy, "size": size, "mtime": mtime}


print("\nHASHING")
tmp = tempfile.mkdtemp()
a = os.path.join(tmp, "a.txt")
b = os.path.join(tmp, "b.txt")
open(a, "w").write("hello world")
open(b, "w").write("hello world")
check("identical content -> identical hash", hash_file(a) == hash_file(b))

open(b, "w").write("hello world!")
check("one changed byte -> different hash", hash_file(a) != hash_file(b))

check("hash is SHA-256 length (64 hex chars)", len(hash_file(a)) == 64)

big = os.path.join(tmp, "big.bin")
with open(big, "wb") as f:
    f.write(b"x" * (300 * 1024))  # bigger than one chunk
check("chunked reading handles multi-chunk files", len(hash_file(big)) == 64)


print("\nENTROPY")
check("empty input is 0", shannon_entropy(b"") == 0.0)
check("all-same bytes is 0", shannon_entropy(b"\x00" * 5000) == 0.0)

text = b"the quick brown fox jumps over the lazy dog " * 200
rand = secrets.token_bytes(8192)
check("English text lands 3.5-5.5", 3.5 < shannon_entropy(text) < 5.5,
      f"{shannon_entropy(text):.2f}")
check("random data lands above 7.5", shannon_entropy(rand) > 7.5,
      f"{shannon_entropy(rand):.2f}")
check("random scores higher than text", shannon_entropy(rand) > shannon_entropy(text))
check("never exceeds 8.0 (one byte = 8 bits)", shannon_entropy(rand) <= 8.0)


print("\nSCANNING")
scan_dir = tempfile.mkdtemp()
os.makedirs(os.path.join(scan_dir, "sub"))
os.makedirs(os.path.join(scan_dir, ".git"))
open(os.path.join(scan_dir, "one.txt"), "w").write("a")
open(os.path.join(scan_dir, "sub", "two.txt"), "w").write("b")
open(os.path.join(scan_dir, ".git", "config"), "w").write("should be ignored")

files, stats = scan_directory(scan_dir)
check("walks subdirectories", "one.txt" in files and os.path.join("sub", "two.txt") in files)
check("skips ignored directories", not any(".git" in p for p in files))
check("counts what it scanned", stats["scanned"] == 2, str(stats))
check("uses relative paths", all(not os.path.isabs(p) for p in files))


print("\nDIFF")
base = {"keep.txt": entry("aaa"), "edit.txt": entry("bbb"), "gone.txt": entry("ccc")}
now = {"keep.txt": entry("aaa"), "edit.txt": entry("BBB"), "new.txt": entry("ddd")}
changes = compare(base, now)
kinds = {c.path: c.kind for c in changes}

check("unchanged file produces no entry", "keep.txt" not in kinds)
check("changed hash -> modified", kinds.get("edit.txt") == "modified")
check("missing file -> deleted", kinds.get("gone.txt") == "deleted")
check("new file -> added", kinds.get("new.txt") == "added")
check("finds exactly 3 changes", len(changes) == 3)
check("identical snapshots -> no changes", compare(base, base) == [])


print("\nRANSOMWARE DETECTION")

# --- the important negative cases ---
normal = compare(
    {f"f{i}.txt": entry(f"h{i}", 4.0) for i in range(50)},
    {**{f"f{i}.txt": entry(f"h{i}", 4.0) for i in range(50)},
     "f3.txt": entry("changed", 4.1)},
)
score, _ = analyze_ransomware(normal)
check("editing one file stays NORMAL", risk_label(score) == "NORMAL", f"score={score}")

few = compare(
    {f"f{i}.txt": entry(f"h{i}", 4.0) for i in range(50)},
    {**{f"f{i}.txt": entry(f"h{i}", 4.0) for i in range(50)},
     **{f"f{i}.txt": entry(f"new{i}", 4.2) for i in range(5)}},
)
score, _ = analyze_ransomware(few)
check("editing five files stays NORMAL", risk_label(score) == "NORMAL", f"score={score}")

check("no changes -> score 0", analyze_ransomware([])[0] == 0)

# a zip being rebuilt is high-entropy but legitimate
zips = compare(
    {f"a{i}.zip": entry(f"h{i}", 7.9) for i in range(30)},
    {f"a{i}.zip": entry(f"new{i}", 7.9) for i in range(30)},
)
score, reasons = analyze_ransomware(zips)
check("rebuilding 30 zips does not trigger the entropy rule",
      not any("encrypted" in r for r in reasons), str(reasons))

# --- the positive cases ---
encrypted = compare(
    {f"doc{i}.txt": entry(f"h{i}", 4.0) for i in range(30)},
    {f"doc{i}.txt": entry(f"enc{i}", 7.9) for i in range(30)},
)
score, reasons = analyze_ransomware(encrypted)
check("30 docs encrypted in place -> HIGH or CRITICAL",
      risk_label(score) in ("HIGH", "CRITICAL"), f"score={score}")
check("names the entropy signal", any("encrypted" in r for r in reasons), str(reasons))

renamed = compare(
    {f"doc{i}.txt": entry(f"h{i}", 4.0) for i in range(30)},
    {f"doc{i}.txt.locked": entry(f"enc{i}", 7.9) for i in range(30)},
)
score, reasons = analyze_ransomware(renamed)
check("encrypt-and-rename -> CRITICAL", risk_label(score) == "CRITICAL", f"score={score}")
check("names the extension signal",
      any("extension" in r for r in reasons), str(reasons))

note = compare({}, {"HOW_TO_DECRYPT.txt": entry("x", 4.0)})
score, reasons = analyze_ransomware(note)
check("spots a ransom note", any("ransom note" in r for r in reasons), str(reasons))

check("score never exceeds 100", analyze_ransomware(renamed)[0] <= 100)


print("\nLABELS")
check("70+ is CRITICAL", risk_label(80) == "CRITICAL")
check("40-69 is HIGH", risk_label(50) == "HIGH")
check("20-39 is SUSPICIOUS", risk_label(25) == "SUSPICIOUS")
check("under 20 is NORMAL", risk_label(5) == "NORMAL")


print("\nEND TO END")
real = tempfile.mkdtemp()
for i in range(25):
    open(os.path.join(real, f"d{i}.txt"), "w").write("ordinary document text " * 60)

before, _ = scan_directory(real)
for i in range(20):
    with open(os.path.join(real, f"d{i}.txt"), "wb") as f:
        f.write(secrets.token_bytes(1400))
after, _ = scan_directory(real)

score, reasons = analyze_ransomware(compare(before, after))
check("real files encrypted on disk are detected",
      risk_label(score) in ("HIGH", "CRITICAL"), f"score={score} {reasons}")

# and the control: touching them normally is not
real2 = tempfile.mkdtemp()
for i in range(25):
    open(os.path.join(real2, f"d{i}.txt"), "w").write("ordinary document text " * 60)
b2, _ = scan_directory(real2)
with open(os.path.join(real2, "d1.txt"), "a") as f:
    f.write("one more line\n")
a2, _ = scan_directory(real2)
score2, _ = analyze_ransomware(compare(b2, a2))
check("appending a line to one real file stays NORMAL",
      risk_label(score2) == "NORMAL", f"score={score2}")

print("\nBASELINE SIGNING")
# Point Canary's store at a throwaway dir so tests never touch ~/.canary
store = tempfile.mkdtemp()
os.environ["CANARY_HOME"] = store
import io
import json
import contextlib
import canary
from scanner import load_ignore_patterns, is_ignored

watched = tempfile.mkdtemp()
for i in range(5):
    open(os.path.join(watched, f"f{i}.txt"), "w").write(f"file {i} " * 50)
files, st = scan_directory(watched)
canary.save_snapshot(watched, files, st)

snap, status = canary.load_snapshot(watched)
check("fresh baseline verifies", status == "ok", status)

key_mode = os.stat(os.path.join(store, "baseline.key")).st_mode & 0o777
check("signing key is private (0600)", key_mode == 0o600, oct(key_mode))

# The attack: encrypt a file, then rewrite its hash in the baseline so the
# monitor sees nothing. The signature should catch the edit.
path = canary.snapshot_path(watched)
raw = json.load(open(path))
raw["files"]["f0.txt"]["hash"] = "0" * 64
json.dump(raw, open(path, "w"))
_, status = canary.load_snapshot(watched)
check("editing a hash in the baseline is detected", status == "tampered", status)


class Args:
    def __init__(self, target, **kw):
        self.target, self.max_size, self.all = target, 200, False
        self.json, self.update = kw.get("json", False), kw.get("update", False)


with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
    rc = canary.cmd_check(Args(watched))
check("check refuses a tampered baseline (exit 3)", rc == canary.EXIT_TAMPERED, rc)

raw.pop("signature")
json.dump(raw, open(path, "w"))
_, status = canary.load_snapshot(watched)
check("pre-signing baselines load as 'unsigned', not tampered", status == "unsigned", status)

# --json --update used to return before re-baselining
canary.save_snapshot(watched, *scan_directory(watched))
open(os.path.join(watched, "new.txt"), "w").write("added later")
with contextlib.redirect_stdout(io.StringIO()):
    canary.cmd_check(Args(watched, json=True, update=True))
snap, status = canary.load_snapshot(watched)
check("check --json --update re-baselines", "new.txt" in snap["files"] and status == "ok")


print("\nIGNORE PATTERNS")
open(os.path.join(watched, ".canaryignore"), "w").write("# build output\n*.log\ncache/*\n")
os.makedirs(os.path.join(watched, "cache"))
open(os.path.join(watched, "cache", "x.bin"), "w").write("cache")
open(os.path.join(watched, "app.log"), "w").write("log line")
pats = load_ignore_patterns(watched)
check("comments and blank lines are skipped", pats == ["*.log", "cache/*"], pats)
f2, st2 = scan_directory(watched, ignore_patterns=pats)
check("matching files are ignored",
      "app.log" not in f2 and os.path.join("cache", "x.bin") not in f2, list(f2))
check("ignored files are counted", st2["ignored"] == 2, st2)
check(".canaryignore itself can never be ignored",
      not is_ignored(".canaryignore", ["*", ".*"]))

# Malware appends '*.txt' to .canaryignore, then encrypts every .txt file.
# Check uses the patterns frozen in the signed baseline, so it still sees them.
canary.save_snapshot(watched, f2, st2, pats)
open(os.path.join(watched, ".canaryignore"), "a").write("*.txt\n")
for i in range(5):
    with open(os.path.join(watched, f"f{i}.txt"), "wb") as f:
        f.write(secrets.token_bytes(1400))
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    canary.cmd_check(Args(watched, json=True))
report = json.loads(buf.getvalue())
seen = {ch["path"] for ch in report["changes"]}
check("editing .canaryignore after baseline cannot hide changes",
      {"f0.txt", ".canaryignore"} <= seen, seen)

print("\nDECOY FILES")
# Detector-level: one decoy is enough on its own, no volume needed
dec = ["!_Passwords_backup.txt"]
base = {"!_Passwords_backup.txt": entry("d", 4.3), "notes.txt": entry("n", 4.2)}
gone = dict(base); gone.pop("!_Passwords_backup.txt")
score, reasons = analyze_ransomware(compare(base, gone), dec)
check("deleting one decoy scores HIGH by itself", risk_label(score) == "HIGH", f"{score} {reasons}")
enc = dict(base); enc["!_Passwords_backup.txt"] = entry("e", 7.95)
score, reasons = analyze_ransomware(compare(base, enc), dec)
check("encrypting one decoy is CRITICAL by itself", risk_label(score) == "CRITICAL", f"{score} {reasons}")
edit = dict(base); edit["notes.txt"] = entry("n2", 4.25)
check("editing a real file next to a decoy stays NORMAL",
      risk_label(analyze_ransomware(compare(base, edit), dec)[0]) == "NORMAL")
check("no decoys planted: detector behaves as before",
      analyze_ransomware(compare(base, gone))[0] == 0)

# End to end through the CLI
field = tempfile.mkdtemp()
os.makedirs(os.path.join(field, "Work"))
for i in range(4):
    open(os.path.join(field, f"doc{i}.txt"), "w").write("plain notes " * 40)


class PlantArgs:
    def __init__(self, target, count=3):
        self.target, self.count, self.max_size = target, count, 200


with contextlib.redirect_stdout(io.StringIO()):
    rc = canary.cmd_plant(PlantArgs(field))
snap, status = canary.load_snapshot(field)
check("plant with no baseline takes a signed one", rc == 0 and status == "ok", status)
check("plant arms 3 decoys", len(snap["decoys"]) == 3, snap["decoys"])
check("decoys spread into subfolders",
      any(d.startswith("Work" + os.sep) for d in snap["decoys"]), snap["decoys"])
check("decoys sort before real files",
      sorted(os.listdir(field))[0].startswith("!_"), sorted(os.listdir(field)))

# Planting into an existing baseline must not accept other pending changes
open(os.path.join(field, "sneaky.txt"), "w").write("arrived after the baseline")
with contextlib.redirect_stdout(io.StringIO()):
    canary.cmd_plant(PlantArgs(field, count=4))
snap, _ = canary.load_snapshot(field)
check("re-planting does not absorb unrelated changes", "sneaky.txt" not in snap["files"])
os.remove(os.path.join(field, "sneaky.txt"))

victim = os.path.join(field, snap["decoys"][0])
with open(victim, "wb") as f:
    f.write(secrets.token_bytes(2000))
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    rc = canary.cmd_check(Args(field, json=True))
rep = json.loads(buf.getvalue())
check("encrypting one decoy on disk -> CRITICAL, exit 2",
      rep["risk_label"] == "CRITICAL" and rc == canary.EXIT_CRITICAL, rep["reasons"])

# Same-size, in-place encryption of a freshly planted decoy (what ransomware
# actually does). Small decoys used to measure under the "encrypted" entropy
# threshold, so this only reached HIGH. Decoys are now padded to 4 KB.
check("planted decoys are at least 4 KB", all(
    os.path.getsize(os.path.join(field, d)) >= canary.DECOY_MIN_BYTES for d in snap["decoys"][1:]))
victim2 = os.path.join(field, snap["decoys"][1])
data = open(victim2, "rb").read()
with open(victim2, "wb") as f:
    f.write(bytes(x ^ y for x, y in zip(data, secrets.token_bytes(len(data)))))
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    rc = canary.cmd_check(Args(field, json=True))
rep = json.loads(buf.getvalue())
check("encrypting a planted decoy in place (same size) -> CRITICAL",
      rep["risk_label"] == "CRITICAL", rep["reasons"])

# Removing a decoy from the signed list is tampering, not a quiet retirement
path = canary.snapshot_path(field)
raw = json.load(open(path))
raw["decoys"] = []
json.dump(raw, open(path, "w"))
check("editing the decoy list breaks the signature",
      canary.load_snapshot(field)[1] == "tampered")
with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
    rc = canary.cmd_plant(PlantArgs(field))
check("plant refuses to re-sign a tampered baseline", rc == canary.EXIT_TAMPERED, rc)

print("\nALERT HOOK")
marker = os.path.join(field, "..", "alert-out-" + os.path.basename(field))
canary.run_alert_hook(f'{sys.executable} -c "import os;open({marker!r},\'w\').write(os.environ[\'CANARY_LABEL\']+\' \'+os.environ[\'CANARY_SCORE\'])"',
                      field, 75, ["decoy touched"])
got = open(marker).read() if os.path.exists(marker) else ""
check("alert hook runs with label and score in its environment", got == "CRITICAL 75", got)
if os.path.exists(marker):
    os.remove(marker)
with contextlib.redirect_stderr(io.StringIO()):
    canary.run_alert_hook("/nonexistent/notify-me", field, 90, [])
check("a broken alert hook does not crash the monitor", True)

for d in (tmp, scan_dir, real, real2, store, watched, field):
    shutil.rmtree(d, ignore_errors=True)

print("\n" + "=" * 46)
print(f"  {PASS} passed, {FAIL} failed")
print("=" * 46 + "\n")
sys.exit(1 if FAIL else 0)
