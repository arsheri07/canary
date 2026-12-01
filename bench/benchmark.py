"""Reproducible benchmark for Canary.

Builds a seeded folder of ordinary files, takes a baseline, then replays
benign workloads and ransomware-style attacks against it and records what the
detector scores each one. Nothing here touches files outside a temp folder.

Run:  python3 bench/benchmark.py        (no dependencies)

"Alarm" below means HIGH or CRITICAL (score >= 40), the levels `watch`
alerts on.
"""

import os
import random
import shutil
import string
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import canary  # noqa: E402
from detect import analyze_ransomware, compare, risk_label  # noqa: E402
from scanner import scan_directory  # noqa: E402

SEED = 2026
N_FILES = 300
TRIALS = 20
WORDS = ("invoice budget meeting project report quarterly payroll client draft notes "
         "summary review schedule vendor contract policy update plan forecast team").split()


def prose(rng, n_words):
    return " ".join(rng.choice(WORDS) for _ in range(n_words)) + "\n"


def make_corpus(root, rng):
    kinds = [".txt", ".md", ".csv", ".py", ".json"]
    for d in ("docs", "finance", "code"):
        (root / d).mkdir(parents=True, exist_ok=True)
    for i in range(N_FILES):
        ext = kinds[i % len(kinds)]
        folder = ("docs", "finance", "code")[i % 3]
        p = root / folder / f"file_{i:03d}{ext}"
        if ext == ".csv":
            body = "date,amount,vendor\n" + "".join(
                f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d},{rng.randint(10, 9999)},{rng.choice(WORDS)}\n"
                for _ in range(rng.randint(50, 400)))
        elif ext == ".py":
            body = "".join(f"def f{j}(x):\n    return x * {j}  # {rng.choice(WORDS)}\n"
                           for j in range(rng.randint(20, 150)))
        elif ext == ".json":
            body = "{" + ",".join(f'"{rng.choice(WORDS)}{j}": {rng.randint(0, 999)}'
                                  for j in range(rng.randint(30, 200))) + "}\n"
        else:
            body = "".join(prose(rng, rng.randint(8, 20)) for _ in range(rng.randint(20, 200)))
        p.write_text(body)


def plant_decoys(root):
    paths = canary.decoy_paths(str(root), 3)
    for rel in paths:
        (root / rel).write_text(canary.decoy_body())
    return paths


def encrypt_in_place(path):
    data = path.read_bytes()
    path.write_bytes(bytes(b ^ k for b, k in zip(data, os.urandom(len(data)))))


def files_in_walk_order(root):
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        out += [Path(dirpath) / f for f in sorted(filenames)]
    return out


def score(root, base, decoys=()):
    cur, _ = scan_directory(str(root))
    s, _ = analyze_ransomware(compare(base, cur), decoys)
    return s


# ----------------------------------------------------------------- workloads
def benign(kind, root, rng):
    files = [p for p in files_in_walk_order(root) if not p.name.startswith("!_")]
    if kind == "edit a few files":
        for p in rng.sample(files, rng.randint(1, 10)):
            with p.open("a") as fh:
                fh.write(prose(rng, 12))
    elif kind == "large refactor (60-150 files)":
        for p in rng.sample(files, rng.randint(60, 150)):
            with p.open("a") as fh:
                fh.write(prose(rng, 30))
    elif kind == "install 200 dependency files":
        dep = root / "code" / "vendor"
        dep.mkdir(exist_ok=True)
        for i in range(200):
            (dep / f"mod_{i}.js").write_text(f"module.exports = {{ v: {i}, name: '{rng.choice(WORDS)}' }};\n" * 20)
    elif kind == "save 5 zip archives":
        for i in range(5):
            (root / "docs" / f"backup_{i}.zip").write_bytes(os.urandom(200_000))
    elif kind == "clean up: delete 40, create 40":
        for p in rng.sample(files, 40):
            p.unlink()
        for i in range(40):
            (root / "docs" / f"new_{i}.txt").write_text(prose(rng, 200))


def attack(k, root, rng):
    """Encrypt the first k files a folder walk reaches, in place, no rename, no note."""
    for p in files_in_walk_order(root)[:k]:
        encrypt_in_place(p)


def run():
    rng = random.Random(SEED)
    tmp = Path(tempfile.mkdtemp(prefix="canary-bench-"))
    try:
        golden = tmp / "golden"
        make_corpus(golden, rng)
        golden_d = tmp / "golden_decoys"
        shutil.copytree(golden, golden_d)
        decoys = plant_decoys(golden_d)

        work = tmp / "work"
        print(f"Canary benchmark (seed {SEED}, {N_FILES} files, {TRIALS} trials per workload)\n")

        # benign workloads, decoys armed (the realistic setup)
        kinds = ["edit a few files", "large refactor (60-150 files)", "install 200 dependency files",
                 "save 5 zip archives", "clean up: delete 40, create 40"]
        base_d, _ = scan_directory(str(golden_d))
        total_alarms = 0
        print("Benign workloads (alarm = HIGH or CRITICAL):")
        for kind in kinds:
            alarms, worst = 0, 0
            for _ in range(TRIALS):
                shutil.rmtree(work, ignore_errors=True)
                shutil.copytree(golden_d, work)
                benign(kind, work, rng)
                s = score(work, base_d, decoys)
                worst = max(worst, s)
                alarms += s >= 40
            total_alarms += alarms
            print(f"  {kind:34s} alarms {alarms}/{TRIALS}   worst score {worst} ({risk_label(worst)})")
        print(f"  false alarms overall: {total_alarms}/{TRIALS * len(kinds)}\n")

        # attacks: in-place encryption of the first k files
        print("In-place encryption of the first k files (no rename, no ransom note):")
        base, _ = scan_directory(str(golden))
        first_stat = None
        for k in (1, 3, 5, 10, 20, 50, N_FILES):
            shutil.rmtree(work, ignore_errors=True)
            shutil.copytree(golden, work)
            attack(k, work, rng)
            s_plain = score(work, base)
            shutil.rmtree(work, ignore_errors=True)
            shutil.copytree(golden_d, work)
            attack(k, work, rng)
            s_decoy = score(work, base_d, decoys)
            if first_stat is None and s_plain >= 40:
                first_stat = k
            print(f"  k={k:3d}: statistics only {s_plain:3d} ({risk_label(s_plain):8s})"
                  f"   with decoys {s_decoy:3d} ({risk_label(s_decoy)})")
        print(f"  statistics alone first alarm at k={first_stat}; with decoys the first encrypted file alarms\n")

        # throughput
        big = tmp / "big"
        rng2 = random.Random(SEED + 1)
        for rep in range(10):
            make_corpus(big / f"r{rep}", rng2)
        size = sum(p.stat().st_size for p in big.rglob("*") if p.is_file())
        t0 = time.perf_counter()
        files, _ = scan_directory(str(big))
        dt = time.perf_counter() - t0
        print(f"Baseline speed: {len(files):,} files ({size / 1e6:.1f} MB) hashed + entropy-sampled in {dt:.2f}s"
              f" = {len(files) / dt:,.0f} files/s")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    run()
