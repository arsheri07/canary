#!/usr/bin/env python3
"""
canary.py - file integrity monitor with ransomware detection.

    python3 canary.py baseline ~/Documents      take a fingerprint
    python3 canary.py check    ~/Documents      see what changed
    python3 canary.py watch    ~/Documents      check every 60s
    python3 canary.py plant    ~/Documents      add decoy (canary) files

File integrity monitoring is a required control under PCI-DSS 11.5 and CIS
Control 3. Tripwire and OSSEC are the enterprise versions of this idea.
"""

import argparse
import hashlib
import hmac
import json
import os
import secrets
import shlex
import subprocess
import sys
import time
from datetime import datetime

from scanner import (scan_directory, load_ignore_patterns, hash_file,
                     sample_entropy)
from detect import compare, analyze_ransomware, risk_label, summarize

EXIT_CRITICAL = 2
EXIT_TAMPERED = 3

USE_COLOR = sys.stdout.isatty()


def c(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


COLORS = {"CRITICAL": "1;31", "HIGH": "31", "SUSPICIOUS": "33", "NORMAL": "32"}


def snapshot_path(target):
    """
    Where the baseline lives.

    Deliberately NOT inside the folder being watched - otherwise the snapshot
    file itself shows up as a change on every scan, and worse, ransomware that
    encrypts the folder would take the baseline with it.
    """
    safe = os.path.abspath(target).replace(os.sep, "_").replace(":", "")
    return os.path.join(store_dir(), f"{safe}.json")


def store_dir():
    """~/.canary, or $CANARY_HOME (used by the tests)."""
    store = os.environ.get("CANARY_HOME") or os.path.join(
        os.path.expanduser("~"), ".canary")
    os.makedirs(store, mode=0o700, exist_ok=True)
    return store


# ---------------------------------------------------------------------------
# Baseline signing
#
# The baseline is the trust anchor: every verdict is "compared to this". If
# malware can rewrite it, it can encrypt a file, re-hash it into the baseline,
# and Canary would report "no changes". So every snapshot carries an
# HMAC-SHA256 over its contents, keyed by a random secret that lives in its own
# file (mode 0600). Edit the snapshot without the key and the HMAC no longer
# matches - Canary refuses to trust it and says so.
#
# Honest limit: an attacker who can read the key file can forge a signature.
# Keeping the key on a separate device or in the OS keychain would close that.
# ---------------------------------------------------------------------------
def signing_key():
    path = os.path.join(store_dir(), "baseline.key")
    if not os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32))
    with open(path) as f:
        return bytes.fromhex(f.read().strip())


def sign(payload):
    # sort_keys makes the bytes deterministic, so the same snapshot always
    # produces the same signature regardless of dict ordering
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(signing_key(), blob, hashlib.sha256).hexdigest()


def save_snapshot(target, files, stats, ignore_patterns=None, decoys=None):
    path = snapshot_path(target)
    payload = {
        "target": os.path.abspath(target),
        "taken_at": datetime.now().isoformat(timespec="seconds"),
        "file_count": len(files),
        "stats": stats,
        # Frozen at baseline time and covered by the signature, so editing
        # .canaryignore later can't hide anything until you re-baseline.
        "ignore_patterns": list(ignore_patterns or []),
        # Decoy paths are signed too: an attacker who could edit this list
        # could quietly retire a decoy before touching it.
        "decoys": sorted(decoys or []),
        "files": files,
    }
    payload["signature"] = sign(payload)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(payload, f, indent=1)
    os.replace(tmp, path)  # atomic: a crash mid-write never leaves half a baseline
    return path


def load_snapshot(target):
    """
    Returns (snapshot, status). status is one of:
        "ok"        signature verified
        "unsigned"  older baseline from before signing existed
        "tampered"  signature present but does not match the contents
        None        no baseline yet (snapshot is None too)
    """
    path = snapshot_path(target)
    if not os.path.exists(path):
        return None, None
    with open(path) as f:
        snap = json.load(f)
    sig = snap.pop("signature", None)
    if sig is None:
        return snap, "unsigned"
    if not hmac.compare_digest(sig, sign(snap)):
        return snap, "tampered"
    return snap, "ok"


def tamper_warning(target):
    print(c("\n  !!! BASELINE TAMPERED", "1;31"), file=sys.stderr)
    print(c(f"  The saved fingerprint for {os.path.abspath(target)} was edited", "1;31"),
          file=sys.stderr)
    print(c("  outside Canary. Its contents cannot be trusted, so no comparison", "1;31"),
          file=sys.stderr)
    print(c("  was made. Investigate before running 'baseline' again.\n", "1;31"),
          file=sys.stderr)


def cmd_baseline(args):
    if not os.path.isdir(args.target):
        print(f"error: not a directory: {args.target}", file=sys.stderr)
        return 1

    print(f"Scanning {os.path.abspath(args.target)} ...")
    t0 = time.time()
    patterns = load_ignore_patterns(args.target)
    files, stats = scan_directory(args.target, max_file_mb=args.max_size,
                                  ignore_patterns=patterns)
    elapsed = time.time() - t0

    decoys = surviving_decoys(args.target, files)
    path = save_snapshot(args.target, files, stats, patterns, decoys)

    print(f"\n  {stats['scanned']} files fingerprinted in {elapsed:.1f}s")
    if decoys:
        print(f"  {len(decoys)} decoy file(s) still armed")
    if stats.get("ignored"):
        print(f"  {stats['ignored']} ignored by .canaryignore")
    if stats["skipped_large"]:
        print(f"  {stats['skipped_large']} skipped (over {args.max_size} MB)")
    if stats["unreadable"]:
        print(f"  {stats['unreadable']} unreadable (permissions)")
    print(f"\n  Baseline saved and signed: {path}")
    print(f"  Run 'python3 canary.py check {args.target}' to detect changes.\n")
    return 0


def cmd_check(args):
    snap, status = load_snapshot(args.target)
    if not snap:
        print(f"error: no baseline for {os.path.abspath(args.target)}", file=sys.stderr)
        print(f"       run: python3 canary.py baseline {args.target}", file=sys.stderr)
        return 1
    if status == "tampered":
        if args.json:
            print(json.dumps({"risk_label": "TAMPERED", "risk_score": 100,
                              "reasons": ["baseline signature does not match"]},
                             indent=2))
        else:
            tamper_warning(args.target)
        return EXIT_TAMPERED

    patterns = snap.get("ignore_patterns", [])
    files, stats = scan_directory(args.target, max_file_mb=args.max_size,
                                  ignore_patterns=patterns)
    decoys = snap.get("decoys", [])
    changes = compare(snap["files"], files)
    score, reasons = analyze_ransomware(changes, decoys)
    label = risk_label(score)
    summary = summarize(changes)

    if args.json:
        print(json.dumps({
            "baseline_taken": snap["taken_at"],
            "baseline_signed": status == "ok",
            "decoys": len(decoys),
            "risk_score": score,
            "risk_label": label,
            "reasons": reasons,
            "summary": summary,
            "changes": [{"kind": ch.kind, "path": ch.path, "detail": ch.detail}
                        for ch in changes],
        }, indent=2))
        if args.update:
            save_snapshot(args.target, files, stats, load_ignore_patterns(args.target),
                      surviving_decoys(args.target, files, decoys))
        return EXIT_CRITICAL if score >= 70 else 0

    print()
    print(c("=" * 64, "1"))
    print(c("  CANARY - file integrity check", "1"))
    print(c("=" * 64, "1"))
    print(f"  Watching : {snap['target']}")
    print(f"  Baseline : {snap['taken_at']}  ({snap['file_count']} files)")
    print(f"  Now      : {stats['scanned']} files")
    if decoys:
        print(f"  Decoys   : {len(decoys)} armed")
    if status == "unsigned":
        print(c("  Note     : baseline predates signing; re-run 'baseline' to sign it", "33"))
    else:
        print(c("  Signature: verified", "90"))
    print()

    if not changes:
        print(c("  No changes. Everything matches the baseline.\n", "32"))
        print(c("=" * 64, "1"))
        print()
        return 0

    print(f"  {summary['total']} changes:  "
          + c(f"{summary['added']} added", "32") + "  "
          + c(f"{summary['modified']} modified", "33") + "  "
          + c(f"{summary['deleted']} deleted", "31"))
    print()

    # Verdict first - the whole point is that you see the alarm immediately
    bar = "#" * int(score / 5)
    print(c(f"  RISK: {label}  {bar}  {score}/100", COLORS[label]))
    if reasons:
        for r in reasons:
            print(c(f"    - {r}", COLORS[label]))
    else:
        print(c("    - changes look like ordinary file activity", "32"))
    print()

    if score >= 70:
        print(c("  >>> This pattern is consistent with active ransomware.", "1;31"))
        print(c("  >>> Disconnect this machine from the network and stop", "1;31"))
        print(c("  >>> any sync clients before restoring from backup.", "1;31"))
        print()

    limit = None if args.all else 25
    shown = changes[:limit] if limit else changes
    for ch in shown:
        mark = {"added": "+", "modified": "~", "deleted": "-"}[ch.kind]
        color = {"added": "32", "modified": "33", "deleted": "31"}[ch.kind]
        line = f"  {mark} {ch.path}"
        if ch.detail:
            line += c(f"   [{ch.detail}]", "90")
        print(c(line, color) if not ch.detail else c(f"  {mark} {ch.path}", color)
              + c(f"   [{ch.detail}]", "90"))

    if limit and len(changes) > limit:
        print(c(f"\n  ... {len(changes) - limit} more (use --all to see them)", "90"))

    print()
    print(c("=" * 64, "1"))
    print()

    if args.update:
        save_snapshot(args.target, files, stats, load_ignore_patterns(args.target),
                      surviving_decoys(args.target, files, decoys))
        print("  Baseline updated to current state.\n")

    return EXIT_CRITICAL if score >= 70 else 0


def cmd_watch(args):
    """Re-check on a loop. This is how you would actually run it in the background."""
    if load_snapshot(args.target)[0] is None:
        print("No baseline yet - taking one now.\n")
        cmd_baseline(args)

    print(f"Watching {os.path.abspath(args.target)} every {args.interval}s. Ctrl+C to stop.\n")
    alerted = -1
    try:
        while True:
            snap, status = load_snapshot(args.target)
            if status == "tampered":
                tamper_warning(args.target)
                return EXIT_TAMPERED
            files, stats = scan_directory(args.target, max_file_mb=args.max_size,
                                          ignore_patterns=snap.get("ignore_patterns", []))
            changes = compare(snap["files"], files)
            score, reasons = analyze_ransomware(changes, snap.get("decoys", []))
            stamp = datetime.now().strftime("%H:%M:%S")

            if not changes:
                print(c(f"[{stamp}] ok - no changes", "90"))
            else:
                label = risk_label(score)
                s = summarize(changes)
                msg = (f"[{stamp}] {s['total']} changes "
                       f"(+{s['added']} ~{s['modified']} -{s['deleted']})  {label} {score}/100")
                print(c(msg, COLORS[label]))
                for r in reasons:
                    print(c(f"           {r}", COLORS[label]))
                if score >= 70:
                    print(c("           >>> POSSIBLE RANSOMWARE - disconnect now", "1;31"))

            # Fire the hook once per escalation, not every interval: a hook
            # that sends a notification every 60s for the same event gets muted.
            level = ALERT_ORDER.index(risk_label(score))
            if args.on_alert and level >= ALERT_ORDER.index("HIGH") and level > alerted:
                run_alert_hook(args.on_alert, args.target, score, reasons)
            alerted = level if changes else -1

            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped.\n")
    return 0


ALERT_ORDER = ["NORMAL", "SUSPICIOUS", "HIGH", "CRITICAL"]


def run_alert_hook(command, target, score, reasons):
    """
    Run the user's --on-alert command with the verdict in its environment.

    No shell: the command is split with shlex, so a filename an attacker
    controls can never be interpreted as shell syntax. The details travel in
    environment variables, not in the command line.
    """
    env = dict(os.environ,
               CANARY_TARGET=os.path.abspath(target),
               CANARY_SCORE=str(score),
               CANARY_LABEL=risk_label(score),
               CANARY_REASONS="; ".join(reasons))
    try:
        subprocess.run(shlex.split(command), env=env, timeout=30, check=False)
    except (OSError, ValueError, subprocess.TimeoutExpired) as e:
        print(c(f"           alert hook failed: {e}", "33"), file=sys.stderr)


# ---------------------------------------------------------------------------
# Decoy (canary) files
#
# The statistical signals need damage to pile up before they can tell an
# attack from a busy afternoon. A decoy needs none: it is a file that looks
# worth encrypting, sits where a walker reaches it first, and that nobody has
# a reason to open. Touch it and the alarm goes off.
# ---------------------------------------------------------------------------
DECOY_NAMES = ["!_Passwords_backup.txt", "!_Bank_statements_2026.txt",
               "!_Tax_return_scan_notes.txt"]

DECOY_TEXT = """CANARY DECOY FILE - do not edit, move, or delete.

This file was planted by Canary (github.com/arsheri07/canary). It holds no
real data. It exists so that ransomware working through this folder touches
it early, and any change to it raises an immediate alert.

To remove it on purpose: delete it, then run 'canary.py baseline' again.
"""

# Pad decoys to 4 KB. Entropy is measured over the file's bytes, and a file of a
# few hundred bytes cannot score as "encrypted" even when it is: 350 random bytes
# measure about 7.4 bits/byte, under the 7.5 threshold. At 4 KB, encrypted
# contents measure about 7.95, so an encrypted decoy is reported as CRITICAL.
DECOY_MIN_BYTES = 4096


def decoy_body():
    filler = "account,last_rotated,notes\n" + "".join(
        f"service-{i:03d},2026-01-{(i % 28) + 1:02d},see vault\n" for i in range(400))
    body = DECOY_TEXT + "\n" + filler
    return body[:max(DECOY_MIN_BYTES, len(DECOY_TEXT))]


def decoy_paths(target, count):
    """
    Where to put decoys: the top of the folder, then the first subfolders.

    The '!_' prefix sorts before letters and digits, so a tool that walks the
    folder in name order reaches a decoy before your real files.
    """
    dirs = [""]
    for name in sorted(os.listdir(target)):
        full = os.path.join(target, name)
        if os.path.isdir(full) and not name.startswith("."):
            dirs.append(name)
    out = []
    for i in range(count):
        d = dirs[i % len(dirs)]
        out.append(os.path.join(d, DECOY_NAMES[i % len(DECOY_NAMES)]))
    return list(dict.fromkeys(out))  # small folders can repeat a slot


def surviving_decoys(target, files, decoys=None):
    """Decoys from the current baseline that still exist, so re-baselining keeps them armed."""
    if decoys is None:
        snap, status = load_snapshot(target)
        decoys = snap.get("decoys", []) if snap and status == "ok" else []
    return [d for d in decoys if d in files]


def cmd_plant(args):
    if not os.path.isdir(args.target):
        print(f"error: not a directory: {args.target}", file=sys.stderr)
        return 1
    snap, status = load_snapshot(args.target)
    if status == "tampered":
        # Re-signing a tampered baseline would launder the attacker's edit.
        tamper_warning(args.target)
        return EXIT_TAMPERED

    wanted = decoy_paths(args.target, args.count)
    planted = []
    for rel in wanted:
        full = os.path.join(args.target, rel)
        if os.path.exists(full):
            continue
        with open(full, "w") as f:
            f.write(decoy_body())
        planted.append(rel)

    if snap is None:
        # No baseline yet: take a full one that includes the decoys.
        patterns = load_ignore_patterns(args.target)
        files, stats = scan_directory(args.target, max_file_mb=args.max_size,
                                      ignore_patterns=patterns)
        decoys = [d for d in wanted if d in files]
        save_snapshot(args.target, files, stats, patterns, decoys)
    else:
        # Baseline exists: add ONLY the new decoys to it. Re-scanning everything
        # here would silently accept whatever else changed since the baseline.
        files = snap["files"]
        for rel in planted:
            full = os.path.join(args.target, rel)
            files[rel] = {"hash": hash_file(full), "size": os.path.getsize(full),
                          "mtime": round(os.path.getmtime(full), 2),
                          "entropy": round(sample_entropy(full), 3)}
        decoys = sorted(set(snap.get("decoys", [])) | set(planted))
        payload_stats = snap.get("stats", {})
        save_snapshot(args.target, files, payload_stats,
                      snap.get("ignore_patterns", []), decoys)

    for rel in planted:
        print(c(f"  + planted {rel}", "32"))
    print(f"\n  {len(decoys)} decoy file(s) armed and signed into the baseline.")
    print("  Any edit, rename, or delete of one raises an alert on the next check.\n")
    return 0


def main():
    ap = argparse.ArgumentParser(
        description="File integrity monitor with ransomware detection.")
    sub = ap.add_subparsers(dest="command", required=True)

    for name, help_text in [("baseline", "fingerprint a directory"),
                            ("check", "compare against the baseline"),
                            ("watch", "check repeatedly"),
                            ("plant", "add decoy (canary) files")]:
        p = sub.add_parser(name, help=help_text)
        p.add_argument("target", help="directory to monitor")
        p.add_argument("--max-size", type=int, default=200,
                       help="skip files larger than this many MB")
        if name == "check":
            p.add_argument("--all", action="store_true", help="list every change")
            p.add_argument("--json", action="store_true", help="machine-readable")
            p.add_argument("--update", action="store_true",
                           help="accept the changes and re-baseline")
        if name == "watch":
            p.add_argument("--interval", type=int, default=60, help="seconds between checks")
            p.add_argument("--on-alert", metavar="CMD",
                           help="command to run when risk reaches HIGH or CRITICAL "
                                "(gets CANARY_LABEL, CANARY_SCORE, CANARY_REASONS)")
        if name == "plant":
            p.add_argument("--count", type=int, default=3, help="how many decoys")

    args = ap.parse_args()
    return {"baseline": cmd_baseline, "check": cmd_check, "watch": cmd_watch,
            "plant": cmd_plant}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
