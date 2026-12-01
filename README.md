# Canary — file integrity monitor with ransomware detection

[![CI](https://github.com/arsheri07/canary/actions/workflows/ci.yml/badge.svg)](https://github.com/arsheri07/canary/actions/workflows/ci.yml)

Point it at a folder. It fingerprints every file. Later, it tells you exactly
what changed — and whether those changes look like an attack rather than
someone doing their job.

```
$ python3 canary.py check ~/Documents

================================================================
  CANARY - file integrity check
================================================================
  Watching : /Users/you/Documents
  Baseline : 2026-08-26T21:14:02  (55 files)

  112 changes:  57 added  0 modified  55 deleted

  RISK: CRITICAL  ################  90/100
    - 20 new files with known ransomware extensions (.locked)
    - 20 files deleted while 20 new files appeared (encrypt-and-replace pattern)
    - 20 newly created files contain high-entropy data

  >>> This pattern is consistent with active ransomware.
  >>> Disconnect this machine from the network and stop
  >>> any sync clients before restoring from backup.
```

File integrity monitoring is a required control under **PCI-DSS requirement
11.5** and **CIS Control 3**. Tripwire and OSSEC are the enterprise versions of
this idea. This is a small one you can actually read.

## Why you'd run it

Ransomware works through your files one at a time. By the time you notice
something is wrong, it has usually finished. Canary is meant to run on a timer
against the folders you care about, so you find out in the first minute — while
disconnecting the machine still saves most of your data.

It is also just a useful thing to have. Point it at a config directory, a
project, or a web root and you get an exact answer to "what changed since
Tuesday."

```bash
python3 canary.py baseline ~/Documents    # fingerprint everything
python3 canary.py check    ~/Documents    # what changed?
python3 canary.py watch    ~/Documents    # re-check every 60s
python3 canary.py plant    ~/Documents    # add decoy (canary) files
python3 test_canary.py                    # 61 tests
```

Standard library only. No dependencies, no install.

Useful flags: `--all` (list every change), `--json`, `--update` (accept the
changes and re-baseline), `--interval` (seconds, for `watch`), `--on-alert`
(a command `watch` runs when risk reaches HIGH or CRITICAL).

Exit code is 2 on CRITICAL and 3 if the baseline was tampered with, so it can
drive a cron job or a script.

To skip files that churn on purpose (logs, caches, build output), put glob
patterns in a `.canaryignore` at the top of the watched folder:

```
# .canaryignore
*.log
cache/*
```

## How it works

**1. Fingerprint.** SHA-256 of every file's contents. Change one byte and the
hash changes completely, so identical hash means identical file. MD5 would be
faster, but MD5 collisions are computable — an attacker could swap a file
without the hash moving, which is precisely the attack this tool exists to
catch. Files are read in 64 KB chunks so a 4 GB file doesn't get loaded into
memory.

**2. Compare.** Three set operations against the saved snapshot:

```
added    = current - baseline
deleted  = baseline - current
modified = in both, but the hash moved
```

**3. Interpret.** This is the actual work. Forty files changing could be a
build, or it could be an attack.

## Decoy files

The six statistical signals below need damage to pile up before they can
tell an attack from a busy afternoon. Twenty files have to be encrypted
before "20 files now look encrypted" is worth saying.

A decoy needs one. `plant` writes a few files that look worth stealing or
encrypting, that nothing legitimate ever opens:

```
$ python3 canary.py plant ~/Documents
  + planted !_Passwords_backup.txt
  + planted Work/!_Bank_statements_2026.txt
  + planted Taxes/!_Tax_return_scan_notes.txt

  3 decoy file(s) armed and signed into the baseline.
```

- The `!_` prefix sorts before letters and digits, so a tool walking the
  folder in name order reaches a decoy before your real files.
- Decoys go in the top folder and the first subfolders, so ransomware that
  starts deeper in the tree still meets one.
- The list of decoys lives inside the signed baseline. Malware can't quietly
  remove a decoy from the list before touching it; the edit breaks the
  signature.
- `plant` on an existing baseline adds **only** the decoys. Re-scanning the
  whole folder there would silently accept whatever else changed since.

Scoring: a deleted or edited decoy is worth 50 points on its own (HIGH: it
might be you cleaning up). A decoy whose contents now look encrypted adds 25
more and is CRITICAL with no other evidence.

### Getting told

`watch --on-alert` runs a command when the risk reaches HIGH or CRITICAL,
with the verdict in environment variables:

```bash
python3 canary.py watch ~/Documents --on-alert \
  "osascript -e 'display notification \"Canary alert\" with title \"Canary\"'"
```

It fires once per escalation, not every interval (a notification every 60
seconds for the same event gets muted), and it runs without a shell, so a
file name an attacker controls can never become shell syntax. Details travel
as `CANARY_LABEL`, `CANARY_SCORE`, `CANARY_REASONS`, and `CANARY_TARGET`.

## Protecting the baseline

Every verdict is "compared to the baseline", so the baseline is the thing an
attacker most wants to edit: encrypt a file, write its new hash into the
snapshot, and the monitor reports nothing.

Each snapshot is signed with **HMAC-SHA256**, keyed by a random 256-bit secret
in `~/.canary/baseline.key` (created with mode `0600`). On every `check` and
every `watch` tick the signature is recomputed and compared in constant time
(`hmac.compare_digest`). If anything in the snapshot changed without the key,
Canary refuses to compare against it and exits 3:

```
  !!! BASELINE TAMPERED
  The saved fingerprint for /Users/you/Documents was edited
  outside Canary. Its contents cannot be trusted, so no comparison
  was made. Investigate before running 'baseline' again.
```

The same idea covers `.canaryignore`. An ignore file is an obvious target,
because adding `*.docx` to it would blind the monitor to exactly the files
being encrypted. So the patterns are read once, at baseline time, and stored
inside the signed snapshot. Editing `.canaryignore` afterwards changes nothing
until you deliberately re-baseline, and the ignore file itself can never be
ignored, so the edit shows up as a change.

Snapshots are also written atomically (write to a temp file, then
`os.replace`), so a crash mid-save can't leave half a baseline behind.

## The entropy idea

The interesting part.

Entropy measures how random data looks, on a scale of 0 to 8:

```
H = -sum(p * log2(p))    for each byte value present
```

English text is predictable — lots of `e` and space, almost no `0x00`. Entropy
lands around 4 to 5. Encrypted data is *designed* to look like noise, so every
byte value shows up about equally often. Entropy goes above 7.5.

So a document whose entropy jumps from 4.5 to 7.9 wasn't edited. It was
encrypted.

Measured on real data:

| Content | Entropy |
|---|---|
| English prose | 4.40 |
| Random / encrypted bytes | 7.98 |
| All zeros | 0.00 |

Files that are *supposed* to be high entropy — `.zip`, `.jpg`, `.mp4`, `.pdf` —
are excluded, because they're already compressed and would otherwise trigger
constantly.

## Detection signals

No single signal is trustworthy alone; a legitimate program can produce any one
of them. Almost nothing legitimate produces several at once, so each one adds to
a score.

| Signal | Points | Reasoning |
|---|---|---|
| 50+ files modified at once | 30 | People edit a few files. Ransomware processes hundreds. |
| Entropy jumped on modified files | 40 | Contents now look encrypted |
| Known ransomware extension appeared | 35 | `.locked`, `.crypt`, `.ryuk`, and similar |
| Ransom note dropped | 20 | `HOW_TO_DECRYPT.txt` and variants |
| Mass delete + mass create | 25 | Encrypt-and-replace pattern |
| New files are high-entropy | 30 | The replacements look encrypted |
| A decoy file was touched | 50 (+25 if it now looks encrypted) | Nothing legitimate opens these |

**70+ = CRITICAL, 40–69 = HIGH, 20–39 = SUSPICIOUS, below = NORMAL.**

## Benchmark

`python3 bench/benchmark.py` builds a seeded folder of 300 ordinary files (text, CSV, code, JSON), baselines it, then replays workloads. "Alarm" = HIGH or CRITICAL.

| Workload (20 runs each) | Alarms | Worst score |
|---|---|---|
| Edit a few files | 0 | 0 NORMAL |
| Large refactor, 60–150 files | 0 | 30 SUSPICIOUS |
| Install 200 dependency files | 0 | 0 NORMAL |
| Save 5 zip archives | 0 | 0 NORMAL |
| Delete 40, create 40 | 0 | 25 SUSPICIOUS |
| **Total false alarms** | **0 / 100** | |

In-place encryption of the first *k* files a folder walk reaches (no rename, no ransom note, the quietest attack):

| k | Statistics only | With decoys planted |
|---|---|---|
| 1 | 0 NORMAL | **75 CRITICAL** |
| 3 | 25 SUSPICIOUS | 100 CRITICAL |
| 10 | 40 HIGH | 100 CRITICAL |
| 50 | 70 CRITICAL | 100 CRITICAL |

Statistics alone need 10 encrypted files before they alarm; decoys catch the first one. Baseline speed: about 3,800 files/s (3,000 files, 20 MB, hashed and entropy-sampled) on a laptop.

Writing the benchmark found a real bug: decoys were too small to *measure* as encrypted (see CHANGELOG, 2026-12-01).

## A bug worth mentioning

The first version scored *encrypt-and-rename* lower than *encrypt-in-place* —
60 versus 70. That's backwards, because renaming is the more common pattern.

The cause: renaming a file produces an `added` entry and a `deleted` entry, and
never a `modified` one. Both entropy checks only inspected modified files, so
the encrypted content landed somewhere nothing was looking.

The fix was signal 6 — check entropy on newly created files too, but only when
a mass replacement is already underway, otherwise copying in a folder of photos
would set it off.

Worth noting because the code ran correctly the whole time. Nothing crashed. It
just quietly scored the most common real-world attack lower than the rarer one,
and only a test comparing the two cases against each other exposed it.

## Testing

61 tests: `python3 test_canary.py`

The **negative** tests are the ones that matter. A file integrity monitor that
cries wolf gets uninstalled on day two:

- editing one file stays NORMAL
- editing five files stays NORMAL
- rebuilding 30 `.zip` files does **not** trigger the entropy rule
- appending a line to a real file on disk stays NORMAL
- identical snapshots produce zero changes

The tamper tests attack Canary itself: rewrite a hash inside a signed baseline
(caught, exit 3), and append `*.txt` to `.canaryignore` before encrypting every
`.txt` file (still caught, because the frozen patterns are used).

The decoy tests check both directions: one encrypted decoy is CRITICAL on
its own, editing a real file next to a decoy stays NORMAL, re-planting
doesn't absorb unrelated changes, and editing the signed decoy list is
caught as tampering.

And the positive ones run against real files on disk, not just mock data — 25
documents created, 20 overwritten with random bytes, verified detected.

## Limitations

- **Point-in-time, not real-time.** `watch` polls on an interval. A proper
  implementation would use filesystem events (`inotify` on Linux, FSEvents on
  macOS) to react instantly.
- **The signing key lives on the same machine.** HMAC stops anything that can
  write the snapshot but not read the key. Malware running as your user can
  read both. Moving the key to the OS keychain or a hardware token is the next
  step.
- **Extension list needs maintenance.** New ransomware families invent new
  extensions constantly, which is exactly why that signal is one of six rather
  than the whole detector.
- **Thresholds are fixed.** A folder that legitimately churns hundreds of files
  needs its own tuning; a real deployment would learn a per-directory baseline.
