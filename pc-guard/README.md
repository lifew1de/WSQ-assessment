# PC Guard

A small EDR-style monitor for your own computer (Windows, macOS, Linux). It runs locally and
sends nothing over the internet.

**Keep your real antivirus switched on.** PC Guard adds a second pair of eyes. It cannot
replace Microsoft Defender or similar, which work inside the operating system and can stop
threats before they run.

## Install and start

Needs Python 3.10 or newer. In this folder:

```bash
python -m pip install -r requirements.txt
```

```bash
python pcguard.py monitor
```

On macOS and Linux the command may be `python3`. Run it from an administrator terminal to see
every program; without that, it can only inspect what your account is allowed to see.

Start it on a computer you believe is clean: the first run records what is "normal".

## What it detects

| Area | How |
|---|---|
| Unusual program starts | **AI**: never-seen programs, unusual parent, folder or command |
| Unusual computer activity | **AI**: upload, download, disk, processor, connections, documents changing |
| Known attack commands | Rules: encoded PowerShell, deleting backups, turning off Defender, and more |
| New files in Downloads/Desktop | Microsoft Defender or ClamAV if installed, known-bad hashes, disguised files |
| Ransomware | Decoy files, and many documents scrambled or renamed at once |
| Malware that survives a restart | New or changed start-up entries, services, scheduled tasks, hosts file |
| Open doors | New programs accepting connections from other computers |

The AI is a small neural network trained on this computer only. It needs time to learn first:
**at least one day and 300 program starts** for programs, and **4 hours of use** for activity.
The rules work from the first minute. The AI judges behaviour; it does not decide whether a file
is a virus (the antivirus engine does that). Expect some false alarms, mostly after you install
something new.

## Commands

| Command | Purpose |
|---|---|
| `python pcguard.py monitor` | Watch and alert |
| `python pcguard.py monitor --block` | Also stop and quarantine **confirmed** malware (never on an AI opinion) |
| `python pcguard.py check` | One-time health check |
| `python pcguard.py scan PATH` | Scan a file or folder |
| `python pcguard.py ai` | AI learning progress |
| `python pcguard.py ai review` | List what the AI flagged, and who signed each program |
| `python pcguard.py ai accept` | Mark **everything** the AI has flagged so far as normal. Run `ai review` first |
| `python pcguard.py ai reset` | Make the AI learn again from the start |
| `python pcguard.py baseline` | Accept current start-up entries and ports as normal (then restart the monitor) |
| `python pcguard.py quarantine` / `restore ID` | List or put back quarantined files |
| `python pcguard.py remove-decoys` | Delete the decoy files (stop the monitor first) |

Alerts and data are in `.pcguard` in your home folder. `alerts.jsonl` can contain full command
lines, so check it for passwords before sharing it. To add known-bad files, list SHA-256 hashes,
one per line, in `.pcguard/bad_hashes.txt`.

The monitor puts a decoy named `~pcguard-do-not-delete.docx` in Documents, Desktop and Pictures.
Leave them there: changing one triggers a ransomware alert.

On Windows, a new program is learned without an alert if it is validly signed by a well-known
company and installed in Windows or Program Files (logged as INFO). Programs signed by others, or
genuine tools that attackers also use, raise MEDIUM without a pop-up unless their command looks odd.
Unsigned ones can raise HIGH. The fixed attack rules apply to every program, signed or not.

Some routine Windows changes are ignored on purpose: a new random id in a scheduled task's name
(if its action is already known), a new version of a Microsoft Store app's service, details of a
start-up shortcut other than what it runs, and the Delivery Optimization port (7680).

## Limits

- It checks every few seconds, so a program that starts and ends in between can be missed.
- It alerts on ransomware but cannot undo it. An offline or versioned backup is the real protection.
- Malware with administrator rights could stop PC Guard or change its data.
- Anything malicious already present during learning may be treated as normal.

## Tests

```bash
python -m unittest
```
