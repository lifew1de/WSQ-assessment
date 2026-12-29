#!/usr/bin/env python3
"""PC Guard - a small host monitor for a personal computer.

An AI model trained on this computer flags unusual behaviour, and fixed rules cover
known-bad signs in processes, start-up entries, open ports, new files and documents. It adds to a real antivirus; it does not replace one.
Everything stays on this computer: PC Guard makes no network connections.
"""
import argparse
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

try:
    import psutil
    import ai
except ImportError as error:
    sys.exit(f"{error}. Install what PC Guard needs with:  python -m pip install -r requirements.txt")

WINDOWS, MACOS = sys.platform == "win32", sys.platform == "darwin"
HOME = Path.home()
DATA = Path(os.environ.get("PCGUARD_HOME", HOME / ".pcguard"))
NO_WINDOW = {"creationflags": 0x08000000} if WINDOWS else {}

PROCESS_EVERY, FILES_EVERY, AI_EVERY, SYSTEM_EVERY = 2, 10, 30, 60  # seconds
REPEAT_AFTER = 6 * 3600  # remind about the same alert at most this often
MAX_FILES = 50_000
MAX_LOG_BYTES = 5_000_000
CANARY_NAME = "~pcguard-do-not-delete.docx"
CANARY_TEXT = b"PC Guard decoy file. If ransomware changes it, PC Guard raises an alert.\n"

# SHA-256 of the harmless industry-standard antivirus test file (EICAR).
BUILTIN_HASHES = {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR test file",
}

SCRIPT_EXT = {".bat", ".cmd", ".hta", ".js", ".jse", ".lnk", ".ps1", ".scr", ".vbe", ".vbs", ".wsf"}
EXEC_EXT = SCRIPT_EXT | {".app", ".com", ".dll", ".exe", ".msi", ".pif", ".pkg", ".sh"}
SCAN_EXT = EXEC_EXT | {".7z", ".dmg", ".docm", ".docx", ".gz", ".img", ".iso", ".jar", ".pdf",
                       ".pptm", ".rar", ".rtf", ".xlsm", ".xlsx", ".zip"}
DOC_EXT = {".csv", ".doc", ".docx", ".gif", ".jpeg", ".jpg", ".mp3", ".mp4", ".pdf", ".png",
           ".ppt", ".pptx", ".rtf", ".txt", ".xls", ".xlsx"}
PARTIAL_EXT = {".crdownload", ".download", ".part", ".partial", ".tmp"}
# How a healthy file of each type starts. Encrypted files lose this.
MAGIC = {".docx": b"PK", ".xlsx": b"PK", ".pptx": b"PK", ".zip": b"PK", ".pdf": b"%PDF",
         ".png": b"\x89PNG", ".jpg": b"\xff\xd8", ".jpeg": b"\xff\xd8", ".gif": b"GIF8"}

COMMAND_RULES = [(severity, reason, re.compile(pattern, re.I)) for severity, reason, pattern in [
    ("HIGH", "PowerShell running a hidden/encoded command",
     r"(powershell|pwsh)\S*\s.*\s[-/]e(c|nc\w*)?\s+[\"']?[a-z0-9+/=]{40,}"),
    ("HIGH", "PowerShell downloading and running code from the internet",
     r"(powershell|pwsh)\b(?=.*(downloadstring|invoke-webrequest|\biwr\b|\birm\b|invoke-restmethod))"
     r"(?=.*(\biex\b|invoke-expression))"),
    ("HIGH", "deleting Windows backups (typical of ransomware)",
     r"vssadmin\S*\s+delete\s+shadows|wmic\S*\s+shadowcopy\s+delete"
     r"|wbadmin\S*\s+delete\s+(catalog|systemstatebackup)|bcdedit\S*\s.*recoveryenabled\s+no"),
    ("HIGH", "turning off Microsoft Defender",
     r"set-mppreference\s.*-disable\w+\s+(\$?true|1)\b|add-mppreference\s.*-exclusionpath"),
    ("HIGH", "Windows tool running code from the internet",
     r"(mshta|regsvr32|rundll32)\S*\s.*(https?:|javascript:|vbscript:)"),
    ("HIGH", "Windows tool downloading a file",
     r"certutil\S*\s.*-urlcache|bitsadmin\S*\s.*/transfer"),
    ("HIGH", "possible reverse shell", r"/dev/tcp/\d|\bn(c|cat)\s.*-e\s*\S*(sh|cmd)"),
    ("HIGH", "crypto-mining software", r"stratum\+(tcp|ssl)://|\bxmrig\b"),
]]
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "acrord32.exe"}
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
          "rundll32.exe", "regsvr32.exe"}
SYSTEM_ONLY = {"svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe",
               "smss.exe", "wininit.exe", "spoolsv.exe", "taskhostw.exe", "dllhost.exe"}


# ---------------------------------------------------------------- helpers

def existing(*paths):
    return [Path(p) for p in dict.fromkeys(map(str, paths)) if os.path.isdir(p)]


def user_folders(*names):
    roots = [HOME, *map(Path, glob.glob(str(HOME / "OneDrive*")))]
    return existing(*(root / name for root in roots for name in names))


def load_json(name, default):
    try:
        return json.loads((DATA / name).read_text("utf-8"))
    except FileNotFoundError:
        return default
    except ValueError:
        sys.exit(f"{DATA / name} is damaged or was tampered with. Check it, then delete it to start again.")


def save_json(name, value):
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = DATA / (name + ".new")
    temp.write_text(json.dumps(value, indent=1, sort_keys=True), "utf-8")
    os.replace(temp, DATA / name)


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def run(command, timeout=60, **env):
    """Return (exit code, output), or None if the command could not run."""
    try:
        done = subprocess.run(command, capture_output=True, text=True, errors="replace",
                              timeout=timeout, stdin=subprocess.DEVNULL,
                              env=dict(os.environ, **env), **NO_WINDOW)
        return done.returncode, done.stdout + done.stderr
    except (OSError, subprocess.TimeoutExpired):
        return None


def powershell_json(script, **env):
    result = run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                  script + " | ConvertTo-Json -Compress -Depth 4"], **env)
    if not result or result[0] != 0:
        return None
    try:
        value = json.loads(result[1])
    except ValueError:
        return None
    return value if isinstance(value, list) else [value]


# ---------------------------------------------------------------- alerts

class Alerts:
    def __init__(self, notify=True):
        self.notify, self.seen, self.count, self.last_popup = notify, {}, 0, 0

    def __call__(self, severity, kind, message, **details):
        """Raise an alert, unless the same one was raised recently."""
        now = time.monotonic()
        self.seen = {key: when for key, when in self.seen.items() if now - when < REPEAT_AFTER}
        if (kind, message) in self.seen:
            return
        self.seen[kind, message] = now
        self.count += severity != "INFO"
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        # Names come from untrusted files: strip control characters before printing.
        clean = "".join(c if c.isprintable() else "?" for c in message)
        print(f"{stamp} [{severity}] {clean}", flush=True)
        DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
        log = DATA / "alerts.jsonl"
        if log.exists() and log.stat().st_size > MAX_LOG_BYTES:
            os.replace(log, DATA / "alerts.old.jsonl")
        with open(log, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"time": stamp, "severity": severity, "kind": kind,
                                     "message": message, **details}) + "\n")
        urgent = severity == "CRITICAL" or time.time() - self.last_popup > 5
        if self.notify and severity in ("HIGH", "CRITICAL") and urgent:
            self.last_popup = time.time()
            popup(f"PC Guard: {severity}", clean[:200])


def popup(title, text):
    # Text is passed as data (arguments/environment), never as part of a script.
    env = dict(os.environ, PCG_TITLE=title, PCG_TEXT=text)
    if WINDOWS:
        command = ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                   "Add-Type -AssemblyName System.Windows.Forms,System.Drawing;"
                   "$n=New-Object System.Windows.Forms.NotifyIcon;"
                   "$n.Icon=[System.Drawing.SystemIcons]::Warning;$n.Visible=$true;"
                   "$n.ShowBalloonTip(10000,$env:PCG_TITLE,$env:PCG_TEXT,'Warning');"
                   "Start-Sleep 10;$n.Dispose()"]
    elif MACOS:
        command = ["osascript", "-e", "on run argv", "-e",
                   "display notification (item 2 of argv) with title (item 1 of argv)",
                   "-e", "end run", title, text]
    else:
        command = ["notify-send", "-u", "critical", "--", title, text]
    try:
        subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, **NO_WINDOW)
    except OSError:
        pass


# ---------------------------------------------------------------- file scanning

class Scanner:
    def __init__(self):
        self.hashes = dict(BUILTIN_HASHES)
        try:
            for line in (DATA / "bad_hashes.txt").read_text("utf-8").splitlines():
                value, _, name = line.strip().partition(" ")
                if re.fullmatch(r"[0-9a-fA-F]{64}", value):
                    self.hashes[value.lower()] = name.strip() or "on your bad-hash list"
        except FileNotFoundError:
            pass
        self.engine, self.engine_path = self.find_engine()

    @staticmethod
    def find_engine():
        if WINDOWS:
            root = os.environ.get("ProgramData", r"C:\ProgramData")
            found = glob.glob(root + r"\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe")
            if found:
                return "Microsoft Defender", max(found, key=os.path.getmtime)
            path = os.environ.get("ProgramFiles", r"C:\Program Files") + r"\Windows Defender\MpCmdRun.exe"
            if os.path.exists(path):
                return "Microsoft Defender", path
        clam = shutil.which("clamscan")
        return ("ClamAV", clam) if clam else (None, None)

    def ask_engine(self, path):
        """Return a threat name, "" when clean, or None when there is no verdict."""
        path = os.path.abspath(path)
        if self.engine == "Microsoft Defender":
            result = run([self.engine_path, "-Scan", "-ScanType", "3", "-File", path,
                          "-DisableRemediation"], 300)
            if not result:
                return None
            # Exit code 2 also means "scan failed", so a named threat is required.
            threat = re.search(r"^Threat\s+:\s*(\S.*)$", result[1], re.M)
            if result[0] == 2 and threat:
                return threat.group(1).strip()
            return "" if result[0] == 0 else None
        if self.engine == "ClamAV":
            result = run([self.engine_path, "--no-summary", "--stdout", path], 300)
            if result and result[0] == 1:
                threat = re.search(r": (.+) FOUND\s*$", result[1], re.M)
                return threat.group(1) if threat else "unnamed threat"
            return "" if result and result[0] == 0 else None
        return None

    def scan(self, path, use_engine=True):
        """Return (severity, reason, confirmed) or None. Raises OSError if unreadable."""
        path = Path(path)
        known = self.hashes.get(sha256(path))
        if known:
            return "CRITICAL", f"known malware ({known})", True
        with open(path, "rb") as handle:
            head = handle.read(4)
        program = head[:2] == b"MZ" or head == b"\x7fELF"
        extensions = [part.lower() for part in path.suffixes]
        if use_engine and (program or path.suffix.lower() in SCAN_EXT):
            threat = self.ask_engine(path)
            if threat:
                return "CRITICAL", f"{self.engine} detected {threat}", True
        if program and extensions and extensions[-1] in DOC_EXT:
            return "HIGH", "a program disguised as a document", False
        if len(extensions) > 1 and extensions[-1] in EXEC_EXT and extensions[-2] in DOC_EXT:
            return "HIGH", f"misleading double extension {''.join(extensions[-2:])}", False
        return None


def quarantine(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise OSError("not a regular file")
    folder = DATA / "quarantine"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    item = uuid.uuid4().hex[:8]
    # Record first, so that a file can never be moved without a way back.
    index = load_json("quarantine.json", {})
    index[item] = {"from": str(path.absolute()), "sha256": sha256(path),
                   "time": time.strftime("%Y-%m-%d %H:%M:%S")}
    save_json("quarantine.json", index)
    try:
        shutil.move(str(path), folder / (item + ".quarantined"))
    except OSError:
        del index[item]
        save_json("quarantine.json", index)
        raise
    os.chmod(folder / (item + ".quarantined"), 0o600)
    return item


def restore(item):
    index = load_json("quarantine.json", {})
    if item not in index:
        sys.exit(f"No quarantined file has the id {item}.")
    target = Path(index[item]["from"])
    if target.exists():
        sys.exit(f"{target} already exists, so nothing was restored.")
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(DATA / "quarantine" / (item + ".quarantined"), target)
    del index[item]
    save_json("quarantine.json", index)
    print(f"Restored {target}")


def report_file(path, scanner, alert, block):
    try:
        finding = scanner.scan(path)
    except OSError:
        return False
    if not finding:
        return False
    severity, reason, confirmed = finding
    alert(severity, "file", f"{path}: {reason}", path=str(path))
    if block and confirmed:
        try:
            item = quarantine(path)
            alert("INFO", "quarantine", f"Quarantined {path}. Undo: python pcguard.py restore {item}")
        except OSError as error:
            alert("HIGH", "quarantine", f"Could not quarantine {path}: {error}")
    return True


# ---------------------------------------------------------------- processes

def is_risky_location(exe):
    folders = [HOME / "Downloads", os.environ.get("TEMP"), os.environ.get("PUBLIC"),
               "/tmp", "/var/tmp", "/dev/shm", "/private/tmp"]
    exe = os.path.normcase(exe)
    return any(exe.startswith(os.path.normcase(str(f)) + os.sep) for f in folders if f)


def judge_process(name, exe, command, parent):
    """Return [(severity, reason)] for one process."""
    name, parent = name.lower(), parent.lower()
    findings = [(sev, why) for sev, why, pattern in COMMAND_RULES if pattern.search(command)]
    if parent in OFFICE and name in SHELLS:
        findings.append(("HIGH", f"{parent} started {name} (typical of a malicious document)"))
    if name in SYSTEM_ONLY and exe:
        folder = exe.lower().replace("/", "\\").rpartition("\\")[0]
        if not re.search(r"\\windows\\(system32|syswow64|winsxs\\.*)$", folder):
            findings.append(("HIGH", "uses a Windows system name but runs from another folder"))
    if exe and is_risky_location(exe):
        findings.append(("MEDIUM", "program running from a downloads or temporary folder"))
    return findings


class ProcessWatch:
    def __init__(self, scanner, alert, block=False, brain=None):
        self.scanner, self.alert, self.block, self.brain = scanner, alert, block, brain
        self.seen, self.verdicts = set(), {}

    def known_malware(self, exe):
        try:
            info = os.stat(exe)
            key = (exe, info.st_mtime_ns, info.st_size)
            if key not in self.verdicts:
                self.verdicts[key] = self.scanner.hashes.get(sha256(exe))
            return self.verdicts[key]
        except OSError:
            return None

    def poll(self):
        current = set()
        for process in psutil.process_iter():
            try:
                key = (process.pid, process.create_time())
                current.add(key)
                if key in self.seen or process.pid == os.getpid() or process.ppid() == os.getpid():
                    continue
                self.inspect(process)
            except psutil.Error:
                continue
        self.seen = current
        if self.brain:
            self.brain.report(assess_files)

    def inspect(self, process):
        def ask(method, default):
            try:
                return method() or default
            except (psutil.AccessDenied, OSError):
                return default
        name, exe = ask(process.name, "?"), ask(process.exe, "")
        command = " ".join(ask(process.cmdline, []))
        parent = ask(process.parent, None)
        parent_name = ask(parent.name, "") if parent else ""
        details = {"pid": process.pid, "exe": exe, "command": command[:2000], "parent": parent_name}
        malware = self.known_malware(exe) if exe else None
        if malware:
            self.alert("CRITICAL", "process", f"{name} (pid {process.pid}) is known malware ({malware})", **details)
            if self.block:
                try:
                    process.kill()
                    self.alert("INFO", "process", f"Stopped {name} (pid {process.pid})")
                except psutil.Error as error:
                    self.alert("HIGH", "process", f"Could not stop {name}: {error}")
        findings = judge_process(name, exe, command, parent_name)
        if findings:  # one alert per program, however many rules match
            severity = "HIGH" if any(level == "HIGH" for level, _ in findings) else "MEDIUM"
            reasons = "; ".join(reason for _, reason in findings)
            self.alert(severity, "process", f"{name} (pid {process.pid}): {reasons}", **details)
        elif self.brain and not malware:  # never teach the AI something already known to be bad
            self.brain.launch(name, exe, command, parent_name, bool(exe) and is_risky_location(exe), details)


# ---------------------------------------------------------------- signatures

# Companies whose signed programs may be learned without an alert, when installed normally.
TRUSTED_COMPANIES = {
    "Adobe Inc.", "Adobe Systems Incorporated", "Anthropic, PBC", "Apple Inc.", "Brother Industries, Ltd.",
    "Google LLC", "Intel Corporation", "Microsoft Corporation", "Mozilla Corporation", "NVIDIA Corporation"}
# Genuine programs that run whatever they are told to, so a signature proves little.
ATTACKER_TOOLS = SHELLS | {
    "bash.exe", "bcdedit.exe", "bitsadmin.exe", "certutil.exe", "conhost.exe", "curl.exe", "forfiles.exe",
    "installutil.exe", "msbuild.exe", "msiexec.exe", "net.exe", "net1.exe", "node.exe", "pcalua.exe",
    "python.exe", "pythonw.exe", "reg.exe", "regasm.exe", "regsvcs.exe", "schtasks.exe", "ssh.exe",
    "vssadmin.exe", "wbadmin.exe", "wmic.exe", "wsl.exe"}
SIGNATURE_SCRIPT = (
    "$env:PCG_FILES -split '[|]' | ForEach-Object { $s = Get-AuthenticodeSignature -LiteralPath $_;"
    " [pscustomobject]@{ p = $_; s = [string]$s.Status; c = [string]$s.SignerCertificate.Subject } }")
ASSESSED = {}  # {(exe, mtime, size): (verdict, signer)}


def company(subject):
    """The O= part of a certificate subject. Quoted parts are read whole, so they cannot fake one."""
    for part in re.finditer(r'([\w.]+)=("(?:[^"]|"")*"|[^,]*)(?:, |$)', subject):
        if part[1] == "O":
            return part[2].strip('"').replace('""', '"')
    return ""


def is_protected_folder(exe):
    """True where only administrators and Windows can normally put programs."""
    exe = os.path.normpath(exe).lower().replace("/", "\\")
    windows = os.environ.get("SystemRoot", r"C:\Windows").lower()
    if exe.startswith((windows + "\\temp\\", windows + "\\tasks\\")):
        return False
    roots = [windows] + [os.environ[v].lower() for v in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432")
                         if v in os.environ]
    return any(exe.startswith(root + "\\") for root in roots)


def judge_signature(exe, status, subject):
    signer = company(subject)
    if status != "Valid" or not signer:
        return "unsigned", ""
    if re.split(r"[\\/]", exe)[-1].lower() in ATTACKER_TOOLS:
        return "tool", signer
    trusted = signer in TRUSTED_COMPANIES and is_protected_folder(exe)
    return ("trusted" if trusted else "signed"), signer


def assess_files(exes):
    """Return {exe: (verdict, signer)}. Files that cannot be checked are left out."""
    if not WINDOWS:
        return {}
    keys = {}
    for exe in exes:
        try:
            info = os.stat(exe)
            keys[exe] = (exe, info.st_mtime_ns, info.st_size)
        except OSError:
            pass
    new = [exe for exe, key in keys.items() if key not in ASSESSED]
    for start in range(0, len(new), 50):
        for row in powershell_json(SIGNATURE_SCRIPT, PCG_FILES="|".join(new[start:start + 50])) or []:
            if row["p"] in keys:
                ASSESSED[keys[row["p"]]] = judge_signature(row["p"], row["s"], row["c"] or "")
    return {exe: ASSESSED[key] for exe, key in keys.items() if key in ASSESSED}


# ---------------------------------------------------------------- system settings
# Each collector returns {item: value}, or None when it cannot see the information.

def hash_files(*patterns):
    found = {}
    for pattern in patterns:
        for path in glob.glob(str(pattern)):
            try:
                if os.path.isfile(path):
                    found[path] = sha256(path)
            except OSError:
                pass
    return found


SHORTCUTS = {}  # {(path, sha256): what the shortcut runs}
SHORTCUT_SCRIPT = (
    "$shell = New-Object -ComObject WScript.Shell; $env:PCG_LINKS -split '[|]' | ForEach-Object {"
    " $l = $shell.CreateShortcut($_); [pscustomobject]@{ p = $_; t = $l.TargetPath;"
    " a = $l.Arguments; w = $l.WorkingDirectory } }")


def describe_shortcuts(files):
    """Replace a shortcut's hash by what it runs: Windows rewrites its other details itself."""
    links = {path: digest for path, digest in files.items() if path.lower().endswith(".lnk")}
    new = [path for path, digest in links.items() if (path, digest) not in SHORTCUTS]
    if new:
        # "|" cannot occur in a Windows file name, so it is a safe separator.
        for row in powershell_json(SHORTCUT_SCRIPT, PCG_LINKS="|".join(new)) or []:
            if row["p"] in links and row["t"]:  # unreadable shortcuts keep their hash
                SHORTCUTS[row["p"], links[row["p"]]] = (
                    f"runs {row['t']} {row['a'] or ''}".strip() + f" (in {row['w'] or 'default folder'})")
    return {path: SHORTCUTS.get((path, digest), digest) for path, digest in files.items()}


def startup_files():
    if WINDOWS:
        tail = r"Microsoft\Windows\Start Menu\Programs\Startup\*"
        return describe_shortcuts(hash_files(
            *(Path(os.environ[v]) / tail for v in ("APPDATA", "ProgramData") if v in os.environ)))
    if MACOS:
        return hash_files(HOME / "Library/LaunchAgents/*", "/Library/LaunchAgents/*",
                          "/Library/LaunchDaemons/*", HOME / ".zshrc", HOME / ".zprofile", HOME / ".bash_profile")
    return hash_files("/etc/crontab", "/etc/cron.*/*", "/etc/systemd/system/*", "/etc/ld.so.preload",
                      HOME / ".config/autostart/*", HOME / ".config/systemd/user/*",
                      HOME / ".bashrc", HOME / ".profile", HOME / ".zshrc")


def user_crontab():
    if WINDOWS or not shutil.which("crontab"):
        return None
    result = run(["crontab", "-l"])
    if not result:
        return None
    lines = result[1].splitlines() if result[0] == 0 else []
    return {line.strip(): "" for line in lines if line.strip() and not line.startswith("#")}


def registry_run_keys():
    if not WINDOWS:
        return None
    import winreg
    found = {}
    base = r"Software\Microsoft\Windows\CurrentVersion"
    for hive_name, hive in (("HKCU", winreg.HKEY_CURRENT_USER), ("HKLM", winreg.HKEY_LOCAL_MACHINE)):
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            for leaf in ("Run", "RunOnce"):
                try:
                    with winreg.OpenKey(hive, base + "\\" + leaf, 0, winreg.KEY_READ | view) as key:
                        for index in range(winreg.QueryInfoKey(key)[1]):
                            name, value, _ = winreg.EnumValue(key, index)
                            found[f"{hive_name}\\{leaf}\\{name}"] = str(value)
                except OSError:
                    pass
    return found


TASK_SCRIPT = (
    "Get-ScheduledTask | ForEach-Object { [pscustomobject]@{ n = $_.TaskPath + $_.TaskName;"
    " a = @($_.Actions | ForEach-Object { if ($_.ClassId) { 'Windows component ' + $_.ClassId }"
    " else { ($_.Execute + ' ' + $_.Arguments).Trim() } }) -join '; ' } }")
GUID = re.compile(r"\{?[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}?", re.I)


def scheduled_tasks():
    """Tasks whose names differ only by a random id share one entry listing all their actions."""
    if not WINDOWS:
        return None
    rows = powershell_json(TASK_SCRIPT)
    if rows is None:
        return None
    found = {}
    for row in rows:
        found.setdefault(GUID.sub("{random id}", row["n"]), set()).add(row["a"] or "unknown action")
    return {name: sorted(actions) for name, actions in found.items()}


def without_version(path):
    """Hide the version in Microsoft Store app paths. Only Windows itself can write to that folder."""
    return re.sub(r'^("?[a-z]:\\Program Files\\WindowsApps\\[^\\_]+)_[\d.]+_', r"\1_*_", path, flags=re.I)


def services():
    if not WINDOWS:
        return None
    found = {}
    for service in psutil.win_service_iter():
        try:
            # Per-user services get a random suffix at each sign-in (Name_1a2b3c).
            found[re.sub(r"_[0-9a-f]{4,8}$", "", service.name())] = without_version(service.binpath())
        except (psutil.Error, OSError):
            pass
    return found


def network_settings():
    hosts = r"C:\Windows\System32\drivers\etc\hosts" if WINDOWS else "/etc/hosts"
    return hash_files(hosts, HOME / ".ssh/authorized_keys")


# Windows opens and closes this one by itself to share updates (Delivery Optimization).
ROUTINE_PORTS = {"svchost.exe (DoSvc) on port 7680"}


def service_names():
    """Return {pid: "Service1, Service2"}, because svchost.exe alone says nothing."""
    names = {}
    for service in psutil.win_service_iter() if WINDOWS else ():
        try:
            if pid := service.pid():
                names.setdefault(pid, []).append(re.sub(r"_[0-9a-f]{4,8}$", "", service.name()))
        except (psutil.Error, OSError):
            pass
    return {pid: ", ".join(sorted(found)) for pid, found in names.items()}


def open_ports():
    """Programs that accept connections from other computers."""
    names, found, hosted = {}, {}, service_names()

    def add(pid, connection):
        if connection.status != psutil.CONN_LISTEN or connection.laddr.ip.startswith(("127.", "::1")):
            return
        if pid not in names:
            try:
                names[pid] = psutil.Process(pid).name() if pid else "unknown program"
            except psutil.Error:
                names[pid] = "unknown program"
            if names[pid].lower() == "svchost.exe" and pid in hosted:
                names[pid] += f" ({hosted[pid]})"
        port = connection.laddr.port
        # High ports are often picked at random, so treat them as one entry.
        found[f"{names[pid]} on port {port if port < 32768 else '32768+ (dynamic)'}"] = ""

    try:
        for connection in psutil.net_connections("tcp"):
            add(connection.pid, connection)
    except psutil.AccessDenied:  # macOS without admin rights: own programs only
        for process in psutil.process_iter():
            try:
                for connection in process.net_connections("tcp"):
                    add(process.pid, connection)
            except psutil.Error:
                pass
    return {item: value for item, value in found.items() if item not in ROUTINE_PORTS}


COLLECTORS = {
    "start-up file": startup_files, "cron job": user_crontab, "start-up registry entry": registry_run_keys,
    "scheduled task": scheduled_tasks, "Windows service": services,
    "network/login setting": network_settings, "open port": open_ports,
}


def snapshot():
    return {kind: items for kind, collect in COLLECTORS.items() if (items := collect()) is not None}


BASELINE_FORMAT = 2
REFORMATTED = ("scheduled task", "Windows service", "open port")  # recorded differently since format 1


def save_baseline(items):
    save_json("baseline.json", {"format": BASELINE_FORMAT, "items": items})


def load_baseline(alert):
    saved = load_json("baseline.json", None)
    if saved is None or "format" in saved:
        return saved and saved["items"]
    items = {kind: found for kind, found in saved.items() if kind not in REFORMATTED}
    if WINDOWS:
        alert("MEDIUM", "system", "PC Guard was updated, so it is learning scheduled tasks, services and open "
              "ports again. Changes to them since the last baseline are not reported")
        # Shortcuts used to be stored as a hash; take what they run now.
        for path, value in startup_files().items():
            if path in items.get("start-up file", {}) and value.startswith("runs "):
                alert("INFO", "system", f"Start-up shortcut recorded: {path} {value}")
                items["start-up file"][path] = value
    else:
        items["open port"] = saved.get("open port", {})
    return items


def is_hash(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def show(value):
    text = "; ".join(value) if isinstance(value, list) else value
    text = "different contents" if is_hash(text) else text
    return text if len(text) <= 300 else text[:300] + "..."


def compare_system(baseline, alert):
    """Alert on additions and changes. Returns True if the baseline learned a new category."""
    learned = False
    for kind, items in snapshot().items():
        if kind not in baseline:
            baseline[kind], learned = items, True
            continue
        severity = "MEDIUM" if kind == "open port" else "HIGH"
        for item, value in items.items():
            if item not in baseline[kind]:
                extra = f" -> {show(value)}" if value and not is_hash(value) else ""
                alert(severity, "system", f"New {kind}: {item}{extra}", after=value)
                continue
            before = baseline[kind][item]
            if isinstance(value, list):  # only actions never seen before matter
                changed = [action for action in value if action not in before]
            else:
                changed = value if value != before else None
            if changed:
                was = "" if is_hash(before) and is_hash(value) else f" (was: {show(before)})"
                alert(severity, "system", f"Changed {kind}: {item} -> {show(changed)}{was}",
                      before=before, after=value)
    return learned


# ---------------------------------------------------------------- files and ransomware

def list_files(folders, depth):
    """Return {path: (mtime, size)} without following links."""
    found, stack = {}, [(str(folder), depth) for folder in folders]
    while stack and len(found) < MAX_FILES:
        folder, left = stack.pop()
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if left and entry.name not in ("node_modules", ".git"):
                                stack.append((entry.path, left - 1))
                        elif entry.is_file(follow_symlinks=False):
                            info = entry.stat(follow_symlinks=False)
                            found[entry.path] = (info.st_mtime_ns, info.st_size)
                    except OSError:
                        pass
        except OSError:
            pass
    return found


class NewFileWatch:
    """Scan files that appear in Downloads and on the Desktop."""
    def __init__(self, folders, scanner, alert, block=False):
        self.folders, self.scanner, self.alert, self.block = folders, scanner, alert, block
        self.done, self.waiting = list_files(folders, 3), {}

    def poll(self):
        now, waiting = list_files(self.folders, 3), {}
        for path, info in now.items():
            if self.done.get(path) == info or os.path.splitext(path)[1].lower() in PARTIAL_EXT:
                continue
            if self.waiting.get(path) == info:  # unchanged since last look: finished writing
                report_file(path, self.scanner, self.alert, self.block)
                self.done[path] = info
            else:
                waiting[path] = info
        self.done = {path: info for path, info in self.done.items() if path in now}
        self.waiting = waiting


class RansomwareWatch:
    """Detect decoy files being touched, and many documents being scrambled at once."""
    RENAMED, SCRAMBLED, WINDOW = 10, 5, 60

    def __init__(self, folders, alert):
        self.folders, self.alert, self.events = folders, alert, []
        self.canaries = load_json("canaries.json", [])
        self.check_canaries()  # catches changes made while PC Guard was off
        self.place_canaries()
        self.files, self.changed = list_files(folders, 6), 0

    def place_canaries(self):
        for folder in self.folders:
            path = folder / CANARY_NAME
            try:
                with open(path, "xb") as handle:  # never overwrites
                    handle.write(CANARY_TEXT)
            except FileExistsError:
                pass
            except OSError:
                continue
            if str(path) not in self.canaries:
                self.canaries.append(str(path))
        save_json("canaries.json", self.canaries)

    def warn(self, message):
        self.alert("CRITICAL", "ransomware", message + " Possible ransomware: disconnect from the "
                   "internet and unplug backup drives now, then run a full antivirus scan.")

    def check_canaries(self):
        for path in self.canaries:
            try:
                intact = Path(path).read_bytes() == CANARY_TEXT
            except FileNotFoundError:
                intact = False
            except OSError:
                continue
            if not intact:
                self.warn(f"Decoy file was changed or removed: {path}.")

    def poll(self):
        self.check_canaries()
        now, moment = list_files(self.folders, 6), time.monotonic()
        self.changed += sum(self.files.get(path) != info for path, info in now.items())
        gone = {path for path in self.files if path not in now and Path(path).suffix.lower() in DOC_EXT}
        for path, info in now.items():
            if path not in self.files:
                original = os.path.splitext(path)[0]  # report.docx.locked -> report.docx
                if original in gone and Path(path).suffix.lower() not in PARTIAL_EXT:
                    self.events.append((moment, "renamed", path))
            elif self.files[path] != info and self.scrambled(path):
                self.events.append((moment, "scrambled", path))
        self.files = now
        self.events = [event for event in self.events if moment - event[0] <= self.WINDOW]
        for kind, limit in (("renamed", self.RENAMED), ("scrambled", self.SCRAMBLED)):
            paths = {path for _, event, path in self.events if event == kind}
            if len(paths) >= limit:
                self.warn(f"Many documents were {kind} within a minute in {os.path.dirname(min(paths))}.")

    @staticmethod
    def scrambled(path):
        magic = MAGIC.get(os.path.splitext(path)[1].lower())
        if not magic or os.path.basename(path) == CANARY_NAME:
            return False
        try:
            with open(path, "rb") as handle:
                head = handle.read(len(magic))
            return bool(head) and head != magic
        except OSError:
            return False


# ---------------------------------------------------------------- commands

def protection_status(alert):
    """Report whether the computer's own protection is switched on."""
    if WINDOWS:
        rows = powershell_json("Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,AntivirusSignatureAge")
        if rows is None:
            print("  Could not read the Microsoft Defender status (another antivirus may be in use).")
        elif not rows[0].get("RealTimeProtectionEnabled"):
            alert("HIGH", "protection", "Microsoft Defender real-time protection is OFF")
        elif (rows[0].get("AntivirusSignatureAge") or 0) > 7:
            alert("MEDIUM", "protection", "Microsoft Defender virus definitions are over a week old")
        else:
            print("  Microsoft Defender: on and up to date")
        rows = powershell_json("Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{ n = $_.Name; e = [int]$_.Enabled } }")
        for row in rows or []:
            if not row["e"]:
                alert("HIGH", "protection", f"Windows Firewall is OFF for {row['n']} networks")
    elif MACOS:
        result = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
        if result and "disabled" in result[1].lower():
            alert("MEDIUM", "protection", "The macOS firewall is off")
        result = run(["fdesetup", "status"])
        if result and "is Off" in result[1]:
            alert("MEDIUM", "protection", "FileVault disk encryption is off")


def cmd_baseline(_args):
    items = snapshot()
    save_baseline(items)
    print("Saved the current state as normal:")
    for kind, found in items.items():
        print(f"  {len(found):5} x {kind}")
    print("Only do this when you believe the computer is clean.")


def cmd_check(_args):
    alert, scanner = Alerts(notify=False), Scanner()
    print("Antivirus engine used for file scans:", scanner.engine or "none found (hash and disguise checks only)")
    protection_status(alert)
    print("Checking running programs...")
    ProcessWatch(scanner, alert).poll()
    baseline = load_baseline(alert)
    if baseline is None:
        print("No baseline yet, so changes cannot be checked. Create one with: python pcguard.py baseline")
    else:
        print("Checking for changes since the baseline...")
        compare_system(baseline, alert)
    print(f"Done: {alert.count} alert(s).")
    return 1 if alert.count else 0


def cmd_scan(args):
    alert, scanner = Alerts(notify=False), Scanner()
    target = Path(args.path).expanduser()
    if not target.exists():
        sys.exit(f"{target} does not exist.")
    paths = [str(target)] if target.is_file() else list(list_files([target], 50))
    print(f"Scanning {len(paths)} file(s) with {scanner.engine or 'hash and disguise checks only'}...")
    unreadable = found = 0
    for path in paths:
        if not os.access(path, os.R_OK):
            unreadable += 1
            continue
        found += report_file(path, scanner, alert, args.block)
    if len(paths) >= MAX_FILES:
        print(f"Stopped at {MAX_FILES} files; scan smaller folders to cover the rest.")
    print(f"Done: {found} suspicious file(s), {unreadable} could not be read.")
    return 1 if found else 0


def cmd_monitor(args):
    alert, scanner = Alerts(notify=not args.quiet), Scanner()
    baseline = load_baseline(alert)
    if baseline is None:
        print("First run: learning what is normal on this computer.")
        baseline = snapshot()
    save_baseline(baseline)
    protection_status(alert)
    downloads = user_folders("Downloads", "Desktop")
    documents = user_folders("Documents", "Desktop", "Pictures")
    ransomware, brain = RansomwareWatch(documents, alert), ai.Brain(load_json, save_json, alert)
    jobs = [
        [ProcessWatch(scanner, alert, args.block, brain).poll, PROCESS_EVERY, 0],
        [NewFileWatch(downloads, scanner, alert, args.block).poll, FILES_EVERY, 0],
        [ransomware.poll, FILES_EVERY, 0],
        [lambda: brain.poll(ransomware.changed), AI_EVERY, 0],
        [lambda: compare_system(baseline, alert) and save_baseline(baseline), SYSTEM_EVERY, 0],
    ]
    print(f"PC Guard is running ({'blocking confirmed malware' if args.block else 'alerts only'}). "
          f"File engine: {scanner.engine or 'none'}. Alerts: {DATA / 'alerts.jsonl'}. Ctrl+C stops it.", flush=True)
    print(ai_progress(brain), flush=True)
    try:
        while True:
            for job in jobs:
                if time.monotonic() >= job[2]:
                    try:
                        job[0]()
                    except Exception as error:  # one failing check must not stop the others
                        alert("MEDIUM", "internal", f"A PC Guard check failed: {type(error).__name__}: {error}")
                    job[2] = time.monotonic() + job[1]
            time.sleep(0.5)
    except KeyboardInterrupt:
        brain.store()
        print("\nPC Guard stopped. The computer is no longer being monitored by it.")


def ai_progress(brain):
    parts = []
    for learner in (brain.launches, brain.activity):
        parts.append(f"{learner.kind} {learner.progress()} ({len(learner.samples)} samples)")
    return "AI detection: " + "; ".join(parts)


ADVICE = {
    "trusted": "OK     signed by a well-known company and installed normally",
    "signed": "LOOK   signed, but check that you know this company and folder",
    "tool": "LOOK   genuine tool that attackers also use: check what it ran",
    "unsigned": "CHECK  not validly signed",
    "unknown": "CHECK  file is gone or its signature could not be read"}


def review_ai():
    """List what the AI flagged since the last accept, with who signed each program."""
    since, launches, other = load_json("ai_reviewed.json", ""), {}, []
    for name in ("alerts.old.jsonl", "alerts.jsonl"):
        try:
            lines = (DATA / name).read_text("utf-8").splitlines()
        except FileNotFoundError:
            continue
        for line in lines:
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if entry.get("kind") != "ai" or entry.get("severity") == "INFO" or entry["time"] <= since:
                continue
            if "command" in entry:
                launches.setdefault((entry.get("exe", ""), entry.get("parent", "")), entry)
            else:
                other.append(entry)
    files = assess_files(sorted({exe for exe, _ in launches if exe}))
    order = list(ADVICE)
    rows = [(files.get(exe, ("unknown", "")), exe, parent, entry) for (exe, parent), entry in launches.items()]
    for (verdict, signer), exe, parent, entry in sorted(rows, key=lambda row: -order.index(row[0][0])):
        lines = [ADVICE[verdict], f"  Program:    {exe or entry['message']}", f"  Signed by:  {signer or '-'}",
                 f"  Started by: {parent or '-'}   first at {entry['time']}"]
        if verdict != "trusted":
            lines.append(f"  Command:    {entry['command'][:300]}")
        for line in lines:
            print("".join(c if c.isprintable() else "?" for c in line))
        print()
    for entry in other:
        print(f"ACTIVITY  {entry['time']}  {entry['message']}")
    print(f"{len(rows)} program(s) and {len(other)} activity alert(s) to review.")
    if rows or other:
        print("If you are happy with all of them: python pcguard.py ai accept")


def cmd_ai(args):
    if args.action == "review":
        return review_ai()
    if args.action == "reset":
        for name in ("ai_samples.json", "ai_flagged.json", "ai_accepted.json"):
            (DATA / name).unlink(missing_ok=True)
        print("The AI will learn from the beginning the next time the monitor starts.")
        return
    flagged = load_json("ai_flagged.json", [])
    if args.action == "accept":
        save_json("ai_accepted.json", load_json("ai_accepted.json", []) + flagged)
        save_json("ai_reviewed.json", time.strftime("%Y-%m-%d %H:%M:%S"))
        print(f"Marked {len(flagged)} flagged item(s) as normal. The monitor learns them within a minute, or at its next start.")
        return
    print(ai_progress(ai.Brain(load_json, save_json, None)))
    print(f"{len(flagged)} flagged item(s) not accepted as normal. Details are in {DATA / 'alerts.jsonl'}")


def cmd_quarantine(_args):
    index = load_json("quarantine.json", {})
    for item, info in index.items():
        print(f"{item}  {info['time']}  {info['from']}")
    print(f"{len(index)} file(s) in quarantine.")


def cmd_remove_decoys(_args):
    for path in map(Path, load_json("canaries.json", [])):
        try:
            if path.name == CANARY_NAME:
                path.unlink(missing_ok=True)
                print("Removed", path)
        except OSError as error:
            print(f"Could not remove {path}: {error}")
    save_json("canaries.json", [])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    block_help = "stop and quarantine confirmed malware (default: only alert)"

    monitor = commands.add_parser("monitor", help="watch the computer until stopped")
    monitor.add_argument("--block", action="store_true", help=block_help)
    monitor.add_argument("--quiet", action="store_true", help="no pop-ups, only console and log")
    monitor.set_defaults(run=cmd_monitor)
    commands.add_parser("check", help="one-time health check").set_defaults(run=cmd_check)
    scan = commands.add_parser("scan", help="scan a file or folder")
    scan.add_argument("path")
    scan.add_argument("--block", action="store_true", help=block_help)
    scan.set_defaults(run=cmd_scan)
    commands.add_parser("baseline", help="accept the current state as normal").set_defaults(run=cmd_baseline)
    learn = commands.add_parser("ai", help="AI status; review or accept flagged behaviour; or start over")
    learn.add_argument("action", nargs="?", choices=["status", "review", "accept", "reset"], default="status")
    learn.set_defaults(run=cmd_ai)
    commands.add_parser("quarantine", help="list quarantined files").set_defaults(run=cmd_quarantine)
    undo = commands.add_parser("restore", help="put a quarantined file back")
    undo.add_argument("id")
    undo.set_defaults(run=lambda args: restore(args.id))
    commands.add_parser("remove-decoys", help="delete the ransomware decoy files").set_defaults(run=cmd_remove_decoys)

    args = parser.parse_args()
    return args.run(args) or 0


if __name__ == "__main__":
    sys.exit(main())
